module Mac

import ..Keyring: AbstractCredentialStore, CredentialError, decoded, identifier,
                  read_credential, write_credential

include("CoreFoundation.jl")

"""
Use the user's default file-based macOS keychain. The service and account
together identify a generic password. Target-only reads require a unique account.
"""
struct MacCredentialManager <: AbstractCredentialStore
    function MacCredentialManager()
        Sys.isapple() || throw(CredentialError(:open, :unsupported))
        new()
    end
end

const NOT_FOUND = -25300

function check_status(operation, status)
    iszero(status) && return
    reason = if status == -128
        :cancelled
    elseif status in (-61, -25292, -25293, -34018)
        :denied
    elseif status in (-25308, -25315)
        :interaction_required
    elseif status in (-25291, -25295, -25307)
        :unavailable
    elseif status == -25299
        :conflict
    else
        :native
    end
    throw(CredentialError(operation, reason, status))
end

# Resolve once per operation so a change of default cannot redirect an add
# after an update miss. Search only that keychain, never the global search list.
function default_keychain(owned)
    result = Ref{CFRef}(C_NULL)
    status = ccall((:SecKeychainCopyDefault, Security), Cint, (Ref{CFRef},), result)
    check_status(:open, status)
    return own!(owned, result[])
end

function identity_fields(owned, target, account)
    return (@sec(kSecClass) => @sec(kSecClassGenericPassword),
            @sec(kSecAttrService) => cf_string(owned, target),
            @sec(kSecAttrAccount) => cf_string(owned, account))
end

function lookup(owned, query)
    result = Ref{CFRef}(C_NULL)
    status = ccall((:SecItemCopyMatching, Security), Cint, (CFRef, Ref{CFRef}), query, result)
    status == NOT_FOUND && return nothing
    check_status(:read, status)
    return own!(owned, result[])
end

# Ask for metadata only when the caller omitted the account. Never request all
# passwords. The subsequent exact lookup returns attributes and data together.
function unique_account(owned, search, target)
    query = dictionary(owned, search,
        @sec(kSecClass) => @sec(kSecClassGenericPassword),
        @sec(kSecAttrService) => cf_string(owned, target),
        @sec(kSecMatchLimit) => @sec(kSecMatchLimitAll),
        @sec(kSecReturnAttributes) => cf_true())
    matches = lookup(owned, query)
    isnothing(matches) && return nothing
    checked(matches, ccall((:CFArrayGetTypeID, CF), Culong, ()))
    count = ccall((:CFArrayGetCount, CF), Clong, (CFRef,), matches)
    count == 0 && return nothing
    count == 1 || throw(CredentialError(:read, :ambiguous))
    first = ccall((:CFArrayGetValueAtIndex, CF), CFRef, (CFRef, Clong), matches, 0)
    account = account_name(first)
    isempty(account) && malformed()
    return account
end

function read_credential(::MacCredentialManager, target, username)
    scoped() do owned
        search = @sec(kSecMatchSearchList) => singleton(owned, default_keychain(owned))
        account = isnothing(username) ? unique_account(owned, search, target) : username
        isnothing(account) && return nothing
        query = dictionary(owned, search, identity_fields(owned, target, account)...,
            @sec(kSecReturnAttributes) => cf_true(), @sec(kSecReturnData) => cf_true())
        result = lookup(owned, query)
        isnothing(result) && return nothing
        account_name(result) == account || malformed()
        return decoded(target, account, secret_data(result))
    end
end

function write_credential(::MacCredentialManager, target, account, bytes)
    GC.@preserve bytes scoped() do owned
        chain = default_keychain(owned)
        fields = identity_fields(owned, target, account)
        data = @sec(kSecValueData) => cf_data(owned, bytes)
        query = dictionary(owned, fields..., @sec(kSecMatchSearchList) => singleton(owned, chain))
        changes = dictionary(owned, data)
        status = ccall((:SecItemUpdate, Security), Cint, (CFRef, CFRef), query, changes)
        if status == NOT_FOUND
            # A competing add is a conflict. Never delete or overwrite the winner.
            item = dictionary(owned, fields..., @sec(kSecUseKeychain) => chain, data)
            status = ccall((:SecItemAdd, Security), Cint, (CFRef, CFRef), item, C_NULL)
        end
        check_status(:write, status)
    end
end

"""
    Mac.delete_credential(store, target, username)

Delete only the specified service and account in the default file-based keychain.
Return `true` if removed and `false` if absent. Failures throw `CredentialError`.
"""
function delete_credential(::MacCredentialManager, target::AbstractString, username::AbstractString)
    service, account = identifier(target), identifier(username)
    scoped() do owned
        fields = identity_fields(owned, service, account)
        search = @sec(kSecMatchSearchList) => singleton(owned, default_keychain(owned))
        query = dictionary(owned, fields..., search)
        status = ccall((:SecItemDelete, Security), Cint, (CFRef,), query)
        status == NOT_FOUND && return false
        check_status(:delete, status)
        return true
    end
end

end
