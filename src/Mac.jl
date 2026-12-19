module Mac

import ..Keyring: AbstractCredentialStore, CredentialError, native_error,
                  read_credential, write_credential, remove_credential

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

const Security = "/System/Library/Frameworks/Security.framework/Security"
# cglobal needs a literal symbol. Resolve the pointer at runtime, never in a precompile cache.
macro sec(name)
    return :(unsafe_load(cglobal(($(QuoteNode(name)), Security), CFRef)))
end

const NOT_FOUND = -25300
const STATUS_REASONS = Dict(
    -128 => :cancelled,               # errSecUserCanceled
    -61 => :denied,                   # errSecWrPerm
    -25292 => :denied,                # errSecReadOnly
    -25293 => :denied,                # errSecAuthFailed
    -34018 => :denied,                # errSecMissingEntitlement
    -25308 => :interaction_required,  # errSecInteractionNotAllowed
    -25315 => :interaction_required,  # errSecInteractionRequired
    -25291 => :unavailable,           # errSecNotAvailable
    -25295 => :unavailable,           # errSecInvalidKeychain
    -25307 => :unavailable,           # errSecNoDefaultKeychain
    -25299 => :conflict,              # errSecDuplicateItem
)

function check_status(operation, status)
    iszero(status) && return nothing
    throw(native_error(STATUS_REASONS, operation, status))
end

account_name(dict) = string_value(attribute(dict, @sec(kSecAttrAccount), :read), :read)
secret_data(dict) = data_value(attribute(dict, @sec(kSecValueData), :read), :read)

# Resolve once per operation so a change of default cannot redirect an add
# after an update miss. Search only that keychain, never the global search list.
function default_keychain(owned)
    result = Ref{CFRef}(C_NULL)
    status = ccall((:SecKeychainCopyDefault, Security), Cint, (Ref{CFRef},), result)
    check_status(:open, status)
    return own!(owned, result[], :open)
end

function with_keychain(f)
    scoped() do owned
        chain = default_keychain(owned)
        search = @sec(kSecMatchSearchList) => singleton(owned, chain)
        return f(owned, chain, search)
    end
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
    return own!(owned, result[], :read)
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
    checked(matches, ccall((:CFArrayGetTypeID, CF), Culong, ()), :read)
    count = ccall((:CFArrayGetCount, CF), Clong, (CFRef,), matches)
    count == 0 && return nothing
    count == 1 || throw(CredentialError(:read, :ambiguous))
    match = ccall((:CFArrayGetValueAtIndex, CF), CFRef, (CFRef, Clong), matches, 0)
    account = account_name(match)
    isempty(account) && throw(CredentialError(:read, :malformed))
    return account
end

function read_credential(::MacCredentialManager, target, username)
    with_keychain() do owned, _, search
        account = isnothing(username) ? unique_account(owned, search, target) : username
        isnothing(account) && return nothing
        query = dictionary(owned, search, identity_fields(owned, target, account)...,
            @sec(kSecReturnAttributes) => cf_true(), @sec(kSecReturnData) => cf_true())
        result = lookup(owned, query)
        isnothing(result) && return nothing
        account_name(result) == account || throw(CredentialError(:read, :malformed))
        return account, secret_data(result)
    end
end

function write_credential(::MacCredentialManager, target, account, bytes)
    GC.@preserve bytes with_keychain() do owned, chain, search
        fields = identity_fields(owned, target, account)
        data = @sec(kSecValueData) => cf_data(owned, bytes)
        query = dictionary(owned, fields..., search)
        changes = dictionary(owned, data)
        status = ccall((:SecItemUpdate, Security), Cint, (CFRef, CFRef), query, changes)
        if status == NOT_FOUND
            # A competing add is a conflict. Never delete or overwrite the winner.
            item = dictionary(owned, fields..., @sec(kSecUseKeychain) => chain, data)
            status = ccall((:SecItemAdd, Security), Cint, (CFRef, CFRef), item, C_NULL)
        end
        check_status(:write, status)
    end
    return nothing
end

function remove_credential(::MacCredentialManager, target, account)
    with_keychain() do owned, _, search
        query = dictionary(owned, identity_fields(owned, target, account)..., search)
        status = ccall((:SecItemDelete, Security), Cint, (CFRef,), query)
        status == NOT_FOUND && return false
        check_status(:delete, status)
        return true
    end
end

end
