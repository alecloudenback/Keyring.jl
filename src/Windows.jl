module Windows

import ..Keyring: AbstractCredentialStore, CredentialError, decoded, read_credential, write_credential

const GENERIC = UInt32(1)
const LOCAL_MACHINE = UInt32(2)
const MAX_BLOB_BYTES = 2560
const NOT_FOUND = 1168

"""
Windows Credential Manager, using a case-insensitive generic target. The account
is metadata. Writes replace that target and persist for this user on this machine.
"""
struct WindowsCredentialManager <: AbstractCredentialStore
    function WindowsCredentialManager()
        Sys.iswindows() || throw(CredentialError(:open, :unsupported))
        new()
    end
end

# Private CREDENTIALW layout. FILETIME consists of two DWORDs.
struct CREDENTIALW
    flags::UInt32
    type::UInt32
    target::Ptr{UInt16}
    comment::Ptr{UInt16}
    last_written::NTuple{2,UInt32}
    size::UInt32
    blob::Ptr{UInt8}
    persist::UInt32
    attribute_count::UInt32
    attributes::Ptr{Cvoid}
    alias::Ptr{UInt16}
    username::Ptr{UInt16}
end

function failure(operation, code)
    reason = code == 5 ? :denied :
             code == 1223 ? :cancelled :
             code == 1312 ? :unavailable : :native
    return CredentialError(operation, reason, code)
end

# Only the identifiers are C strings. Generic data is length-delimited UTF-16LE.
function with_record(f, target, username, bytes)
    names = push!(transcode(UInt16, target), 0)
    users = push!(transcode(UInt16, username), 0)
    secret = transcode(UInt16, bytes)
    try
        sizeof(secret) <= MAX_BLOB_BYTES || throw(CredentialError(:write, :too_large))
        GC.@preserve names users secret begin
            blob = isempty(secret) ? C_NULL : Ptr{UInt8}(pointer(secret))
            record = CREDENTIALW(0, GENERIC, pointer(names), C_NULL, (0, 0),
                                 sizeof(secret), blob, LOCAL_MACHINE, 0, C_NULL,
                                 C_NULL, pointer(users))
            return f(record)
        end
    finally
        Base.securezero!(secret)
    end
end

function write_credential(::WindowsCredentialManager, target, username, bytes)
    with_record(target, username, bytes) do record
        ok = ccall((:CredWriteW, "advapi32"), stdcall, Cint,
                   (Ref{CREDENTIALW}, UInt32), record, 0)
        if iszero(ok)
            code = ccall((:GetLastError, "kernel32"), stdcall, UInt32, ())
            throw(failure(:write, code))
        end
    end
end

function decode_record(record, target, account)
    n = Int(record.size)
    if record.type != GENERIC || record.username == C_NULL || isodd(n) ||
       n > MAX_BLOB_BYTES || (n > 0 && record.blob == C_NULL)
        throw(CredentialError(:read, :malformed))
    end
    # CRED_MAX_USERNAME_LENGTH is 513 UTF-16 units, plus a terminator.
    stop = findfirst(i -> iszero(unsafe_load(record.username, i)), 1:514)
    isnothing(stop) && throw(CredentialError(:read, :malformed))
    username = unsafe_string(record.username, stop - 1)
    isvalid(username) || throw(CredentialError(:read, :malformed))
    isnothing(account) || account == username || return nothing
    n == 0 && return decoded(target, username, UInt8[])
    units = unsafe_wrap(Vector{UInt16}, Ptr{UInt16}(record.blob), n ÷ 2)
    # Version 1 included a terminator. Accept exactly one.
    count = length(units) - iszero(last(units))
    return decoded(target, username, transcode(UInt8, view(units, 1:count)))
end

free_record(ptr) = ccall((:CredFree, "advapi32"), stdcall, Cvoid, (Ptr{Cvoid},), ptr)

function consume_record(ptr, target, account, release=free_record)
    ptr == C_NULL && throw(CredentialError(:read, :malformed))
    try
        return decode_record(unsafe_load(ptr), target, account)
    finally
        release(ptr)
    end
end

function read_credential(::WindowsCredentialManager, target, account)
    result = Ref{Ptr{CREDENTIALW}}(C_NULL)
    ok = ccall((:CredReadW, "advapi32"), stdcall, Cint,
               (Cwstring, UInt32, UInt32, Ref{Ptr{CREDENTIALW}}),
               target, GENERIC, 0, result)
    if iszero(ok)
        code = ccall((:GetLastError, "kernel32"), stdcall, UInt32, ())
        code == NOT_FOUND && return nothing
        throw(failure(:read, code))
    end
    return consume_record(result[], target, account)
end

end
