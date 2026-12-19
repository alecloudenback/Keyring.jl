module Windows

import ..Keyring: AbstractCredentialStore, CredentialError, native_error,
                 read_credential, write_credential, remove_credential

const GENERIC = UInt32(1)
const LOCAL_MACHINE = UInt32(2)
const MAX_BLOB_BYTES = 2560
const NOT_FOUND = 1168
const MAX_USERNAME_LENGTH = 513
const MAX_TARGET_LENGTH = 32767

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

const STATUS_REASONS = Dict(
    5 => :denied,           # ERROR_ACCESS_DENIED
    1223 => :cancelled,     # ERROR_CANCELLED
    1312 => :unavailable,   # ERROR_NO_SUCH_LOGON_SESSION
)

# A false Win32 result already established failure, even if GetLastError is zero.
throw_failure(operation, code) = throw(native_error(STATUS_REASONS, operation, code))

# Serialize Keyring writes with the username check and deletion in this process.
const mutation_lock = ReentrantLock()

# Only the identifiers are C strings. Generic data is length-delimited UTF-16LE.
function with_encoded_write(f, target, username, bytes)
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
    lock(mutation_lock) do
        # Reads ignore case, but writing a differently cased name can leave
        # two records behind. Reuse the spelling returned by Windows.
        existing = read_native(target, :write) do record
            wide_identifier(record.target, MAX_TARGET_LENGTH, :write)
        end
        with_encoded_write(something(existing, target), username, bytes) do record
            ok = ccall((:CredWriteW, "advapi32"), stdcall, Cint,
                       (Ref{CREDENTIALW}, UInt32), record, 0)
            iszero(ok) && throw_failure(:write, Libc.GetLastError())
        end
    end
    return nothing
end

function wide_identifier(ptr, limit, operation)
    ptr == C_NULL && throw(CredentialError(operation, :malformed))
    stop = findfirst(i -> iszero(unsafe_load(ptr, i)), 1:(limit + 1))
    isnothing(stop) && throw(CredentialError(operation, :malformed))
    text = unsafe_string(ptr, stop - 1)
    isvalid(text) || throw(CredentialError(operation, :malformed))
    return text
end

function decode_blob(record)
    n = Int(record.size)
    if isodd(n) || n > MAX_BLOB_BYTES || (n > 0 && record.blob == C_NULL)
        throw(CredentialError(:read, :malformed))
    end
    n == 0 && return UInt8[]
    units = unsafe_wrap(Vector{UInt16}, Ptr{UInt16}(record.blob), n ÷ 2)
    # Version 1 included a terminator. Accept exactly one.
    count = length(units) - iszero(last(units))
    return transcode(UInt8, view(units, 1:count))
end

free_record(ptr) = ccall((:CredFree, "advapi32"), stdcall, Cvoid, (Ptr{Cvoid},), ptr)

function with_owned_record(f, ptr, operation, release=free_record)
    ptr == C_NULL && throw(CredentialError(operation, :malformed))
    record = unsafe_load(ptr)
    try
        record.type == GENERIC || throw(CredentialError(operation, :malformed))
        return f(record)
    finally
        # CredReadW returns one allocation, including the mutable blob. Never
        # use a corrupt length as a write size, even when decoding failed.
        try
            if record.blob != C_NULL && 0 < record.size <= MAX_BLOB_BYTES
                Base.unsafe_securezero!(record.blob, Int(record.size))
            end
        finally
            release(ptr)
        end
    end
end

function read_native(f, target, operation)
    result = Ref{Ptr{CREDENTIALW}}(C_NULL)
    ok = ccall((:CredReadW, "advapi32"), stdcall, Cint,
               (Cwstring, UInt32, UInt32, Ref{Ptr{CREDENTIALW}}),
               target, GENERIC, 0, result)
    if iszero(ok)
        code = Libc.GetLastError()
        code == NOT_FOUND && return nothing
        throw_failure(operation, code)
    end
    return with_owned_record(f, result[], operation)
end

function read_credential(::WindowsCredentialManager, target, account)
    read_native(target, :read) do record
        username = wide_identifier(record.username, MAX_USERNAME_LENGTH, :read)
        isnothing(account) || account == username || return nothing
        return username, decode_blob(record)
    end
end

function remove_credential(::WindowsCredentialManager, target, account)
    lock(mutation_lock) do
        # CredDeleteW only accepts a target and type. Avoid decoding the secret.
        existing = read_native(target, :delete) do record
            record.username == C_NULL && return nothing
            username = wide_identifier(record.username, MAX_USERNAME_LENGTH, :delete)
            username == account || return nothing
            return wide_identifier(record.target, MAX_TARGET_LENGTH, :delete)
        end
        isnothing(existing) && return false
        ok = ccall((:CredDeleteW, "advapi32"), stdcall, Cint,
                   (Cwstring, UInt32, UInt32), existing, GENERIC, 0)
        if iszero(ok)
            code = Libc.GetLastError()
            code == NOT_FOUND && return false
            throw_failure(:delete, code)
        end
        return true
    end
end

end
