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
The default Windows store. Each target and username pair is one generic credential
named `keyring.jl/v2/<target>!<username>`. Lowercase ASCII letters, digits and
`-._/:@` are kept and every other byte is written as `%xx`. Keyring reserves that
name prefix. Records persist for this user on this machine.
"""
struct WindowsCredentialManager <: AbstractCredentialStore
    function WindowsCredentialManager()
        Sys.iswindows() || throw(CredentialError(:open, :unsupported))
        new()
    end
end

"""
Generic credentials stored under the plain target name with a UTF-16LE text
secret, as written by Keyring 1. Only use this store with programs that use
the same encoding. Other formats can silently decode to a different secret.

Windows keeps one record per target and ignores case when matching it, so this
store holds one username and one spelling per target. A write that would replace
a record with a different username or spelling throws `CredentialError` with
reason `:conflict`. That check and the write are separate calls and cannot protect
against another process. Records without a username never match. Targets inside
the default store's reserved prefix are rejected with `:invalid_identifier`.

A write replaces the whole record. It clears any comment, alias and attributes
that another program set, and the record then persists for this user on this
machine only.
"""
struct PlainCredentialManager <: AbstractCredentialStore
    function PlainCredentialManager()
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

const PREFIX = "keyring.jl/v2/"
const LITERAL = Set(codeunits("abcdefghijklmnopqrstuvwxyz0123456789-._/:@"))

# Windows ignores case when matching a target. Emit only caseless ASCII so two
# pairs can never fold into one name. '!' and '%' are always escaped.
function escape(io, text)
    for byte in codeunits(text)
        byte in LITERAL ? write(io, byte) : print(io, '%', string(byte, base=16, pad=2))
    end
end

function record_name(target, username)
    name = sprint() do io
        print(io, PREFIX)
        escape(io, target)
        print(io, '!')
        escape(io, username)
    end
    ncodeunits(name) <= MAX_TARGET_LENGTH || throw(CredentialError(:convert, :too_large))
    return name
end

# Keep the plain store out of the default store's records. The Windows case
# mapping is not Julia's, so fold every character up and then down: that catches
# a letter that only one direction maps onto the prefix, in any mixture.
function plain_name(target)
    startswith(lowercase(uppercase(target)), PREFIX) &&
        throw(CredentialError(:validate, :invalid_identifier))
    length(transcode(UInt16, target)) <= MAX_TARGET_LENGTH ||
        throw(CredentialError(:convert, :too_large))
    return target
end

# Serialize the plain store's check and mutation in this process.
const mutation_lock = ReentrantLock()

# Only the identifiers are C strings. Generic data is length-delimited UTF-16LE.
function with_encoded_write(f, target, username, bytes)
    names = push!(transcode(UInt16, target), 0)
    users = push!(transcode(UInt16, username), 0)
    secret = transcode(UInt16, bytes)
    try
        if sizeof(secret) > MAX_BLOB_BYTES || length(users) - 1 > MAX_USERNAME_LENGTH
            throw(CredentialError(:write, :too_large))
        end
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

function write_native(name, username, bytes)
    with_encoded_write(name, username, bytes) do record
        ok = ccall((:CredWriteW, "advapi32"), stdcall, Cint,
                   (Ref{CREDENTIALW}, UInt32), record, 0)
        iszero(ok) && throw_failure(:write, Libc.GetLastError())
    end
    return nothing
end

function delete_native(name)
    ok = ccall((:CredDeleteW, "advapi32"), stdcall, Cint,
               (Cwstring, UInt32, UInt32), name, GENERIC, 0)
    if iszero(ok)
        code = Libc.GetLastError()
        code == NOT_FOUND && return false
        throw_failure(:delete, code)
    end
    return true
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

# The record name is the whole key. The username field is only for display.
read_credential(::WindowsCredentialManager, target, username) =
    read_native(decode_blob, record_name(target, username), :read)

write_credential(::WindowsCredentialManager, target, username, bytes) =
    write_native(record_name(target, username), username, bytes)

remove_credential(::WindowsCredentialManager, target, username) =
    delete_native(record_name(target, username))

# Windows matched the target without regard to case. Compare exactly.
function holds(record, target, username, operation)
    record.username == C_NULL && return false
    return wide_identifier(record.target, MAX_TARGET_LENGTH, operation) == target &&
           wide_identifier(record.username, MAX_USERNAME_LENGTH, operation) == username
end

function read_credential(::PlainCredentialManager, target, username)
    read_native(plain_name(target), :read) do record
        holds(record, target, username, :read) ? decode_blob(record) : nothing
    end
end

function write_credential(::PlainCredentialManager, target, username, bytes)
    lock(mutation_lock) do
        mine = read_native(plain_name(target), :write) do record
            holds(record, target, username, :write)
        end
        something(mine, true) || throw(CredentialError(:write, :conflict))
        write_native(target, username, bytes)
    end
end

function remove_credential(::PlainCredentialManager, target, username)
    lock(mutation_lock) do
        mine = read_native(plain_name(target), :delete) do record
            holds(record, target, username, :delete)
        end
        return something(mine, false) && delete_native(target)
    end
end

end
