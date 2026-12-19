"""
A store maps each target and username pair to one secret. Both identifiers are
compared exactly, without case folding or Unicode normalization. An operation on
one pair never changes another. A store rejects a write it cannot represent that way.

Implement `read_credential(store, target, username)`, `write_credential(store, target,
username, bytes)` and `remove_credential(store, target, username)` for a backend.

Identifiers are validated strings. A read returns `nothing` on a miss or transfers
ownership of a fresh `Vector{UInt8}` to Keyring. A write borrows UTF-8 bytes until
it returns and must throw on failure. Its return value is ignored. Removal returns
a `Bool`. Report store failures with [`CredentialError`](@ref).
"""
abstract type AbstractCredentialStore end

"""A credential with a target, username and either a scoped secret buffer or a string."""
struct Credential{S}
    target::String
    username::String
    secret::S
end

Base.show(io::IO, ::Credential) = print(io, "Credential(****)")

"""
    CredentialError

A store or validation failure. Inspect `operation`, `reason` and the native `code`
(zero if unavailable). No credential data is included.

Operations are `:open` (choose or open a store), `:validate` (check arguments),
`:convert` (prepare native values), `:read`, `:write`, and `:delete`.

| Reason | Meaning |
| --- | --- |
| `:unsupported` | No backend for this operating system |
| `:invalid_identifier` | Empty target or username, invalid UTF-8, embedded NUL, or a name the store reserves |
| `:invalid_secret` | Invalid UTF-8 or embedded NUL in the input secret |
| `:too_large` | Encoded secret or identifier exceeds the store limit |
| `:malformed` | Stored data or a native result could not be decoded |
| `:denied` | Access or authorization refused |
| `:cancelled` | User cancelled the operation |
| `:interaction_required` | The OS needs interaction it cannot perform |
| `:unavailable` | Store, session, system library or native resource unavailable |
| `:conflict` | The write would replace a different credential, or a competing write won |
| `:native` | Other OS failure, see `code` |
"""
struct CredentialError <: Exception
    operation::Symbol
    reason::Symbol
    code::Int64
end

CredentialError(operation, reason) = CredentialError(operation, reason, 0)

function Base.showerror(io::IO, err::CredentialError)
    print(io, "Credential ", err.operation, " failed (", err.reason)
    iszero(err.code) || print(io, ", status ", err.code)
    print(io, ")")
end

native_error(reasons, operation, code) =
    CredentialError(operation, get(reasons, code, :native), code)

function identifier(value::AbstractString)
    text = String(value)
    if isempty(text) || !isvalid(text) || occursin('\0', text)
        throw(CredentialError(:validate, :invalid_identifier))
    end
    return text
end

valid_secret(bytes) = isvalid(String, bytes) && !(0x00 in bytes)

# Take ownership of a backend's decoded bytes, including on invalid input.
function decoded(target, username, bytes::Vector{UInt8})
    try
        valid_secret(bytes) || throw(CredentialError(:read, :malformed))
        return Credential(target, username, Base.SecretBuffer!(bytes))
    finally
        Base.securezero!(bytes)
    end
end

function read_credential end
function write_credential end
function remove_credential end

"""
    with_credential(f, [store,] target, username)

Call `f(credential)` with a borrowed `Base.SecretBuffer` positioned at the start.
The buffer is wiped when the callback exits, including on exceptions. Do not retain
it or return secret material. Copies made by the callback remain its responsibility.

Return `Some(f(credential))` on success, including `Some(nothing)` if the callback
returns `nothing`. Return `nothing` without calling `f` if no record matches.
Store failures throw [`CredentialError`](@ref). Callback exceptions propagate.
"""
with_credential(f, target::AbstractString, username::AbstractString) =
    with_credential(f, default_credential_store(), target, username)

function with_credential(f, store::AbstractCredentialStore, target::AbstractString,
                         username::AbstractString)
    service, account = identifier(target), identifier(username)
    bytes = read_credential(store, service, account)
    isnothing(bytes) && return nothing
    c = decoded(service, account, bytes)
    return Base.shred!(c.secret) do _
        Some(f(c))
    end
end

"""
    get_credential([store,] target, username)

Return a [`Credential`](@ref) with an immutable string secret, or `nothing` if no
record has exactly this target and username. Prefer [`with_credential`](@ref)
when possible. Strings cannot be wiped.
"""
get_credential(target::AbstractString, username::AbstractString) =
    get_credential(default_credential_store(), target, username)

function get_credential(store::AbstractCredentialStore, target::AbstractString,
                        username::AbstractString)
    result = with_credential(store, target, username) do c
        Credential(c.target, c.username, read(c.secret, String))
    end
    return isnothing(result) ? nothing : something(result)
end

const SecretInput = Union{AbstractString,Base.SecretBuffer}

"""
    set_credential([store,] target, username, secret)

Store a UTF-8 secret without embedded NULs. Return `nothing` only on success.
A write replaces the secret saved for the same target and username and leaves
every other pair alone.

The caller retains ownership of a supplied `Base.SecretBuffer`. Its full contents
are used regardless of cursor position. Wipe it with `Base.shred!` in a `finally` block.
"""
set_credential(target::AbstractString, username::AbstractString, secret::SecretInput) =
    set_credential(default_credential_store(), target, username, secret)

function set_credential(store::AbstractCredentialStore, target::AbstractString,
                        username::AbstractString, secret::SecretInput)
    service, account = identifier(target), identifier(username)
    bytes = secret_bytes(secret)
    try
        valid_secret(bytes) || throw(CredentialError(:validate, :invalid_secret))
        write_credential(store, service, account, bytes)
        return nothing
    finally
        Base.securezero!(bytes)
    end
end

secret_bytes(secret::AbstractString) = Vector{UInt8}(codeunits(String(secret)))

function secret_bytes(secret::Base.SecretBuffer)
    pos = position(secret)
    bytes = Vector{UInt8}(undef, pos + bytesavailable(secret))
    try
        seekstart(secret)
        return read!(secret, bytes)
    catch
        Base.securezero!(bytes)
        rethrow()
    finally
        seek(secret, pos)
    end
end

"""
    delete_credential([store,] target, username)

Remove the credential saved for this target and username. Return `true` on
deletion and `false` if there was none. Store failures throw [`CredentialError`](@ref).
"""
delete_credential(target::AbstractString, username::AbstractString) =
    delete_credential(default_credential_store(), target, username)

function delete_credential(store::AbstractCredentialStore, target::AbstractString,
                           username::AbstractString)
    return remove_credential(store, identifier(target), identifier(username))::Bool
end
