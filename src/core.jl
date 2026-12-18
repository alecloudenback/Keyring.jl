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

"""
    with_credential(f, [store,] target; username=nothing)

Call `f(credential)` with a borrowed `Base.SecretBuffer` positioned at the start.
The buffer is wiped when the callback exits, including on exceptions. Do not retain
it or return secret material. Copies made by the callback remain its responsibility.

Return `Some(f(credential))` on success, including `Some(nothing)` if the callback
returns `nothing`. Return `nothing` without calling `f` if no record matches.
Store failures throw [`CredentialError`](@ref). Callback exceptions propagate.
"""
with_credential(f, target::AbstractString; username=nothing) =
    with_credential(f, DEFAULT_CREDENTIAL_STORE(), target; username=username)

function with_credential(f, store::AbstractCredentialStore, target::AbstractString;
                         username::Union{Nothing,AbstractString}=nothing)
    account = isnothing(username) ? nothing : identifier(username)
    c = read_credential(store, identifier(target), account)
    isnothing(c) && return nothing
    try
        return Some(f(c))
    finally
        Base.shred!(c.secret)
    end
end

"""
    get_credential([store,] target; username=nothing)

Return a [`Credential`](@ref) with an immutable string secret, or `nothing` if
absent. Prefer [`with_credential`](@ref) when possible. Strings cannot be wiped.
"""
get_credential(target::AbstractString; username=nothing) =
    get_credential(DEFAULT_CREDENTIAL_STORE(), target; username=username)

function get_credential(store::AbstractCredentialStore, target::AbstractString; username=nothing)
    result = with_credential(store, target; username=username) do c
        Credential(c.target, c.username, read(c.secret, String))
    end
    return isnothing(result) ? nothing : something(result)
end

const SecretInput = Union{AbstractString,Base.SecretBuffer}

"""
    set_credential([store,] target, username, secret)

Store a UTF-8 secret without embedded NULs. Return `nothing` only on success.
The caller retains ownership of a supplied `Base.SecretBuffer`. Its full contents
are used regardless of cursor position. Wipe it with `Base.shred!` in a `finally` block.
"""
set_credential(target::AbstractString, username::AbstractString, secret::SecretInput) =
    set_credential(DEFAULT_CREDENTIAL_STORE(), target, username, secret)

function set_credential(store::AbstractCredentialStore, target::AbstractString,
                        username::AbstractString, secret::SecretInput)
    service, account = identifier(target), identifier(username)
    bytes = secret_bytes(secret)
    try
        valid_secret(bytes) || throw(CredentialError(:validate, :invalid_secret))
        result = write_credential(store, service, account, bytes)
        isnothing(result) || throw(CredentialError(:write, :unexpected_result))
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
