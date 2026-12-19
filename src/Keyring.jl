module Keyring

export get_credential, set_credential, with_credential, delete_credential, CredentialError

include("core.jl")
include("Windows.jl")
include("Mac.jl")
include("Linux.jl")

"""Return the native store or throw a `CredentialError` on unsupported platforms."""
function default_credential_store()
    Sys.isapple() && return Mac.MacCredentialManager()
    Sys.iswindows() && return Windows.WindowsCredentialManager()
    Sys.islinux() && return Linux.SecretService()
    throw(CredentialError(:open, :unsupported))
end

end
