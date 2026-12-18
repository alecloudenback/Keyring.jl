module Keyring

export get_credential, set_credential, with_credential, CredentialError, Windows, Mac

include("core.jl")
include("Windows.jl")
include("Mac.jl")

"""Return the native store or throw a `CredentialError` on unsupported platforms."""
function DEFAULT_CREDENTIAL_STORE()
    Sys.isapple() && return Mac.MacCredentialManager()
    Sys.iswindows() && return Windows.WindowsCredentialManager()
    throw(CredentialError(:open, :unsupported))
end

end
