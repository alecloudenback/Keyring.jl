module Keyring

export get_credential, set_credential, with_credential, CredentialError, Windows

include("core.jl")
include("Windows.jl")

"""Return the native store or throw a `CredentialError` on unsupported platforms."""
function DEFAULT_CREDENTIAL_STORE()
    Sys.iswindows() && return Windows.WindowsCredentialManager()
    throw(CredentialError(:open, :unsupported))
end

end
