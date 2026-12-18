using Keyring
using Test

include("contract.jl")
include("windows_buffers.jl")

if Sys.iswindows() && get(ENV, "KEYRING_NATIVE_TESTS", "") == "true"
    include("Windows.jl")
end

if Sys.isapple()
    include("Mac.jl")
end
