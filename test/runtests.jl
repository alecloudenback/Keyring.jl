using Keyring
using Test

@test !(:Windows in names(Keyring))
@test !(:Mac in names(Keyring))
@test !(:Linux in names(Keyring))
using Keyring: Windows, Mac, Linux

include("contract.jl")
include("windows_buffers.jl")

if Sys.iswindows() && get(ENV, "KEYRING_NATIVE_TESTS", "") == "true"
    include("Windows.jl")
end

if Sys.isapple()
    include("Mac.jl")
end

include("Linux.jl")
