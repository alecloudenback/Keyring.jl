using Keyring
using Test

@testset "Credential display" begin
    credential = Keyring.Credential("service", "account", "dummy-marker")
    @test !occursin("dummy-marker", repr(credential))
    @test !occursin("dummy-marker", repr("text/plain", credential))
end

# Only opt in on a disposable profile. Never use a developer's default store in Pkg.test().
if Sys.iswindows() && get(ENV, "KEYRING_NATIVE_TESTS", "") == "true"
    include("Windows.jl")
end
