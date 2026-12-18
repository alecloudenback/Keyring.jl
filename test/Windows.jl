function with_windows_target(f)
    target = "Keyring.jl-tests-" * string(rand(UInt128), base=16)
    isnothing(get_credential(target)) || error("Refusing to overwrite an existing fixture")
    try
        f(target)
    finally
        ok = ccall((:CredDeleteW, "advapi32"), stdcall, Cint,
                   (Cwstring, UInt32, UInt32), target, 1, 0)
        if iszero(ok)
            status = ccall((:GetLastError, "kernel32"), stdcall, UInt32, ())
            status == 1168 || error("Fixture cleanup failed (status $status)")
        end
    end
end

@testset "Windows Credential Manager" begin
    with_windows_target() do target
        set_credential(target, "fixture", "dummy-marker")
        credential = get_credential(target)
        @test credential.target == target
        @test credential.username == "fixture"
        @test isequal(credential.secret, "dummy-marker")
    end
end
