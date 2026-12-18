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
        test_contract(Windows.WindowsCredentialManager(), target)
        @test_throws CredentialError set_credential(target, "fixture", "a"^1281)
        @test isequal(get_credential(target).secret, "scoped")
    end

    # Interoperate with an independently constructed, NUL-terminated legacy blob.
    with_windows_target() do target
        name = Base.cwstring(target)
        account = Base.cwstring("fixture")
        data = Base.cwstring("legacy-🔑")
        try
            GC.@preserve name account data begin
                record = Windows.CREDENTIALW(0, 1, pointer(name), C_NULL, (0, 0),
                    sizeof(data), Ptr{UInt8}(pointer(data)), 2, 0, C_NULL, C_NULL, pointer(account))
                ok = ccall((:CredWriteW, "advapi32"), stdcall, Cint,
                           (Ref{Windows.CREDENTIALW}, UInt32), record, 0)
                @test !iszero(ok)
            end
        finally
            Base.securezero!(data)
        end
        @test isequal(get_credential(target).secret, "legacy-🔑")
    end
end
