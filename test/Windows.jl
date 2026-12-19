function with_windows_target(f, accounts...)
    target = "Keyring.jl-tests-" * string(rand(UInt128), base=16)
    isnothing(get_credential(target)) || error("Refusing to overwrite an existing fixture")
    try
        f(target)
    finally
        for username in accounts
            delete_credential(target, username)
        end
    end
end

@testset "Windows Credential Manager" begin
    with_windows_target("fixture-\"α\"", "alice", "bob") do target
        test_contract(Windows.WindowsCredentialManager(), target)
        set_credential(target, "alice", "original")
        @test_throws CredentialError set_credential(target, "bob", "a"^1281)
        @test isequal(get_credential(target).secret, "original")
        set_credential(target, "bob", "replacement")
        @test get_credential(uppercase(target)).username == "bob"
        @test get_credential(target).username == "bob"
        @test isnothing(get_credential(target; username="alice"))
        @test !delete_credential(target, "alice")
        @test isequal(get_credential(target; username="bob").secret, "replacement")
        @test delete_credential(uppercase(target), "bob")
        @test isnothing(get_credential(target))

        # Case-only changes must not leave the previous account behind.
        set_credential(target, "alice", "old")
        set_credential(uppercase(target), "bob", "new")
        @test get_credential(target).username == "bob"
        @test delete_credential(target, "bob")
        @test isnothing(get_credential(target))
        @test isnothing(get_credential(uppercase(target)))
    end

    # Interoperate with independently constructed generic credentials.
    for username in ("fixture", nothing)
        with_windows_target("fixture") do target
            name = Base.cwstring(target)
            account = isnothing(username) ? nothing : Base.cwstring(username)
            data = Base.cwstring("legacy-🔑")
            try
                GC.@preserve name account data begin
                    user = isnothing(account) ? C_NULL : pointer(account)
                    record = Windows.CREDENTIALW(0, Windows.GENERIC, pointer(name), C_NULL,
                        (0, 0), sizeof(data), Ptr{UInt8}(pointer(data)), Windows.LOCAL_MACHINE,
                        0, C_NULL, C_NULL, user)
                    ok = ccall((:CredWriteW, "advapi32"), stdcall, Cint,
                               (Ref{Windows.CREDENTIALW}, UInt32), record, 0)
                    @test !iszero(ok)
                end
            finally
                Base.securezero!(data)
            end
            if isnothing(username)
                @test !delete_credential(target, "fixture")
                @test isnothing(set_credential(uppercase(target), "fixture", "replacement"))
                @test isequal(get_credential(target; username="fixture").secret, "replacement")
            else
                @test isequal(get_credential(target).secret, "legacy-🔑")
            end
            @test delete_credential(target, "fixture")
            @test isnothing(get_credential(target))
        end
    end
end
