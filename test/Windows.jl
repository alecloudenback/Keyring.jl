function with_windows_target(f, stores...)
    target = "Keyring.jl-tests-" * string(rand(UInt128), base=16)
    try
        f(target)
    finally
        foreach(store -> cleanup(store, target), stores)
    end
end

raw_exists(name) = something(Windows.read_native(Returns(true), name, :read), false)

# Write a generic credential the way another tool or Keyring 1 would.
function write_foreign(target, username, secret)
    name = Base.cwstring(target)
    account = isnothing(username) ? nothing : Base.cwstring(username)
    data = Base.cwstring(secret)  # terminated, as in Keyring 1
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
end

@testset "Windows default store" begin
    store = Windows.WindowsCredentialManager()
    @test Keyring.default_credential_store() === store
    with_windows_target(store) do target
        test_contract(store, target)
        test_independent_pairs(store, target)

        set_credential(target, "alice", "original")
        @test raw_exists(Windows.record_name(target, "alice"))
        @test !raw_exists(target)
        @test_throws CredentialError(:write, :too_large) set_credential(target, "alice", "a"^1281)
        @test isequal(get_credential(target, "alice").secret, "original")
        @test delete_credential(target, "alice")
        @test !raw_exists(Windows.record_name(target, "alice"))
    end
end

@testset "Windows plain store" begin
    plain = Windows.PlainCredentialManager()
    with_windows_target(plain, Windows.WindowsCredentialManager()) do target
        test_contract(plain, target)

        # One username and one spelling per target. Refuse to replace another.
        set_credential(plain, target, "alice", "original")
        @test raw_exists(target)
        for (t, u) in ((target, "bob"), (target, "Alice"), (uppercase(target), "alice"))
            @test_throws CredentialError(:write, :conflict) set_credential(plain, t, u, "other")
            @test isnothing(get_credential(plain, t, u))
            @test !delete_credential(plain, t, u)
        end
        @test isequal(get_credential(plain, target, "alice").secret, "original")

        # The same pair in the default store is a different record.
        @test isnothing(get_credential(target, "alice"))
        set_credential(target, "bob", "default")
        @test isequal(get_credential(plain, target, "alice").secret, "original")
        @test delete_credential(plain, target, "alice")
        @test isequal(get_credential(target, "bob").secret, "default")
        @test delete_credential(target, "bob")

        # The plain store cannot reach a default-store record by its name.
        set_credential(target, "alice", "default")
        reserved = Windows.record_name(target, "alice")
        for name in (reserved, uppercase(reserved))
            @test_throws CredentialError(:validate, :invalid_identifier) get_credential(plain, name, "alice")
            @test_throws CredentialError(:validate, :invalid_identifier) set_credential(plain, name, "alice", "x")
            @test_throws CredentialError(:validate, :invalid_identifier) delete_credential(plain, name, "alice")
        end
        @test isequal(get_credential(target, "alice").secret, "default")
        @test delete_credential(target, "alice")
    end

    # Migrate a Keyring 1 record with the ordinary API. The source remains.
    with_windows_target(plain, Windows.WindowsCredentialManager()) do target
        write_foreign(target, "alice", "legacy-🔑")
        @test isnothing(get_credential(target, "alice"))
        moved = with_credential(plain, target, "alice") do old
            set_credential(target, "alice", old.secret)
        end
        @test moved === Some(nothing)
        @test isequal(get_credential(target, "alice").secret, "legacy-🔑")
        @test isequal(get_credential(plain, target, "alice").secret, "legacy-🔑")
        @test isnothing(with_credential(error, plain, target, "bob"))
        @test delete_credential(plain, target, "alice")
        @test delete_credential(target, "alice")
    end

    # A record without a username has no key. Never read, replace or delete it.
    with_windows_target(plain, Windows.WindowsCredentialManager()) do target
        write_foreign(target, nothing, "anonymous")
        try
            @test isnothing(get_credential(plain, target, "fixture"))
            @test !delete_credential(plain, target, "fixture")
            @test_throws CredentialError(:write, :conflict) set_credential(plain, target, "fixture", "x")
            @test raw_exists(target)
        finally
            @test Windows.delete_native(target)
        end
    end
end
