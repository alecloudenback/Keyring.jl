@testset "Core Foundation data without a user keychain" begin
    for text in ("", "a🔑b🔑 \t\n")
        bytes = collect(codeunits(text))
        GC.@preserve bytes Mac.scoped() do owned
            fields = Mac.identity_fields(owned, "service", "α-user")
            dict = Mac.dictionary(owned, fields..., Mac.@sec(kSecValueData)=>Mac.cf_data(owned,bytes))
            GC.gc()
            @test Mac.account_name(dict) == "α-user"
            @test isequal(Mac.secret_data(dict), bytes)
            @test Mac.cf_true() != C_NULL
            @test Mac.singleton(owned,dict) != C_NULL
        end
    end
end

if get(ENV, "KEYRING_NATIVE_TESTS", "") == "true"
    @testset "Default Keychain on a disposable macOS runner" begin
        store = Mac.MacCredentialManager()
        target = "org.keyringjl.tests." * string(rand(UInt128), base=16)
        isnothing(get_credential(store, target)) || error("Fixture collision")
        primary = "fixture-\"α\""
        second = "other"
        try
            test_contract(store, target)
            set_credential(target, primary, "first secret")
            set_credential(target, second, "second secret")
            err = try
                get_credential(target)
            catch e
                e
            end
            @test err isa CredentialError
            @test err.reason == :ambiguous
            set_credential(target, primary, "replacement")
            @test isequal(get_credential(target; username=second).secret, "second secret")
            @test isequal(get_credential(target; username=primary).secret, "replacement")
            @test delete_credential(target, primary)
            @test !delete_credential(target, primary)
            @test get_credential(target).username == second
        finally
            try
                delete_credential(target, primary)
            finally
                delete_credential(target, second)
            end
        end
        @test isnothing(get_credential(target))
    end
end
