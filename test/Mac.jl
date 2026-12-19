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
        @test Keyring.default_credential_store() === store
        target = "org.keyringjl.tests." * string(rand(UInt128), base=16)
        try
            test_contract(store, target)
            test_independent_pairs(store, target)
        finally
            cleanup(store, target)
        end
    end
end
