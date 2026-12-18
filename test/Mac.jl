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

@testset "Keychain status handling" begin
    for (code, reason) in ((-128, :cancelled), (-25293, :denied), (-25308, :interaction_required),
                           (-25299, :conflict), (-25307, :unavailable), (-50, :native))
        err = try
            Mac.check_status(:read, code)
        catch e
            e
        end
        @test err isa CredentialError
        @test err.reason == reason
        @test err.code == code
    end
end

if get(ENV, "KEYRING_NATIVE_TESTS", "") == "true"
    @testset "Default Keychain on a disposable macOS runner" begin
        store = Mac.MacCredentialManager()
        target = "org.keyringjl.tests." * string(rand(UInt128), base=16)
        isnothing(get_credential(store, target)) || error("Fixture collision")
        first = "fixture-\"α\""
        second = "other"
        try
            test_contract(store, target)
            set_credential(target, second, "second secret")
            err = try
                get_credential(target)
            catch e
                e
            end
            @test err isa CredentialError
            @test err.reason == :ambiguous
            set_credential(target, first, "replacement")
            @test isequal(get_credential(target; username=second).secret, "second secret")
            @test isequal(get_credential(target; username=first).secret, "replacement")
            @test Mac.delete_credential(store, target, first)
            @test !Mac.delete_credential(store, target, first)
            @test get_credential(target).username == second
        finally
            try
                Mac.delete_credential(store, target, first)
            finally
                Mac.delete_credential(store, target, second)
            end
        end
        @test isnothing(get_credential(target))
    end
end
