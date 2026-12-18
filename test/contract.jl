mutable struct FixtureStore <: Keyring.AbstractCredentialStore
    record::Union{Nothing,Tuple{String,String,Vector{UInt8}}}
    failure::Union{Nothing,Symbol}
    last_write::Vector{UInt8}
end

function Keyring.write_credential(store::FixtureStore, target, username, bytes)
    store.last_write = bytes
    isnothing(store.failure) || throw(CredentialError(:write, store.failure))
    store.record = (target, username, copy(bytes))
    return 0  # A successful backend can return a native status.
end

function Keyring.read_credential(store::FixtureStore, target, username)
    isnothing(store.failure) || throw(CredentialError(:read, store.failure))
    isnothing(store.record) && return nothing
    service, account, bytes = store.record
    service == target || return nothing
    isnothing(username) || username == account || return nothing
    return account, copy(bytes)
end

function Keyring.remove_credential(store::FixtureStore, target, username)
    isnothing(store.failure) || throw(CredentialError(:delete, store.failure))
    isnothing(store.record) && return false
    service, account, _ = store.record
    (target, username) == (service, account) || return false
    store.record = nothing
    return true
end

function test_contract(store, target)
    @test isnothing(get_credential(store, target))
    @test isnothing(with_credential(error, store, target))
    account = "fixture-\"α\""
    for value in ("  \t🔑b🔑 \n", "", "replacement")
        @test isnothing(set_credential(store, SubString(target), SubString(account), SubString(value)))
        c = get_credential(store, target; username=account)
        @test c.target == target
        @test c.username == account
        @test isequal(c.secret, value)
        @test isnothing(get_credential(store, target; username="different"))
        borrowed = Ref{Base.SecretBuffer}()
        result = with_credential(store, target) do scoped
            borrowed[] = scoped.secret
            @test isequal(read(scoped.secret, String), value)
            nothing
        end
        @test result === Some(nothing)
        @test isempty(borrowed[])
        @test Base.isshredded(borrowed[])
    end
    input = Base.SecretBuffer("scoped")
    try
        seek(input, 2)
        set_credential(store, target, account, input)
        @test position(input) == 2
        @test !isempty(input)
    finally
        Base.shred!(input)
    end
    @test_throws CredentialError set_credential(store, target, account, "bad\0input")
    @test isequal(get_credential(store, target).secret, "scoped")
    @test with_credential(c -> bytesavailable(c.secret), store, target) === Some(6)
    @test with_credential(c -> Some(nothing), store, target) === Some(Some(nothing))
    borrowed = Ref{Base.SecretBuffer}()
    @test_throws InterruptException with_credential(store, target) do c
        borrowed[] = c.secret
        throw(InterruptException())
    end
    @test Base.isshredded(borrowed[])

    @test !delete_credential(store, target, "another-account")
    @test isequal(get_credential(store, target).secret, "scoped")
    @test delete_credential(store, SubString(target), SubString(account))
    @test !delete_credential(store, target, account)
    @test isnothing(get_credential(store, target))
end

@testset "Shared store contract" begin
    store = FixtureStore(nothing, nothing, UInt8[])
    test_contract(store, "service")
    @test all(iszero, store.last_write)
    @test isnothing(set_credential(store, "service", "fixture", "scoped"))
    for reason in (:denied, :cancelled, :interaction_required, :unavailable)
        store.failure = reason
        @test_throws CredentialError get_credential(store, "service")
        @test_throws CredentialError set_credential(store, "service", "fixture", "marker")
        @test_throws CredentialError delete_credential(store, "service", "fixture")
        @test all(iszero, store.last_write)
    end
    store.failure = nothing
    @test isequal(get_credential(store, "service").secret, "scoped")
    for invalid in ("", "marker\0", String(UInt8[0xff]))
        @test_throws CredentialError get_credential(store, invalid)
        @test_throws CredentialError delete_credential(store, "service", invalid)
        @test_throws CredentialError delete_credential(store, invalid, "fixture")
        @test_throws CredentialError set_credential(store, "service", invalid, "secret")
    end
    @test_throws CredentialError set_credential(store, "service", "account", String(UInt8[0xff]))
    if Sys.islinux()
        @test_throws CredentialError get_credential("service")
    end
end

@testset "Redaction" begin
    store = FixtureStore(nothing, nothing, UInt8[])
    set_credential(store, "marker-service", "marker-account", "marker-secret")
    c = get_credential(store, "marker-service")
    @test !occursin("marker", repr(c))
    @test !occursin("marker", repr("text/plain", c))
    err = try
        set_credential(store, "marker-service", "marker-user", "marker-secret\0")
    catch e
        e
    end
    @test err isa CredentialError
    @test !occursin("marker", sprint(showerror, err))
    @test !occursin("marker", repr(err))
end

@testset "Native status translation" begin
    for (table, code, reason) in (
        (Windows.STATUS_REASONS, UInt32(5), :denied),
        (Windows.STATUS_REASONS, UInt32(1223), :cancelled),
        (Windows.STATUS_REASONS, UInt32(1312), :unavailable),
        (Mac.STATUS_REASONS, -128, :cancelled),
        (Mac.STATUS_REASONS, -25293, :denied),
        (Mac.STATUS_REASONS, -25308, :interaction_required),
        (Mac.STATUS_REASONS, -25299, :conflict),
        (Mac.STATUS_REASONS, -25307, :unavailable),
        (Mac.STATUS_REASONS, -50, :native),
    )
        @test isnothing(Keyring.check_status(table, :read, 0))
        @test_throws CredentialError(:delete, reason, code) Keyring.check_status(table, :delete, code)
    end
    for operation in (:open, :read, :convert)
        @test_throws CredentialError(operation, :unavailable) Mac.own!(Mac.CFRef[], C_NULL, operation)
    end
end
