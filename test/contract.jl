mutable struct FixtureStore <: Keyring.AbstractCredentialStore
    records::Dict{Tuple{String,String},Vector{UInt8}}
    failure::Union{Nothing,Symbol}
    last_write::Vector{UInt8}
end

FixtureStore() = FixtureStore(Dict(), nothing, UInt8[])

function Keyring.write_credential(store::FixtureStore, target, username, bytes)
    store.last_write = bytes
    isnothing(store.failure) || throw(CredentialError(:write, store.failure))
    store.records[(target, username)] = copy(bytes)
    return 0  # A successful backend can return a native status.
end

function Keyring.read_credential(store::FixtureStore, target, username)
    isnothing(store.failure) || throw(CredentialError(:read, store.failure))
    bytes = get(store.records, (target, username), nothing)
    return isnothing(bytes) ? nothing : copy(bytes)
end

function Keyring.remove_credential(store::FixtureStore, target, username)
    isnothing(store.failure) || throw(CredentialError(:delete, store.failure))
    return !isnothing(pop!(store.records, (target, username), nothing))
end

secret_of(store, target, username) = get_credential(store, target, username).secret

# One pair: what every store guarantees, including one that holds a single
# username per target.
function test_contract(store, target)
    account = "fixture-\"α\""
    @test isnothing(get_credential(store, target, account))
    @test isnothing(with_credential(error, store, target, account))
    for value in ("  \t🔑b🔑 \n", "", "replacement")
        @test isnothing(set_credential(store, SubString(target), SubString(account), SubString(value)))
        c = get_credential(store, target, account)
        @test c.target == target
        @test c.username == account
        @test isequal(c.secret, value)
        @test isnothing(get_credential(store, target, "different"))
        borrowed = Ref{Base.SecretBuffer}()
        result = with_credential(store, target, account) do scoped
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
    @test isequal(secret_of(store, target, account), "scoped")
    @test with_credential(c -> bytesavailable(c.secret), store, target, account) === Some(6)
    @test with_credential(c -> Some(nothing), store, target, account) === Some(Some(nothing))
    borrowed = Ref{Base.SecretBuffer}()
    @test_throws InterruptException with_credential(store, target, account) do c
        borrowed[] = c.secret
        throw(InterruptException())
    end
    @test Base.isshredded(borrowed[])

    @test !delete_credential(store, target, "another-account")
    @test isequal(secret_of(store, target, account), "scoped")
    @test delete_credential(store, SubString(target), SubString(account))
    @test !delete_credential(store, target, account)
    @test isnothing(get_credential(store, target, account))
end

# Pairs that differ in either identifier, including only by case, Unicode
# normalization or characters an encoding might treat specially.
function distinct_pairs(target)
    nfc, nfd = "caf\u00e9", "cafe\u0301"
    return [(target, "alice"), (target, "bob"), (target, "Alice"), (uppercase(target), "alice"),
            (target, nfc), (target, nfd), (target * nfc, "alice"), (target * nfd, "alice"),
            (target * "!a", "b"), (target, "a!b"), (target * "%21a", "b"), (target, "100%"),
            (target * "/a", "b"), (target, "a/b")]
end

# Many pairs: an operation on one never changes another. Call `cleanup` on
# native stores even if an assertion throws.
function test_independent_pairs(store, target)
    pairs = distinct_pairs(target)
    @test allunique(pairs)
    for (i, (t, u)) in enumerate(pairs)
        @test isnothing(get_credential(store, t, u))
        set_credential(store, t, u, "secret-$i")
    end
    for (i, (t, u)) in enumerate(pairs)
        @test isequal(secret_of(store, t, u), "secret-$i")
    end
    set_credential(store, pairs[1]..., "replaced")
    @test delete_credential(store, pairs[2]...)
    @test !delete_credential(store, pairs[2]...)
    @test isnothing(get_credential(store, pairs[2]...))
    @test isequal(secret_of(store, pairs[1]...), "replaced")
    for (i, (t, u)) in enumerate(pairs)
        i > 2 || continue
        @test isequal(secret_of(store, t, u), "secret-$i")
        @test delete_credential(store, t, u)
    end
    @test delete_credential(store, pairs[1]...)
    @test all(((t, u),) -> isnothing(get_credential(store, t, u)), pairs)
end

function cleanup(store, target)
    for (t, u) in distinct_pairs(target)
        try
            delete_credential(store, t, u)
        catch
        end
    end
    delete_credential(store, target, "fixture-\"α\"")
end

@testset "Shared store contract" begin
    store = FixtureStore()
    test_contract(store, "service")
    test_independent_pairs(store, "service")
    @test isempty(store.records)
    @test all(iszero, store.last_write)
    @test isnothing(set_credential(store, "service", "fixture", "scoped"))
    for reason in (:denied, :cancelled, :interaction_required, :unavailable)
        store.failure = reason
        @test_throws CredentialError get_credential(store, "service", "fixture")
        @test_throws CredentialError set_credential(store, "service", "fixture", "marker")
        @test_throws CredentialError delete_credential(store, "service", "fixture")
        @test all(iszero, store.last_write)
    end
    store.failure = nothing
    @test isequal(secret_of(store, "service", "fixture"), "scoped")
    for invalid in ("", "marker\0", String(UInt8[0xff]))
        @test_throws CredentialError get_credential(store, invalid, "fixture")
        @test_throws CredentialError get_credential(store, "service", invalid)
        @test_throws CredentialError delete_credential(store, "service", invalid)
        @test_throws CredentialError delete_credential(store, invalid, "fixture")
        @test_throws CredentialError set_credential(store, "service", invalid, "secret")
    end
    @test_throws CredentialError set_credential(store, "service", "account", String(UInt8[0xff]))
    # The username is part of the key. A target alone names nothing.
    @test_throws MethodError get_credential(store, "service")
    @test_throws MethodError with_credential(identity, store, "service")
end

@testset "Stores for other systems" begin
    Sys.iswindows() || @test_throws CredentialError(:open, :unsupported) Windows.WindowsCredentialManager()
    Sys.iswindows() || @test_throws CredentialError(:open, :unsupported) Windows.PlainCredentialManager()
    Sys.isapple() || @test_throws CredentialError(:open, :unsupported) Mac.MacCredentialManager()
    Sys.islinux() || @test_throws CredentialError(:open, :unsupported) Linux.SecretService()
    if !(Sys.iswindows() || Sys.isapple() || Sys.islinux())
        @test_throws CredentialError(:open, :unsupported) Keyring.default_credential_store()
    end
end

@testset "Redaction" begin
    store = FixtureStore()
    set_credential(store, "marker-service", "marker-account", "marker-secret")
    c = get_credential(store, "marker-service", "marker-account")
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
    for operation in (:read, :write, :delete)
        @test_throws CredentialError(operation, :native, 0) Windows.throw_failure(operation, UInt32(0))
    end
    for (code, reason) in ((5, :denied), (1223, :cancelled), (1312, :unavailable))
        @test_throws CredentialError(:write, reason, code) Windows.throw_failure(:write, UInt32(code))
    end
    @test isnothing(Mac.check_status(:read, 0))
    for (code, reason) in ((-128, :cancelled), (-25293, :denied), (-25308, :interaction_required),
                           (-25299, :conflict), (-25307, :unavailable), (-50, :native))
        @test_throws CredentialError(:delete, reason, code) Mac.check_status(:delete, code)
    end
    for operation in (:open, :read, :convert)
        @test_throws CredentialError(operation, :unavailable) Mac.own!(Mac.CFRef[], C_NULL, operation)
    end
end
