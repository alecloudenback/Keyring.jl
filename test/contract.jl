mutable struct FixtureStore <: Keyring.AbstractCredentialStore
    record::Union{Nothing,Tuple{String,String,Vector{UInt8}}}
    failure::Union{Nothing,Symbol}
    last_write::Vector{UInt8}
end

function Keyring.write_credential(store::FixtureStore, target, username, bytes)
    store.last_write = bytes
    isnothing(store.failure) || throw(CredentialError(:write, store.failure))
    store.record = (target, username, copy(bytes))
    return nothing
end

function Keyring.read_credential(store::FixtureStore, target, username)
    isnothing(store.failure) || throw(CredentialError(:read, store.failure))
    isnothing(store.record) && return nothing
    service, account, bytes = store.record
    service == target || return nothing
    isnothing(username) || username == account || return nothing
    return Keyring.decoded(service, account, copy(bytes))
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
end

@testset "Shared store contract" begin
    store = FixtureStore(nothing, nothing, UInt8[])
    test_contract(store, "service")
    @test all(iszero, store.last_write)
    for reason in (:denied, :cancelled, :locked, :ambiguous)
        store.failure = reason
        @test_throws CredentialError get_credential(store, "service")
        @test_throws CredentialError set_credential(store, "service", "fixture", "marker")
        @test all(iszero, store.last_write)
    end
    store.failure = nothing
    @test isequal(get_credential(store, "service").secret, "scoped")
    for invalid in ("", "marker\0", String(UInt8[0xff]))
        @test_throws CredentialError get_credential(store, invalid)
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

# A backend must signal failure by throwing. A stray false used to look like success.
struct UnexpectedResult <: Keyring.AbstractCredentialStore end
Keyring.write_credential(::UnexpectedResult, target, username, bytes) = false

@testset "Diagnostics never contain credential values" begin
    @test_throws CredentialError set_credential(UnexpectedResult(), "s", "u", "marker")
    mktemp() do _, output
        logs, _ = Test.collect_test_logs(; min_level=Base.CoreLogging.Debug) do
            redirect_stdio(stdout=output, stderr=output) do
                store = FixtureStore(nothing, nothing, UInt8[])
                for failure in (nothing, :denied, :cancelled)
                    store.failure = failure
                    for value in ("marker", "marker\0")
                        try
                            set_credential(store, "marker-target", "marker-user", value)
                            show(stdout, get_credential(store, "marker-target"))
                        catch err
                            err isa CredentialError || rethrow()
                            showerror(stderr, err)
                        end
                    end
                end
            end
        end
        seekstart(output)
        @test !occursin("marker", read(output, String))
        @test !occursin("marker", repr(logs))
    end
end
