@testset "Secret Service without a session" begin
    for (domain, code, reason) in ((:secret, 2, :interaction_required), (:secret, 1, :native),
                                   (:io, 19, :cancelled), (:io, 14, :denied), (:io, 0, :unavailable),
                                   (:io, 36, :native),
                                   (:dbus, 9, :denied), (:dbus, 2, :unavailable), (:dbus, 19, :native),
                                   (:dbus, 12, :unavailable), (:dbus, 20, :unavailable),
                                   (:dbus, 23, :unavailable), (:dbus, 34, :unavailable),
                                   (:dbus, 22, :native), (:dbus, 35, :native),
                                   (:secret, 3, :native), (:other, 2, :native))
        @test Linux.reason(domain, Cint(code)) == reason
    end

    # Walk a list the way libsecret returns one.
    payload = [Ptr{Cvoid}(8), Ptr{Cvoid}(16), Ptr{Cvoid}(24)]
    nodes = Vector{Linux.GList}(undef, 3)
    GC.@preserve nodes begin
        for i in 1:3
            next = i == 3 ? Ptr{Linux.GList}(C_NULL) : pointer(nodes, i + 1)
            prev = i == 1 ? Ptr{Linux.GList}(C_NULL) : pointer(nodes, i - 1)
            nodes[i] = Linux.GList(payload[i], next, prev)
        end
        @test Linux.elements(pointer(nodes)) == payload
    end
    @test isempty(Linux.elements(Ptr{Linux.GList}(C_NULL)))

    @test isnothing(Linux.single(Ptr{Cvoid}[], :read))
    @test Linux.single(payload[1:1], :read) == payload[1]
    @test_throws CredentialError(:write, :malformed) Linux.single(payload, :write)
    @test sizeof(Linux.GError) == 8 + sizeof(Ptr)
end

if Sys.islinux() && get(ENV, "KEYRING_NATIVE_TESTS", "") == "true"
    @testset "Secret Service on a disposable Linux runner" begin
        store = Linux.SecretService()
        @test Keyring.default_credential_store() === store
        target = "org.keyringjl.tests." * string(rand(UInt128), base=16)
        try
            test_contract(store, target)
            test_independent_pairs(store, target)
        finally
            cleanup(store, target)
        end

        # An item that another program saved with the same attribute names
        # has a different schema. Keyring must neither read nor remove it.
        tool = Sys.which("secret-tool")
        @test !isnothing(tool)
        if !isnothing(tool)
            lookup() = chomp(read(`$tool lookup target $target username alice`, String))
            try
                run(pipeline(`$tool store --label=foreign target $target username alice`;
                             stdin=IOBuffer("foreign")))
                @test lookup() == "foreign"
                @test isnothing(get_credential(target, "alice"))
                @test !delete_credential(target, "alice")
                set_credential(target, "alice", "ours")
                @test isequal(get_credential(target, "alice").secret, "ours")
                @test delete_credential(target, "alice")
                @test isnothing(get_credential(target, "alice"))
                @test lookup() == "foreign"
            finally
                run(ignorestatus(`$tool clear target $target username alice`))
                cleanup(store, target)
            end

            # The same pair in two collections, as after a change of default.
            # GNOME Keyring always has a session collection beside the default.
            ours = `xdg:schema $(Linux.SCHEMA) target $target username bob`
            session = "/org/freedesktop/secrets/collection/session"
            save(secret, place...) = run(pipeline(`$tool store --label=copy $place $ours`;
                                                  stdin=IOBuffer(secret)))
            try
                save("elsewhere", "--collection=$session")
                @test isequal(get_credential(target, "bob").secret, "elsewhere")
                set_credential(target, "bob", "updated")
                @test isequal(get_credential(target, "bob").secret, "updated")
                save("second")
                @test_throws CredentialError(:read, :malformed) get_credential(target, "bob")
                @test_throws CredentialError(:write, :malformed) set_credential(target, "bob", "third")
                @test delete_credential(target, "bob")
                @test isnothing(get_credential(target, "bob"))
                @test !success(`$tool lookup $ours`)
            finally
                run(ignorestatus(`$tool clear $ours`))
            end
        end
    end
end
