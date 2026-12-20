@testset "Windows ABI and encoding" begin
    @test sizeof(Windows.CREDENTIALW) == (Sys.WORD_SIZE == 64 ? 80 : 52)
    for text in ("", "a🔑b🔑", "a"^1280, "🔑"^640)
        Windows.with_encoded_write("service", "user", collect(codeunits(text))) do record
            GC.gc()
            @test record.size == sizeof(transcode(UInt16, text))
            @test unsafe_string(record.target, 7) == "service"
            name = Windows.wide_identifier(record.username, Windows.MAX_USERNAME_LENGTH, :read)
            c = Keyring.decoded("service", name, Windows.decode_blob(record))
            try
                @test c.username == "user"
                @test isequal(read(c.secret, String), text)
            finally
                Base.shred!(c.secret)
            end
        end
    end
    @test_throws CredentialError Windows.with_encoded_write(error, "s", "u", fill(0x61, 1281))
    @test Windows.with_encoded_write(Returns(true), "s", "u"^Windows.MAX_USERNAME_LENGTH, UInt8[])
    @test_throws CredentialError(:write, :too_large) Windows.with_encoded_write(
        error, "s", "u"^(Windows.MAX_USERNAME_LENGTH + 1), UInt8[])
end

@testset "Windows record names" begin
    name = Windows.record_name
    @test name("my-script/github", "alice") == "keyring.jl/v2/my-script/github!alice"
    @test name("GitHub", "a!b%") == "keyring.jl/v2/%47it%48ub!a%21b%25"
    @test name("é", "🔑") == "keyring.jl/v2/%c3%a9!%f0%9f%94%91"

    # Windows ignores case when matching. No two pairs may share a folded name.
    alphabet = collect("aAbB/!%:@. é́€𝒳ßſKKk4")
    text() = String(rand(alphabet, rand(1:4)))
    pairs = unique!([(text(), text()) for _ in 1:20_000])
    names = [name(t, u) for (t, u) in pairs]
    @test allunique(names)
    @test all(n -> all(c -> isascii(c) && !isuppercase(c) && isprint(c), n), names)
    @test allunique(uppercase.(names))

    room = Windows.MAX_TARGET_LENGTH - ncodeunits(Windows.PREFIX) - 2
    @test ncodeunits(name("a"^room, "b")) == Windows.MAX_TARGET_LENGTH
    @test_throws CredentialError(:convert, :too_large) name("a"^(room + 1), "b")
    @test_throws CredentialError(:convert, :too_large) name("A"^(room ÷ 3 + 1), "b")

    # The plain store must not reach the default store's records.
    @test Windows.plain_name("git:https://github.com") == "git:https://github.com"
    @test Windows.plain_name("keyring.jl/v1/x") == "keyring.jl/v1/x"
    for reserved in (name("github", "alice"), uppercase(name("github", "alice")),
                     "Keyring.JL/v2/", "Keyring.jl/v2/x", "keyrıng.jl/v2/x",
                     "\u212aeyr\u0131ng.jl/v2/x")
        @test_throws CredentialError(:validate, :invalid_identifier) Windows.plain_name(reserved)
    end

    # Windows counts a target in UTF-16 code units.
    @test Windows.plain_name("a"^Windows.MAX_TARGET_LENGTH) == "a"^Windows.MAX_TARGET_LENGTH
    for long in ("a"^(Windows.MAX_TARGET_LENGTH + 1), "🔑"^(Windows.MAX_TARGET_LENGTH ÷ 2 + 1))
        @test_throws CredentialError(:convert, :too_large) Windows.plain_name(long)
    end
end

@testset "Windows read ownership" begin
    # Exercise the native allocation boundary with caller-owned memory. Check
    # the blob at release time, before the pointer would become invalid.
    function fixture(f, units; size=sizeof(units), operation=:read, anonymous=false)
        target = UInt16[0x73, 0]
        user = UInt16[0x75, 0]
        GC.@preserve target user units begin
            blob = isempty(units) ? C_NULL : Ptr{UInt8}(pointer(units))
            account = anonymous ? C_NULL : pointer(user)
            owned = Ref(Windows.CREDENTIALW(0, Windows.GENERIC, pointer(target), C_NULL,
                (0, 0), size, blob, Windows.LOCAL_MACHINE, 0, C_NULL, C_NULL, account))
            released = Ref(0)
            function release(ptr)
                released[] += 1
                if size <= min(sizeof(units), Windows.MAX_BLOB_BYTES)
                    @test all(iszero, view(reinterpret(UInt8, units), 1:size))
                end
            end
            GC.@preserve owned begin
                ptr = Base.unsafe_convert(Ptr{Windows.CREDENTIALW}, owned)
                try
                    return Windows.with_owned_record(f, ptr, operation, release)
                finally
                    @test released[] == 1
                end
            end
        end
    end

    function read_fixture(units; kwargs...)
        name, bytes = fixture(units; kwargs...) do record
            username = Windows.wide_identifier(record.username, Windows.MAX_USERNAME_LENGTH, :read)
            return username, Windows.decode_blob(record)
        end
        return Keyring.decoded("s", name, bytes)
    end

    for units in (UInt16[0x61, 0], UInt16[])
        expected = isempty(units) ? "" : "a"
        c = read_fixture(units)
        try
            @test isequal(read(c.secret, String), expected)
        finally
            Base.shred!(c.secret)
        end
    end
    for units in (UInt16[0xd800], UInt16[0x61, 0, 0], UInt16[0, 1])
        @test_throws CredentialError read_fixture(units)
    end
    @test_throws CredentialError read_fixture(UInt16[0x61]; anonymous=true)
    @test_throws CredentialError read_fixture(UInt16[]; size=2)
    odd = UInt16[0x6161]
    @test_throws CredentialError read_fixture(odd; size=1)
    @test reinterpret(UInt8, odd)[2] == 0x61  # guard byte beyond the declared size
    oversized = fill(UInt16(0x61), Windows.MAX_BLOB_BYTES ÷ 2 + 1)
    @test_throws CredentialError read_fixture(oversized)
    @test all(==(0x61), oversized)  # never write using an out-of-range size

    # The plain store matches the stored spelling and username exactly.
    holds(target, username; kwargs...) = fixture(UInt16[0x61]; operation=:write, kwargs...) do record
        Windows.holds(record, target, username, :write)
    end
    @test holds("s", "u")
    @test !holds("S", "u")
    @test !holds("s", "U")
    @test !holds("s", "u"; anonymous=true)
    @test_throws InterruptException fixture(UInt16[0x61]; operation=:delete) do _
        throw(InterruptException())
    end
end
