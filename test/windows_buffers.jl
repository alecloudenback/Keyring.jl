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

    spelling = fixture(UInt16[0x61]; operation=:write, anonymous=true) do record
        Windows.wide_identifier(record.target, Windows.MAX_TARGET_LENGTH, :write)
    end
    @test spelling == "s"
    @test_throws InterruptException fixture(UInt16[0x61]; operation=:delete) do _
        throw(InterruptException())
    end
end
