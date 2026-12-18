@testset "Windows ABI and encoding" begin
    @test sizeof(Windows.CREDENTIALW) == (Sys.WORD_SIZE == 64 ? 80 : 52)
    for text in ("", "a🔑b🔑", "a"^1280, "🔑"^640)
        Windows.with_record("service", "user", collect(codeunits(text))) do record
            GC.gc()
            @test record.size == sizeof(transcode(UInt16, text))
            @test unsafe_string(record.target, 7) == "service"
            name = Windows.wide_identifier(record.username, Windows.MAX_USERNAME_LENGTH, :read)
            c = Keyring.decoded("service", name, Windows.secret_bytes(record))
            try
                @test c.username == "user"
                @test isequal(read(c.secret, String), text)
            finally
                Base.shred!(c.secret)
            end
        end
    end
    @test_throws CredentialError Windows.with_record(error, "s", "u", fill(0x61, 1281))

    # Synthetic records cover the Windows wire format even on non-Windows CI.
    user = UInt16[0x75, 0]
    function fixture(f, units, size=sizeof(units))
        GC.@preserve user units begin
            record = Windows.CREDENTIALW(0, Windows.GENERIC, C_NULL, C_NULL, (0, 0), size,
                Ptr{UInt8}(pointer(units)), Windows.LOCAL_MACHINE, 0, C_NULL, C_NULL, pointer(user))
            owned = Ref(record)
            released = Ref(0)
            GC.@preserve owned begin
                ptr = Base.unsafe_convert(Ptr{Windows.CREDENTIALW}, owned)
                function consume()
                    username, bytes = Windows.consume_record(ptr, :read, _ -> released[] += 1) do r, name
                        return name, Windows.secret_bytes(r)
                    end
                    return Keyring.decoded("service", username, bytes)
                end
                f(consume)
                @test released[] == 1
            end
        end
    end
    fixture(UInt16[0x61, 0]) do consume
        c = consume()
        try
            @test isequal(read(c.secret, String), "a")
        finally
            Base.shred!(c.secret)
        end
    end
    for units in (UInt16[0xd800], UInt16[0x61, 0, 0], UInt16[0, 1])
        fixture(units) do consume
            @test_throws CredentialError consume()
        end
    end
    for n in (1, 2562)
        fixture(UInt16[0x61], n) do consume
            @test_throws CredentialError consume()
        end
    end
end
