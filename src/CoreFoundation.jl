# Keep every Create/Copy result alive for the duration of one synchronous
# Keychain operation. Values obtained via Get and framework constants are borrowed.
const CF = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
const Security = "/System/Library/Frameworks/Security.framework/Security"
const CFRef = Ptr{Cvoid}
const UTF8 = UInt32(0x08000100)

function scoped(f)
    owned = CFRef[]
    try
        return f(owned)
    finally
        for ref in Iterators.reverse(owned)
            ccall((:CFRelease, CF), Cvoid, (CFRef,), ref)
        end
    end
end

function own!(owned, ref)
    ref == C_NULL && throw(CredentialError(:convert, :unavailable))
    push!(owned, ref)
    return ref
end

# cglobal needs a literal symbol. Resolve the pointer at runtime, never in a precompile cache.
macro sec(name)
    return :(unsafe_load(cglobal(($(QuoteNode(name)), Security), CFRef)))
end
cf_true() = unsafe_load(cglobal((:kCFBooleanTrue, CF), CFRef))

function cf_string(owned, text)
    own!(owned, ccall((:CFStringCreateWithBytes, CF), CFRef,
        (CFRef, Ptr{UInt8}, Clong, UInt32, UInt8),
        C_NULL, text, sizeof(text), UTF8, 0))
end

# The caller roots the Julia byte vector until the CFData has been released.
function cf_data(owned, bytes)
    no_free = unsafe_load(cglobal((:kCFAllocatorNull, CF), CFRef))
    own!(owned, ccall((:CFDataCreateWithBytesNoCopy, CF), CFRef,
        (CFRef, Ptr{UInt8}, Clong, CFRef), C_NULL, bytes, length(bytes), no_free))
end

function singleton(owned, item)
    callbacks = cglobal((:kCFTypeArrayCallBacks, CF))
    own!(owned, ccall((:CFArrayCreate, CF), CFRef,
        (CFRef, Ref{CFRef}, Clong, CFRef), C_NULL, Ref(item), 1, callbacks))
end

function dictionary(owned, entries...)
    keys = CFRef[name for (name, _) in entries]
    values = CFRef[value for (_, value) in entries]
    own!(owned, ccall((:CFDictionaryCreate, CF), CFRef,
        (CFRef, Ptr{CFRef}, Ptr{CFRef}, Clong, CFRef, CFRef),
        C_NULL, keys, values, length(keys), cglobal((:kCFTypeDictionaryKeyCallBacks, CF)),
        cglobal((:kCFTypeDictionaryValueCallBacks, CF))))
end

malformed() = throw(CredentialError(:read, :malformed))

function checked(ref, expected)
    ref == C_NULL && malformed()
    ccall((:CFGetTypeID, CF), Culong, (CFRef,), ref) == expected || malformed()
    return ref
end

function attribute(dict, name)
    checked(dict, ccall((:CFDictionaryGetTypeID, CF), Culong, ()))
    return ccall((:CFDictionaryGetValue, CF), CFRef, (CFRef, CFRef), dict, name)
end

function account_name(dict)
    ref = attribute(dict, @sec(kSecAttrAccount))
    checked(ref, ccall((:CFStringGetTypeID, CF), Culong, ()))
    n = ccall((:CFStringGetLength, CF), Clong, (CFRef,), ref)
    chars = Vector{UInt16}(undef, n)
    ccall((:CFStringGetCharacters, CF), Cvoid,
          (CFRef, NTuple{2,Clong}, Ptr{UInt16}), ref, (0, n), chars)
    text = transcode(String, chars)
    isvalid(text) && !occursin('\0', text) || malformed()
    return text
end

function secret_data(dict)
    ref = attribute(dict, @sec(kSecValueData))
    checked(ref, ccall((:CFDataGetTypeID, CF), Culong, ()))
    n = ccall((:CFDataGetLength, CF), Clong, (CFRef,), ref)
    bytes = Vector{UInt8}(undef, n)
    if n > 0
        ccall((:CFDataGetBytes, CF), Cvoid,
              (CFRef, NTuple{2,Clong}, Ptr{UInt8}), ref, (0, n), bytes)
    end
    return bytes
end
