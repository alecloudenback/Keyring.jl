# Keep every Create/Copy result alive for the duration of one synchronous
# Keychain operation. Values obtained via Get and framework constants are borrowed.
const CF = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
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

function own!(owned, ref, operation=:convert)
    ref == C_NULL && throw(CredentialError(operation, :unavailable))
    push!(owned, ref)
    return ref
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

function checked(ref, expected, operation)
    ref == C_NULL && throw(CredentialError(operation, :malformed))
    ccall((:CFGetTypeID, CF), Culong, (CFRef,), ref) == expected || throw(CredentialError(operation, :malformed))
    return ref
end

function attribute(dict, name, operation)
    checked(dict, ccall((:CFDictionaryGetTypeID, CF), Culong, ()), operation)
    return ccall((:CFDictionaryGetValue, CF), CFRef, (CFRef, CFRef), dict, name)
end

function string_value(ref, operation)
    checked(ref, ccall((:CFStringGetTypeID, CF), Culong, ()), operation)
    n = ccall((:CFStringGetLength, CF), Clong, (CFRef,), ref)
    chars = Vector{UInt16}(undef, n)
    ccall((:CFStringGetCharacters, CF), Cvoid,
          (CFRef, NTuple{2,Clong}, Ptr{UInt16}), ref, (0, n), chars)
    text = transcode(String, chars)
    isvalid(text) && !occursin('\0', text) || throw(CredentialError(operation, :malformed))
    return text
end

function data_value(ref, operation)
    checked(ref, ccall((:CFDataGetTypeID, CF), Culong, ()), operation)
    n = ccall((:CFDataGetLength, CF), Clong, (CFRef,), ref)
    bytes = Vector{UInt8}(undef, n)
    if n > 0
        ccall((:CFDataGetBytes, CF), Cvoid,
              (CFRef, NTuple{2,Clong}, Ptr{UInt8}), ref, (0, n), bytes)
    end
    return bytes
end
