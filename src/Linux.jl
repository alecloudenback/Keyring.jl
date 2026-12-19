module Linux

import ..Keyring: AbstractCredentialStore, CredentialError,
                  read_credential, write_credential, remove_credential

const libsecret = "libsecret-1.so.0"
const libgobject = "libgobject-2.0.so.0"
const libglib = "libglib-2.0.so.0"

const SCHEMA = "io.github.alecloudenback.Keyring"
const SEARCH_ALL_AND_UNLOCK = Cint(1 << 1 | 1 << 2)
const IS_LOCKED = 2  # SECRET_ERROR_IS_LOCKED

"""
The freedesktop Secret Service, as provided by GNOME Keyring, KWallet or
KeePassXC, reached through the system's libsecret over the session D-Bus.

Each target and username pair is one item with the schema
`io.github.alecloudenback.Keyring` and the attributes `target` and `username`.
Only items with that schema match. New items go to the default collection, and
an existing item is updated in whichever collection holds it.

The service may prompt to unlock a collection. An item that stays locked throws
`CredentialError` with reason `:interaction_required`. A missing library, session
bus or service throws with reason `:unavailable`.
"""
struct SecretService <: AbstractCredentialStore
    function SecretService()
        Sys.islinux() || throw(CredentialError(:open, :unsupported))
        loaded = Base.Libc.Libdl.dlopen(libsecret; throw_error=false)
        isnothing(loaded) && throw(CredentialError(:open, :unavailable))
        new()
    end
end

struct GError
    domain::UInt32
    code::Cint
    message::Ptr{UInt8}
end

struct GList
    data::Ptr{Cvoid}
    next::Ptr{GList}
    prev::Ptr{GList}
end

# Errors from GLib and D-Bus mean the service could not be reached.
reason(from_libsecret, code) =
    !from_libsecret ? :unavailable : code == IS_LOCKED ? :interaction_required : :native

# Run a call that reports through a trailing GError**. The message can name
# items, so keep only the code.
function checked(f, operation)
    slot = Ref{Ptr{GError}}(C_NULL)
    result = f(slot)
    slot[] == C_NULL && return result
    err = unsafe_load(slot[])
    ccall((:g_error_free, libglib), Cvoid, (Ptr{GError},), slot[])
    domain = ccall((:secret_error_get_quark, libsecret), UInt32, ())
    throw(CredentialError(operation, reason(err.domain == domain, err.code), err.code))
end

# A false result without a GError is a rejected argument.
function succeed(f, operation)
    iszero(checked(f, operation)) && throw(CredentialError(operation, :native))
    return nothing
end

duplicate(text::String) = ccall((:g_strdup, libglib), Ptr{UInt8}, (Cstring,), text)
duplicate(::Nothing) = Ptr{UInt8}(C_NULL)

# A string table that owns copies of its keys and values.
function with_table(f, entries...)
    release = cglobal((:g_free, libglib))
    table = ccall((:g_hash_table_new_full, libglib), Ptr{Cvoid},
                  (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}),
                  cglobal((:g_str_hash, libglib)), cglobal((:g_str_equal, libglib)),
                  release, release)
    try
        for (key, value) in entries
            ccall((:g_hash_table_insert, libglib), Cvoid, (Ptr{Cvoid}, Ptr{UInt8}, Ptr{UInt8}),
                  table, duplicate(key), duplicate(value))
        end
        return f(table)
    finally
        ccall((:g_hash_table_unref, libglib), Cvoid, (Ptr{Cvoid},), table)
    end
end

# libsecret adds the schema name to every search and to every item it stores.
# A null attribute type is SECRET_SCHEMA_ATTRIBUTE_STRING.
function with_query(f, target, username)
    with_table("target" => nothing, "username" => nothing) do types
        schema = ccall((:secret_schema_newv, libsecret), Ptr{Cvoid},
                       (Cstring, Cint, Ptr{Cvoid}), SCHEMA, 0, types)
        try
            with_table("target" => target, "username" => username) do attributes
                return f((; schema, attributes, target, username))
            end
        finally
            ccall((:secret_schema_unref, libsecret), Cvoid, (Ptr{Cvoid},), schema)
        end
    end
end

# The service decides what a search matches, and some match loosely or add
# attributes of their own. Accept an item only if it names exactly this pair.
function holds(item, query)
    attributes = ccall((:secret_item_get_attributes, libsecret), Ptr{Cvoid}, (Ptr{Cvoid},), item)
    attributes == C_NULL && return false
    try
        expected = ("xdg:schema" => SCHEMA, "target" => query.target, "username" => query.username)
        return all(expected) do (key, text)
            value = ccall((:g_hash_table_lookup, libglib), Ptr{UInt8},
                          (Ptr{Cvoid}, Cstring), attributes, key)
            return value != C_NULL && unsafe_string(value) == text
        end
    finally
        ccall((:g_hash_table_unref, libglib), Cvoid, (Ptr{Cvoid},), attributes)
    end
end

function elements(list::Ptr{GList})
    items = Ptr{Cvoid}[]
    while list != C_NULL
        node = unsafe_load(list)
        push!(items, node.data)
        list = node.next
    end
    return items
end

# Yield every item saved for the pair, in any collection, after the service
# has tried to unlock them. libsecret ignores a failed unlock, so check.
function with_items(f, operation, query)
    list = checked(operation) do slot
        ccall((:secret_service_search_sync, libsecret), Ptr{GList},
              (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}, Cint, Ptr{Cvoid}, Ref{Ptr{GError}}),
              C_NULL, query.schema, query.attributes, SEARCH_ALL_AND_UNLOCK, C_NULL, slot)
    end
    try
        items = filter!(item -> holds(item, query), elements(list))
        for item in items
            locked = ccall((:secret_item_get_locked, libsecret), Cint, (Ptr{Cvoid},), item)
            iszero(locked) || throw(CredentialError(operation, :interaction_required))
        end
        return f(items)
    finally
        ccall((:g_list_free_full, libglib), Cvoid, (Ptr{GList}, Ptr{Cvoid}),
              list, cglobal((:g_object_unref, libgobject)))
    end
end

# Two items for one pair can arise when the default collection changes.
# Refuse to choose. Deleting the pair removes both.
function single(items, operation)
    length(items) > 1 && throw(CredentialError(operation, :malformed))
    return isempty(items) ? nothing : only(items)
end

function with_value(f, value)
    try
        return f(value)
    finally
        # libsecret wipes the value's memory when the last reference goes.
        ccall((:secret_value_unref, libsecret), Cvoid, (Ptr{Cvoid},), value)
    end
end

function read_credential(::SecretService, target, username)
    with_query(target, username) do query
        with_items(:read, query) do items
            item = single(items, :read)
            isnothing(item) && return nothing
            succeed(:read) do slot
                ccall((:secret_item_load_secret_sync, libsecret), Cint,
                      (Ptr{Cvoid}, Ptr{Cvoid}, Ref{Ptr{GError}}), item, C_NULL, slot)
            end
            value = ccall((:secret_item_get_secret, libsecret), Ptr{Cvoid}, (Ptr{Cvoid},), item)
            value == C_NULL && throw(CredentialError(:read, :malformed))
            with_value(value) do value
                size = Ref{Csize_t}(0)
                data = ccall((:secret_value_get, libsecret), Ptr{UInt8},
                             (Ptr{Cvoid}, Ref{Csize_t}), value, size)
                bytes = Vector{UInt8}(undef, size[])
                isempty(bytes) || unsafe_copyto!(pointer(bytes), data, length(bytes))
                return bytes
            end
        end
    end
end

function write_credential(::SecretService, target, username, bytes)
    with_query(target, username) do query
        # libsecret copies the bytes into memory it tries to lock and later wipes.
        value = ccall((:secret_value_new, libsecret), Ptr{Cvoid},
                      (Ptr{UInt8}, Cssize_t, Cstring), bytes, length(bytes), "text/plain")
        value == C_NULL && throw(CredentialError(:convert, :unavailable))
        with_value(value) do value
            with_items(:write, query) do items
                item = single(items, :write)
                succeed(:write) do slot
                    if isnothing(item)
                        ccall((:secret_service_store_sync, libsecret), Cint,
                              (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}, Ptr{UInt8}, Cstring, Ptr{Cvoid},
                               Ptr{Cvoid}, Ref{Ptr{GError}}),
                              C_NULL, query.schema, query.attributes, C_NULL,
                              "Keyring.jl: $target ($username)",
                              value, C_NULL, slot)
                    else
                        ccall((:secret_item_set_secret_sync, libsecret), Cint,
                              (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{Cvoid}, Ref{Ptr{GError}}),
                              item, value, C_NULL, slot)
                    end
                end
            end
        end
    end
    return nothing
end

function remove_credential(::SecretService, target, username)
    with_query(target, username) do query
        with_items(:delete, query) do items
            for item in items
                succeed(:delete) do slot
                    ccall((:secret_item_delete_sync, libsecret), Cint,
                          (Ptr{Cvoid}, Ptr{Cvoid}, Ref{Ptr{GError}}), item, C_NULL, slot)
                end
            end
            return !isempty(items)
        end
    end
end

end
