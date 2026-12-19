# Migrating from 1.x

Every function now takes both the target and the username.
`get_credential(target)` is a `MethodError`. Check misses with `isnothing`.
Version 1 on Windows already returned `nothing` despite documenting
`Some(nothing)`. The undefined `get_password` and `set_password` exports are gone.
Unsupported systems now throw `CredentialError`. The platform modules are
available as `Keyring.Windows` and `Keyring.Mac`. Use nonempty UTF-8 identifiers
and UTF-8 secrets without embedded NULs.

Version 1 saved each Windows entry under its plain target name. Version 2 will
not find those entries until you copy them. Run this once per entry while no
other program is changing it. You can look up the username in Credential
Manager or with `cmdkey /list`.

```julia
using Keyring

target, username = "my-target", "alice"
plain = Keyring.Windows.PlainCredentialManager()

if !isnothing(with_credential(_ -> true, target, username))
    error("This entry was already copied")
end
copied = with_credential(plain, target, username) do old
    set_credential(target, username, old.secret)
end
isnothing(copied) && error("No version 1 entry has exactly this target and username")
```

The version 1 entry stays in place. Once the new entry works, remove the old
one with `delete_credential(plain, target, username)`. Version 1 could cut
short a secret that contained emoji or other characters outside the Basic
Multilingual Plane. Save such a secret again from its source.
