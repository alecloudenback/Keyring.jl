# Usage

## Save and read an entry

Choose a **target** that identifies your application and service, and a
**username** that identifies the account. Together they name one entry.
The following examples use fake values and write to your OS credential store.
Choose an unused target so you can safely remove it at the end.

```julia
using Keyring

target = "keyring-demo/github"
set_credential(target, "alice", "first-token")
set_credential(target, "bob", "second-token")

credential = get_credential(target, "alice")
credential.username                # "alice"
credential.secret == "first-token" # true
```

Use the [GitHub example](github.md) to enter a real token without putting it
in your source code. Keyring masks a credential when displaying it, but reading
or printing `credential.secret` exposes the value as a string.

## Handle a missing entry

A missing pair returns `nothing`. Check for it before accessing the secret.

```julia
credential = get_credential(target, "carol")
if isnothing(credential)
    println("No token saved for carol")
end
```

If the OS refuses access or the store is unavailable, Keyring throws
[`CredentialError`](@ref) instead. Inspect `err.operation`, `err.reason` and
`err.code` to decide how to respond. A failed read is no reason to overwrite
an existing entry.

## Replace one token

Save the new value under the same pair. Bob's token stays in place.

```julia
set_credential(target, "alice", "replacement-token")
get_credential(target, "alice").secret == "replacement-token"  # true
get_credential(target, "bob").secret == "second-token"         # true
```

## Work with a temporary buffer

Use `get_credential` when a library requires a string. Julia strings cannot be
wiped. If your code can work with a buffer, prefer [`with_credential`](@ref).
For example, check whether Alice has a nonempty token without making a string.

```julia
result = with_credential(target, "alice") do credential
    return !isempty(credential.secret)
end

result == Some(true)  # true
```

Julia passes the `do` block as a function. Keyring calls it only when the
entry exists and wipes the borrowed buffer when the block exits, even if it
throws. Keep the buffer inside the block. Any copies you make are yours to clear.

| Result | Meaning |
| --- | --- |
| `Some(true)` | The token has content. |
| `Some(false)` | The token is empty. |
| `nothing` | No entry matched, so the block never ran. |

If your block returns `nothing`, the result is `Some(nothing)`. That tells you
the block ran.

## Remove the demo entries

```julia
delete_credential(target, "alice")  # true
delete_credential(target, "alice")  # false, already gone
delete_credential(target, "bob")    # true
```

## Platform differences

A target and a username together identify one entry. Keyring compares both
exactly, so `GitHub` and `github` are different targets. Saving, reading or
deleting one pair never changes another. `"alice"` and `"bob"` can each have an
entry under `"keyring-demo/github"` on every system.

| | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Store | Credential Manager, generic credentials | Default file-based keychain, generic passwords | Secret Service, default collection |
| Entry name | `keyring.jl/v2/<target>!<username>` | Service `<target>`, account `<username>` | Attributes `target` and `username` under the schema `io.github.alecloudenback.Keyring` |

Windows ignores case in entry names. To preserve case, Keyring keeps lowercase
ASCII letters, digits and `-._/:@` and encodes every other byte as `%xx`.
Alice's demo entry is saved as
`keyring.jl/v2/keyring-demo/github!alice`. Entries persist across logins for the
same user on the same computer.

Windows accepts a secret of up to 2,560 bytes in UTF-16, a username of up to 513
UTF-16 code units and an entry name of up to 32,767 characters. Larger values
throw `CredentialError` with reason `:too_large`.

### Linux

Keyring talks to the [Secret Service](https://specifications.freedesktop.org/secret-service/latest/)
that your desktop provides, such as GNOME Keyring, KWallet or KeePassXC. It
needs the system library `libsecret-1.so.0` and a D-Bus session. Most desktop
sessions have both. If the library, the session bus or
the service is missing, calls throw `CredentialError` with reason `:unavailable`.
This is usual over SSH and in containers.

Entries appear in your password manager as `Keyring.jl: <target> (<username>)`.
The service may ask you to unlock your keyring. If an entry stays locked, calls
throw with reason `:interaction_required`. If you dismiss a prompt, the save or
deletion fails, in most cases with reason `:cancelled`. Dismissing the prompt
that creates your first keyring fails with reason `:native`.

New entries go to the default collection. If you later change the default,
Keyring keeps updating an existing entry where it is. Should the same pair ever
exist in two collections, reading or saving it throws with reason `:malformed`.
One call to `delete_credential` removes every copy, after which you can save the
pair again. If removing a copy fails, the call throws and the copies already
removed stay removed.

If the service restarts while Julia is running, the next call can fail with
reason `:native` or `:unavailable`. Keyring then reconnects, so try the call again.

### Entries saved by other programs

On Windows the default store only sees entries that Keyring 2 saved. For a
plain target name, pass the plain store as the first argument. Use it only
when the other program stores the secret as UTF-16LE text, as Keyring 1 did.
[Windows lets each program choose its own format](https://learn.microsoft.com/en-us/windows/win32/api/wincred/ns-wincred-credentialw#members).
Reading another format can return the wrong secret without an error.

```julia
plain = Keyring.Windows.PlainCredentialManager()
get_credential(plain, "some-program/target", "alice")
```

Windows keeps one such entry per target. The plain store returns it only if the
target spelling and the username both match exactly. `set_credential` throws
`CredentialError` with reason `:conflict` when the target already holds a
different username or spelling. Delete that entry first if you mean to replace
it. Windows checks the entry separately from the write or deletion. Avoid
changing the same plain target from two processes at once. Entries without
a username never match.

On macOS, generic passwords that other programs saved in the default keychain
with the same service and account are ordinary entries. macOS may ask you to
allow access.

On Linux the default store only sees entries saved under Keyring's schema.
