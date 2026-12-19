# Keyring

[![Dev](https://img.shields.io/badge/docs-dev-blue.svg)](https://alecloudenback.github.io/Keyring.jl/dev/)
[![Build Status](https://github.com/alecloudenback/Keyring.jl/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/alecloudenback/Keyring.jl/actions/workflows/CI.yml?query=branch%3Amain)

Keyring stores passwords and API tokens in Windows Credential Manager or macOS
Keychain. Your Julia script can retrieve them later, even after you restart Julia.
Keyring requires Julia 1.10 or later and has no runtime package dependencies.

## Save and use a GitHub token

Suppose a Julia script needs a GitHub token. You can save the token once and
keep it out of the script and your REPL history.

### 1. Save the token once

Run the following in the Julia REPL. Replace `alice` with your GitHub username
throughout the example. Leave `"GitHub token"` as written. It’s the prompt
that Julia’s built-in `Base.getpass` displays.

On Julia 1.13 and earlier, as well as 1.14.0-beta1, `Base.getpass` can
[ignore Backspace and drop non-ASCII characters](https://github.com/JuliaLang/julia/pull/64307). Paste
your ASCII token in one go. If you make a mistake, run `Base.shred!(token)`
and start over before saving. For non-ASCII secrets, use a different input
method on affected versions. On Windows, [Julia warns](https://github.com/JuliaLang/julia/blob/v1.10.0/base/util.jl#L257-L265)
that the terminal may display what you type.

```julia
using Keyring

token = Base.getpass("GitHub token")
```

After you press Enter, `token` holds a temporary `Base.SecretBuffer`. Save its
contents in your OS credential store with `set_credential`.

```julia
try
    set_credential("my-script/github", "alice", token)
finally
    Base.shred!(token)
end
```

The first argument is a name you choose for the stored credential. The second
identifies the account. Together they identify the entry, so use the same pair
when you look it up later.

The `finally` block runs even if saving fails. `Base.shred!` clears the
temporary buffer in Julia and leaves the saved entry in the OS store.

### 2. Use it from a new Julia session

This function sends the token to [GitHub's authenticated user endpoint](https://docs.github.com/en/rest/users/users#get-the-authenticated-user).
It returns the HTTP status code and discards the response body.

```julia
using Keyring
using Downloads

function github_status()
    credential = get_credential("my-script/github", "alice")
    if isnothing(credential)
        error("Save your GitHub token first")
    end

    response = Downloads.request(
        "https://api.github.com/user",
        headers = ["Authorization" => "Bearer " * credential.secret],
        output = devnull,
    )
    return response.status
end

github_status()
```

A status of `200` means GitHub accepted the token. A `401` means GitHub rejected
it. To replace a token, repeat step 1 with the same name and username.

`get_credential` returns `nothing` when there is no match. Store failures throw
`CredentialError`. The token and HTTP header here are ordinary Julia strings
that cannot be wiped. Avoid printing them or enabling request tracing.

### 3. Remove the saved copy

```julia
delete_credential("my-script/github", "alice")
```

This returns `true` if the entry was removed and `false` if there was no match.
Deleting a local copy does not revoke the token at GitHub.

### When your application can work with a buffer

Prefer `with_credential` when you can avoid making a string. For example, before
step 3 you can check locally whether the saved token is empty.

```julia
result = with_credential("my-script/github", "alice") do credential
    return isempty(credential.secret)
end
```

Julia passes the block between `do` and `end` to Keyring as a function. Keyring
calls it only if the entry exists, then wipes the borrowed buffer even if the
function throws. The result is `Some(false)` for a nonempty token, `Some(true)`
for an empty token, and `nothing` for a missing entry. The wrapper also lets you
distinguish a block that returned `nothing` from one that never ran.

## How accounts work

A target and a username together identify one entry. Keyring compares both
exactly, so `GitHub` and `github` are different targets. Saving, reading or
deleting one pair never changes another. `"alice"` and `"bob"` can each have an
entry under `"my-script/github"` on both systems.

| | Windows | macOS |
| --- | --- | --- |
| Store | Credential Manager, generic credentials | Default file-based keychain, generic passwords |
| Entry name | `keyring.jl/v2/<target>!<username>` | Service `<target>`, account `<username>` |

Windows matches entry names without regard to case, so Keyring writes them in a
form that has none. Lowercase ASCII letters, digits and `-._/:@` appear as
written. Every other byte appears as `%xx`. The example above is saved as
`keyring.jl/v2/my-script/github!alice`. Entries persist across logins for the
same user on the same computer.

Windows accepts a secret of up to 2,560 bytes in UTF-16, a username of up to 513
UTF-16 code units and an entry name of up to 32,767 characters. Larger values
throw `CredentialError` with reason `:too_large`.

### Entries saved by other Windows programs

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
it. Windows performs the check and the write as separate steps, so avoid writing
the same plain target from two processes at once. Entries without a username
are never matched.

On macOS, generic passwords that other programs saved in the default keychain
with the same service and account are ordinary entries. macOS may ask you to
allow access.

## Migrating to 2.0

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

See the [security policy](SECURITY.md) for limitations and private reporting.

## Inspired by

[keyring (Python)](https://github.com/jaraco/keyring)
