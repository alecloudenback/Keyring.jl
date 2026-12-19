# Keyring

[![Stable](https://img.shields.io/badge/docs-stable-blue.svg)](https://alecloudenback.github.io/Keyring.jl/stable/)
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
    set_credential("my-script/github/alice", "alice", token)
finally
    Base.shred!(token)
end
```

The first argument is a name you choose for the stored credential. The second
identifies the account. Use the same pair when you look it up later.

The `finally` block runs even if saving fails. `Base.shred!` clears the
temporary buffer in Julia and leaves the saved entry in the OS store.

### 2. Use it from a new Julia session

This function sends the token to [GitHub's authenticated user endpoint](https://docs.github.com/en/rest/users/users#get-the-authenticated-user).
It returns the HTTP status code and discards the response body.

```julia
using Keyring
using Downloads

function github_status()
    credential = get_credential("my-script/github/alice"; username="alice")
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
delete_credential("my-script/github/alice", "alice")
```

This returns `true` if the entry was removed and `false` if there was no match.
Deleting a local copy does not revoke the token at GitHub.

### When your application can work with a buffer

Prefer `with_credential` when you can avoid making a string. For example, before
step 3 you can check locally whether the saved token is empty.

```julia
result = with_credential("my-script/github/alice"; username="alice") do credential
    return isempty(credential.secret)
end
```

Julia passes the block between `do` and `end` to Keyring as a function. Keyring
calls it only if the entry exists, then wipes the borrowed buffer even if the
function throws. The result is `Some(false)` for a nonempty token, `Some(true)`
for an empty token, and `nothing` for a missing entry. The wrapper also lets you
distinguish a block that returned `nothing` from one that never ran.

## How accounts work

Use a different target for each account, as in `my-script/github/alice` and
`my-script/github/bob`. This works consistently on both systems.

| Operation on the same target | Windows | macOS |
| --- | --- | --- |
| Save Alice, then Bob | Bob replaces Alice | Both entries remain |
| Read without a username | Returns Bob | Throws `CredentialError` with reason `:ambiguous` |
| Delete Alice | Returns `false` and leaves Bob alone | Removes Alice and keeps Bob |

Windows targets are case-insensitive and persist across logins for the same
user on the same computer. Windows checks the username and deletes by target
in separate calls. Avoid concurrent updates to a shared target from different
processes. macOS uses the default file-based keychain and matches service and
account together.

## Migrating to 2.0

Check misses with `isnothing`. Version 1 on Windows already returned `nothing`
despite documenting `Some(nothing)`. The undefined `get_password` and
`set_password` exports are gone. Unsupported systems now throw `CredentialError`.
The platform modules are available as `Keyring.Windows` and `Keyring.Mac`.
Use nonempty UTF-8 identifiers and UTF-8 secrets without embedded NULs. Windows
accepts up to 2,560 encoded bytes and reads the previous terminated format.

See the [security policy](SECURITY.md) for limitations and private reporting.

## Inspired by

[keyring (Python)](https://github.com/jaraco/keyring)
