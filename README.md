# Keyring

[![Stable](https://img.shields.io/badge/docs-stable-blue.svg)](https://alecloudenback.github.io/Keyring.jl/stable/)
[![Dev](https://img.shields.io/badge/docs-dev-blue.svg)](https://alecloudenback.github.io/Keyring.jl/dev/)
[![Build Status](https://github.com/alecloudenback/Keyring.jl/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/alecloudenback/Keyring.jl/actions/workflows/CI.yml?query=branch%3Amain)

Store credentials in the operating system's credential store. Keyring has no runtime
package dependencies and requires Julia 1.10 or later. Use an application-specific target to avoid collisions.

## Quickstart

Run this in a terminal. Saving replaces the existing credential for this target on Windows.

```julia
using Keyring

let password = Base.getpass("Service password")
    try
        set_credential("org.example.app/service", "alice", password)
    finally
        Base.shred!(password)
    end
end

result = with_credential("org.example.app/service"; username="alice") do c
    # Pass c.secret (a borrowed Base.SecretBuffer) to a trusted consumer here.
    return nothing
end
isnothing(result) && @warn "Credential missing"
```

A successful callback returns `Some(result)`, even when it returns `nothing`.
A missing record returns `nothing`. Store failures throw `CredentialError`.
The buffer is wiped on callback exit. Avoid returning or printing secrets.
`get_credential` remains available when a library requires an immutable string.

## Supported platforms

- Windows Credential Manager. The case-insensitive target identifies one generic
  credential. The username is metadata. Secrets persist across logins for the
  same user on this computer. Remove entries in Credential Manager under Windows
  Credentials, Generic Credentials.
- macOS Keychain. The default file-based keychain is selected for each operation.
  The service and username together identify a generic password. A new username
  creates a separate account. Supply `username` on reads when several accounts
  share a service. Otherwise the lookup throws a `CredentialError` with reason
  `:ambiguous`. Remove a specific entry with
  `Mac.delete_credential(Mac.MacCredentialManager(), target, username)`.

## Migrating to 2.0

Check misses with `isnothing`. Version 1 on Windows already returned `nothing`
despite documenting `Some(nothing)`. The undefined `get_password` and
`set_password` exports are gone. Unsupported systems now throw `CredentialError`.
Use nonempty UTF-8 identifiers and UTF-8 secrets without embedded NULs. Windows
accepts up to 2,560 encoded bytes and reads the previous terminated format.

See the [security policy](SECURITY.md) for limitations and private reporting.

## Inspired by

[keyring (Python)](https://github.com/jaraco/keyring)
