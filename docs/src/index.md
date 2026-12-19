# Keyring

Save a password or API token once and retrieve it from another Julia session.
Keyring uses Windows Credential Manager, the default macOS Keychain or the
Secret Service on Linux.
It requires Julia 1.10 or later and has no runtime package dependencies.

## Installation

Press `]` at the Julia prompt to enter package mode, then run

```text
pkg> add Keyring@2
```

For an unreleased version, use `add https://github.com/alecloudenback/Keyring.jl#main`
instead. Press Backspace to return to the Julia prompt.

If you have credentials saved with Keyring 1, see [Migrating from 1.x](migration.md)
before updating them.

## Where to start

- [Usage](usage.md) walks through saving, reading, replacing and deleting an entry.
- [Use a GitHub token](github.md) takes you from a terminal prompt to an authenticated request in a new Julia session.
- [API reference](api.md) lists the functions, stores and error reasons.
