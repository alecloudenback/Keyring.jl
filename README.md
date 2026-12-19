# Keyring

[![Dev](https://img.shields.io/badge/docs-dev-blue.svg)](https://alecloudenback.github.io/Keyring.jl/dev/)
[![Build Status](https://github.com/alecloudenback/Keyring.jl/actions/workflows/CI.yml/badge.svg?branch=main)](https://github.com/alecloudenback/Keyring.jl/actions/workflows/CI.yml?query=branch%3Amain)

Store passwords and API tokens in Windows Credential Manager, macOS Keychain or
the Secret Service on Linux.
Requires Julia 1.10 or later and has no runtime package dependencies.

## Quickstart

Try a fake token under a fresh name. Use the same name and username to read it
back, even after restarting Julia.

```julia
using Keyring

set_credential("keyring-demo", "alice", "example-token")
credential = get_credential("keyring-demo", "alice")
credential.secret == "example-token"  # true

delete_credential("keyring-demo", "alice")  # true
```

For a real token, keep it out of your code and REPL history.
[Save a GitHub token and use it in a script](docs/src/github.md).

- [Usage](docs/src/usage.md) covers missing entries, updates, scoped buffers and platform differences.
- [Migrating from 1.x](docs/src/migration.md) explains how to copy existing Windows entries.
- [Security](SECURITY.md) describes access, memory handling and private reporting.

Inspired by [Python keyring](https://github.com/jaraco/keyring).
