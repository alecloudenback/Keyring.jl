# Security

Please report security issues privately through [GitHub security advisories](https://github.com/alecloudenback/Keyring.jl/security/advisories/new)
or by email to the maintainer listed in Project.toml. Include the package and Julia
versions, operating system and a minimal example using synthetic values. Never
attach real credentials, store dumps or unreviewed logs.

## Trust boundary

The OS controls access at rest. Any code in the same Julia process shares its
privileges. Use a separate identity or credential broker for untrusted workloads.
Prefer short-lived, narrowly scoped tokens. Choose application-specific targets.
Namespacing avoids accidental collisions and does not enforce access controls.

Prefer `with_credential` and `Base.getpass`. Wipe caller-owned buffers in
`finally`. Scoped buffers are borrowed for synchronous use. Copies retained
by callbacks, other libraries, the OS or crash dumps cannot be erased by Keyring.
String inputs and the string returned by `get_credential` cannot be wiped.
Display masking does not protect against field access, inspection or serialization.
Avoid secrets in source code, terminal history, process arguments and logs.

## macOS

Keyring uses Security.framework directly and the current default file-based
keychain. It does not search other keychains, opt into synchronization or switch
to a different store on failure. Existing entries in other keychains remain
there. Access policies apply to the Julia host executable. The data protection
keychain requires host entitlements that a Julia package cannot supply. See
[Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).

## Tests

Ordinary tests use synthetic records and never access the OS store. Set
`KEYRING_NATIVE_TESTS=true` only in a disposable test profile. Native fixtures use
unique names and cleanup, but a killed process may leave test entries behind.
