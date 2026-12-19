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

Prefer `with_credential`. Wipe caller-owned buffers in
`finally`. Scoped buffers are borrowed for synchronous use. Copies retained
by callbacks, other libraries, the OS or crash dumps cannot be erased by Keyring.
String inputs and the string returned by `get_credential` cannot be wiped.
Display masking does not protect against field access, inspection or serialization.
Avoid secrets in source code, terminal history, process arguments and logs.

## Secret input

On Julia 1.13 and earlier, as well as 1.14.0-beta1, `Base.getpass` can
[ignore Backspace and drop non-ASCII characters](https://github.com/JuliaLang/julia/pull/64307). Paste
ASCII tokens and start over after a typo. Use another input method for non-ASCII
secrets on affected versions. Keyring rejects invalid UTF-8 with `:invalid_secret`,
but valid UTF-8 can still represent a different secret from the one you entered.

Julia documents `Base.getpass`, `Base.SecretBuffer`, `Base.shred!` and
`Base.securezero!`, but these bindings are outside Julia’s
[public API and compatibility guarantee](https://docs.julialang.org/en/v1/manual/faq/#How-does-Julia-define-its-public-API?).

## Windows

The default store names its entries `keyring.jl/v2/<target>!<username>`. Keyring
reserves that prefix and assumes no other program writes names under it. It does
not verify who wrote an entry. Any program running as the same user can read,
replace or delete entries in Credential Manager.

`Keyring.Windows.PlainCredentialManager` reads and writes plain target names for
compatibility with Keyring 1 and other programs. Windows offers no conditional
write or delete. The plain store checks the stored username and spelling, then
writes or deletes in a second call. Another process can change the entry
between the two.

## Linux

Keyring loads the system's libsecret and talks to whichever Secret Service owns
`org.freedesktop.secrets` on the session bus. That service controls storage and
encryption at rest. Any program on the same session bus can read, replace or
delete entries in an unlocked collection. The schema name separates Keyring's
entries from others in searches. It is not an access control, and a program that
saves the same attributes without a schema can replace an entry.

The Secret Service has no conditional operations. Keyring searches for an entry
and then reads, updates or deletes it in a second call. A program that rewrites
that entry's attributes between the two can redirect the operation to what has
become a different pair. What counts as a match, and whether locked entries are
listed at all, is up to the service.

Secrets cross the bus in a session that libsecret negotiates with the service,
encrypted when both support it. libsecret keeps its copy in memory that it tries
to lock and wipes on release. Keyring discards libsecret's error messages, which
can name entries, and reports only the numeric code. CI runs the native tests
against GNOME Keyring only.

## macOS

Keyring uses Security.framework directly and the current default file-based
keychain. It does not search other keychains, opt into synchronization or switch
to a different store on failure. Existing entries in other keychains remain
there. Access policies apply to the Julia host executable. The data protection
keychain requires host entitlements that a Julia package cannot supply. See
[Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).

## Tests

Ordinary tests use synthetic records and never access the OS store or the
session bus. Set
`KEYRING_NATIVE_TESTS=true` only in a disposable test profile. Native fixtures use
unique names and cleanup, but a killed process may leave test entries behind.
