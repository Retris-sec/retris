# Local CLI beta package

The local-only workflow targets Linux x86_64 with glibc >= 2.39 and never
starts the daemon, uses root, downloads dependencies, or publishes artifacts.

For reproducibility, run `scripts/release/package.sh target/dist` from two clean
source trees with separate fresh Cargo target directories and compare tarballs.
The in-tree package test checks archive determinism, not independent builds. The command builds
explicitly for `x86_64-unknown-linux-gnu` and writes the archive and checksums
under the requested `target/` directory.

Verification and rootless installation use `scripts/release/verify-install.sh`.
Verification and installation require Python >=3.11 and trusted system
`/usr/bin/gpg` and `/usr/bin/gpgconf`. Packaging requires Python >=3.11,
Cargo/Rust, and binutils (readelf).
Packaging uses `/usr/bin/readelf`; Cargo and its toolchain must come from a
trusted, owner-controlled build environment.
Only `verify` and `install` require an explicit archive, detached signature, SHA256SUMS,
public key, and exact 40-hex primary fingerprint; GPG runs with an empty,
isolated home, no options, no key retrieval, and no trust-by-user-ID. The
manifest is accepted only after its signature is valid, then the archive bytes,
member set, notice inventory, and both binary hashes are checked. No extraction
or service start occurs.

`install` defaults to `~/.local`; tests may pass `--prefix` to a private
directory. It creates only `bin/retris-cli`, `bin/retrisd`, and a private state
record, never overwrites, and refuses root. `uninstall` removes only files whose
recorded hashes still match, preserving unrelated files. The same UID owns the
trusted prefix and controls the install state. The primary signing-key
fingerprint must come through an independent channel, and the detached
signature must cover the supplied `SHA256SUMS`. This project does not provide
an owner key, generate keys, sign, or release artifacts. Review and pin the
installer source independently from a trusted source. Rootless use only;
`retrisd --version` is unsupported (exit 2), so do not launch it.

With an independently confirmed owner-supplied fixture, use its fingerprint and
public key only:

```sh
ARTIFACTS=/srv/retris-release
FP='OWNER_PRIMARY_FINGERPRINT_FROM_INDEPENDENT_CHANNEL'
scripts/release/verify-install.sh verify \
  --archive "$ARTIFACTS/retris-cli-beta-x86_64.tar.gz" --sums "$ARTIFACTS/SHA256SUMS" \
  --signature "$ARTIFACTS/SHA256SUMS.sig" --key "$ARTIFACTS/owner-public.asc" --fingerprint "$FP"
scripts/release/verify-install.sh install --prefix "$PWD/target/private-prefix" \
  --archive "$ARTIFACTS/retris-cli-beta-x86_64.tar.gz" --sums "$ARTIFACTS/SHA256SUMS" \
  --signature "$ARTIFACTS/SHA256SUMS.sig" --key "$ARTIFACTS/owner-public.asc" --fingerprint "$FP"
scripts/release/verify-install.sh uninstall --prefix "$PWD/target/private-prefix"
```

Uninstall uses the same trusted system Python wrapper and needs only the
installation prefix. These commands do not launch a daemon or retrieve keys automatically. An
optional `RETRIS_TEST_FIXTURE` is only an external signed integration fixture,
not a trust instruction.

This beta accepts a dedicated primary signing key only, with no subkeys
of any kind. GPG status is allowlisted and rejects expired, revoked, and weak
signatures. Filesystem traversal uses directory handles and refuses unsafe
ancestors, symlinks, collisions, and modified files. Same-UID privileged
interference and crash-time atomicity are not guaranteed; rollback is best
effort and created directories may remain. Existing user data is preserved.
SPDX and LICENSE files are signed carried bytes; schema checking is packaging
evidence, not consumer validation. Uninstall is independent of verification.
