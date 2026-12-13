# core/gcmsiv: AES-GCM-SIV vendored from Tink, modified

This package is a modified copy of two files from Google's Tink for Go. It is
the only third-party source in this repository. Every deviation is marked in
the source with a `MODIFIED` comment; this file is the summary, and
[`docs/deviations.md` §4](../../docs/deviations.md) is the design record.

## Base and licence

- **Upstream:** https://github.com/tink-crypto/tink-go, tag `v2.7.0`
  (commit `25ed99cf7fe31aa5de095b4b4186c137dee2c010`).
- **Files taken:** `internal/aead/aesgcmsiv.go` becomes `aesgcmsiv.go`;
  `internal/aead/polyval.go` becomes `polyval.go`.
- **Licence:** Apache License 2.0. Both files keep Google's copyright header.
  [`LICENSE-tink`](LICENSE-tink) is upstream's `LICENSE`, byte for byte.
  Tink ships no `NOTICE` file; [`NOTICE`](NOTICE) here states the derivation
  and the modifications, as Apache-2.0 §4(b) asks of modified files.
- **Test data:** `testdata/aes_gcm_siv_test.json` is Project Wycheproof's
  AES-GCM-SIV suite (`testvectors_v1/aes_gcm_siv_test.json`, byte-identical to
  C2SP/wycheproof's as checked on 2026-12-13), Apache-2.0, with its licence in
  `testdata/LICENSE-wycheproof`. It is copied so that `core` keeps no
  non-stdlib dependency, tests included.

## Why it is vendored

The vault stores `pan_ct = AES-GCM-SIV(DEK, nonce = token, PAN)`. The token is
already unique by database constraint, so it is never stored beside the
ciphertext and RFC 8452's key derivation binds each ciphertext to its own
token. That needs a GCM-SIV that takes the nonce from the caller, and no
importable Go implementation does: the standard library has no GCM-SIV;
Tink's public `aead/subtle.AESGCMSIV` draws a random nonce and prepends it,
and the implementation underneath is under `internal/`, which cannot be
imported; `github.com/secure-io/siv-go` has no tagged release. Changing the
nonce plumbing of reviewed, Wycheproof-tested code was judged a smaller risk
than writing POLYVAL and the RFC 8452 key derivation from scratch.

## Patches

| Change | Where | Why |
|---|---|---|
| Package clause `aead` to `gcmsiv` | both files | The only change to `polyval.go` |
| Caller-supplied nonce, not written into the output; `Encrypt`/`Decrypt` become `Seal`/`Open` with the `crypto/cipher.AEAD` signatures, appending to `dst` | `aesgcmsiv.go` | The design above: nonce = token, stored once as the row's key. Upstream also required the caller to pre-reserve `dst` capacity |
| Types and constants renamed (`AESGCMSIV` to `AEAD`, `NewAESGCMSIV` to `New`, `NonceSize`, `TagSize`); `ValidateAESKeySize` inlined from Tink's `internal/aead/aead.go` | `aesgcmsiv.go` | `cipher.AEAD` naming; no import of the rest of Tink |
| `Open` zeroes the speculatively decrypted bytes on an authentication failure and returns one sentinel error, `ErrOpen`, for every failure | `aesgcmsiv.go` | Plaintext of a forged ciphertext never reaches the caller, and failures are not distinguishable by message |
| Derived per-nonce key material is cleared before return | `aesgcmsiv.go` | Key hygiene: the derived keys do not linger in memory |
| Size checks that every call site now guarantees became invariants (panics), not error returns | `aesgcmsiv.go` | The helpers are only reached with fixed-size buffers |
| One AES instance per `Seal` and `Open` for both tag and keystream (`computeTagWith`, `aesCTRWith`); POLYVAL state on the stack, returned as an array | `aesgcmsiv.go` | Performance (commit 05a2746): nine allocations and 1,152 bytes per PAN became six and 592, 366 ns became 246 ns; under load the vault's profile had been mostly the garbage collector. The output is unchanged |

The RFC 8452 primitives (`derive_keys`, POLYVAL arithmetic, the tag
computation and the non-standard CTR counter) are not changed.

## Offered upstream

Nothing has been proposed to tink-go, and no issue is recorded. What would
let this package go is a public, explicit-nonce AES-GCM-SIV, which Tink's API
deliberately avoids exposing, so an upstream change is not expected.

## Exit condition

The copy goes when the Go standard library or `golang.org/x/crypto` ships
AES-GCM-SIV behind `cipher.AEAD` with a caller-supplied nonce; the ciphertexts
are RFC 8452 and need no migration. tink-go v2.9.0 (checked 2026-12-13) still
has the nonce-generating public wrapper only, and its `internal/aead/aesgcmsiv.go`
is unchanged from v2.7.0.

## Re-syncing with upstream

1. Diff upstream's `internal/aead/aesgcmsiv.go` and `internal/aead/polyval.go`
   at the new tag against v2.7.0. If neither changed, there is nothing to do.
2. Otherwise apply upstream's change to the matching code here, keeping
   every `MODIFIED` hunk, and update the tag and commit above and in `NOTICE`.
3. `go test ./core/gcmsiv/`: the Wycheproof suite and RFC 8452 Appendix C
   vectors must still pass unchanged, as SIV requires, and the round-trip,
   tamper and zeroing tests with them.

## How CI checks it

There is no pin to check: this is source in the `core` module, not a module
of its own. `ci/check.sh`, which CI runs, builds and tests it with the rest of
`core`, so the Wycheproof and RFC 8452 vectors run on every push. Nothing in
CI compares the copy with upstream; that is a manual step when Tink releases.
An independent crypto review of the diff is still outstanding
([deviations §4](../../docs/deviations.md)).
