# Security audit

Scope: the source in this repository and its dependencies. Date of run is the
commit date; re-run the commands below rather than trusting this snapshot.

This is an internal review, not a penetration test and not a formal cryptographic
assessment. What it can and cannot conclude is stated at the end.

---

## Findings

### 1. `golang.org/x/text` infinite loop — FIXED

**Severity:** medium. Denial of service, remotely reachable.

`govulncheck` flagged **GO-2026-5970**: an infinite loop on invalid input in
`golang.org/x/text` v0.29.0, pulled in transitively by `pgx`. Reachable from
`vaultsvc`, `tokenizesvc` and `rotatesvc` — the trace runs through
`pgxpool.Pool.Query` into `norm.Form.Transform`.

A hang in the vault service is worse than a crash: the process holds the DEK and
stops serving without releasing it or restarting.

**Fixed** by upgrading to v0.39.0 in all three modules. All six modules now
report no vulnerabilities.

    for m in core hmacsvc vaultsvc tokenizesvc rotatesvc gateway; do
      (cd $m && govulncheck ./...)
    done

### 2. SQL identifiers interpolated without validation — FIXED

**Severity:** low. Configuration-sourced, not attacker-sourced.

Table names cannot be parameterised — `$1` binds a value, not an identifier — so
every generation-aware query builds its SQL with `fmt.Sprintf`. `pgstore`
validated the name first; `vaultstore` and `rotatesvc` did not, and their names
come from constructor arguments and CLI flags.

Not remotely exploitable: nothing lets an API caller influence a table name. But
the two components that hold the DEK and both keys respectively should not
execute arbitrary SQL because a config value was wrong, and an assessor reading
`fmt.Sprintf` beside a query will ask what validates it.

**Fixed** by moving the check to `core/pg.CheckIdentifier` and applying it in all
four places. Lowercase, digits and underscore, no leading digit, no `pg_`
prefix, 63 characters maximum.

### 3. Vendored AES-GCM-SIV still needs independent review — OPEN

**Severity:** unquantified until reviewed.

`core/gcmsiv` is Tink's implementation with the nonce made a caller parameter.
The primitives are untouched and it passes the full Project Wycheproof suite
(136 valid, 66 invalid, both key sizes, including RFC 8452's known answers). The
diff is small and every change is marked.

It is still a diff against an AEAD, made by one person. For a PCI platform that
should have a second pair of eyes from someone who does cryptography for a
living. Tracked as `docs/deviations.md` §4.

### 4. Key material reaches the Go heap — ACCEPTED, DOCUMENTED

**Severity:** accepted risk, consistent with the design.

`core/keys` holds key material in an `mlock`ed off-heap mapping and zeroes it on
release. Three copies escape that, none avoidable without replacing a standard
library primitive:

| Where | What |
|---|---|
| `aes.NewCipher` | the AES key schedule derived from the DEK |
| `hmac.New` | the ipad/opad state, equivalent to `k_index` |
| `net/http` TLS buffers | the key in transit from Vault |

The Vault provider narrows its own contribution as far as it can: the response
body is read into a buffer this code owns, the hex is extracted as bytes rather
than into an immutable string, and every intermediate is zeroed.

This does not change residual risk 1 — the design already accepts that host root
reads the key. It does mean the mitigation is the hardened platform, not the
`mlock`. Tracked as §5.

---

## Controls verified

| Control | Evidence |
|---|---|
| Credentials compared in constant time | `subtle.ConstantTimeCompare` in both authenticators; the map is only written at construction, never used for lookup |
| Capability split enforced outside the code | Vault policies per AppRole; `deploy/testenv/verify.sh` proves hmacsvc is refused the DEK and vaultsvc is refused `k_index` |
| Store and fetch separately authorized | `NewStaticAuthorizer` refuses a principal holding both, at startup |
| Detokenize requires CDE attestation | refused at startup otherwise |
| Tokenize requires a rate limit | refused at startup otherwise; residual risk 4 has no cryptographic mitigation |
| Request bodies bounded | `MaxBytesReader` on every handler; the HMAC wire format bounds the count before reading the body |
| No PAN in logs or errors | errors identify rows by position; `pan` is a bare `[]byte` with no `String`, `Format` or `Marshal` method, so it cannot be rendered readably by accident |
| No PAN on disk | shards hold `pan_hmac` and `token` only; the only `os.Create` in the codebase is the shard writer |
| PAN buffers zeroed | on every exit path including errors; verified by test in `pan`, `gcmsiv`, `keys` and `vaultsvc` |
| TLS 1.2 minimum | gateway listener and Vault client |
| PAN-bearing responses not cached | `Cache-Control: no-store` on gateway and vault responses |
| Timing oracle closed | fixed floor on `/tokenize`, measured at 0.5 ms spread against a 100 ms floor |
| Fault injection absent from production builds | `make verify-no-faults` — the point names do not survive as strings |
| Zero CGO | `make cgo-audit` |
| Non-root, no shell in containers | scratch images, `USER 65532` |

---

## What this audit does not cover

- **External penetration testing.** An *internal* pentest has since been run
  against the live deployment — see `docs/pentest.md`; it found and fixed two
  enforcement gaps. That is the floor, not the ceiling: PCI DSS still requires an
  external penetration test and segmentation testing (annually, and every six
  months for service providers), and nothing here substitutes for it.
- **Formal cryptographic review** of the vendored AEAD diff — finding 3.
- **Long fuzzing.** The parsers that take untrusted input — the HMAC wire
  format, the shard reader, the envelope format, tokens, packed card numbers —
  are bounds-checked, tested against malformed input, and since this audit
  fuzzed: each for ten seconds in CI, and for as long as one likes with
  `ci/fuzz.sh`.
- **Dependency provenance** beyond `go.sum` checksums. No SBOM, no signature
  verification on the module cache.
- **The deployed configuration.** This reviews source. Vault policies, network
  ACLs, key ceremony and operating-system hardening on the real nodes are
  outside it.
- **Anything about the QSA's scope determination**, which is theirs.
