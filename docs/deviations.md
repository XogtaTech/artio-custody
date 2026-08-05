# Deviations from the design

Places where the code does something the design document does not say, or says
differently. Each one is a decision that should be reviewed rather than absorbed
silently.

---

## 1. `pan_ct` is 26 bytes, not 24

**Design:** section 3 gives `pan_ct` as 24 B — `AES-GCM-SIV(DEK, nonce=token, PAN)`.

**Code:** 26 B. `core/pg.PanCTLen = pan.PackedLen + gcmsiv.TagSize` = 10 + 16.

The 24-byte figure works out only for a 16-digit PAN packed as bare BCD: 8 bytes
of plaintext plus a 16-byte tag. Real PANs run 12 to 19 digits, so that packing
needs a length, and a length-proportional plaintext makes the ciphertext length
reveal the PAN's digit count — which narrows the issuer and card brand for
anyone holding the vault table.

`core/pan` therefore packs every PAN into a constant 10 bytes: one nibble of
length, nineteen nibbles of digits, `0xF` padding.

**Cost:** 2 bytes per row. About 1 GB across 500M rows, against a vault sized at
12 GB in section 11. The steady-state total in the section 10.1 capacity plan
moves from 105 GB to roughly 106 GB.

**Alternative if the 2 bytes matter:** accept only 16-digit PANs and pack 8
bytes. That is a real constraint on ingest, not a free saving.

---

## 2. `UNIQUE(token)` lives on the vault table, not the hot table

**Design:** section 5 — "The `UNIQUE(pan_hmac)` constraint is the backstop";
section 11 — "`UNIQUE(token)` remains the backstop"; the appendix requires both.

**Code:** `pan_index` carries `UNIQUE (pan_hmac)`. `vault` carries
`PRIMARY KEY (token)`. There is a non-unique index on `pan_index (token)` for
lookups.

Postgres will not create a unique index on a partitioned table unless the index
contains every partition key column. `pan_index` is partitioned on `pan_hmac`,
and `token` is not part of it, so `UNIQUE(token)` there is not expressible.

It is expressible on the vault, which is partitioned by `token` — and because
every assigned token must be written to the vault before it can be emitted, that
is a genuine global constraint rather than a weaker one. The two invariants end
up one per table:

| Invariant | Where |
|---|---|
| No PAN ever receives two tokens | `pan_index` `UNIQUE (pan_hmac)` |
| No token is ever assigned to two PANs | `vault` `PRIMARY KEY (token)` |

**Consequence worth noting:** the second invariant is now enforced in the
detokenization domain. If the two tables ever move to separate clusters, the
backstop moves with the vault and the tokenize service loses the ability to
detect a token collision locally. `core/token.GenerateBatch` already enforces
distinctness within a batch, which covers the realistic case.

---

## 3. Postgres partitions by RANGE, not HASH

**Design:** section 11 — "Hash-partition 32 to 64 ways on `pan_hmac`".

**Code:** `PARTITION BY RANGE (pan_hmac)`, with bounds generated from
`index.PartitionLowerBound`.

`PARTITION BY HASH` uses Postgres's internal hash function, which the Go side
cannot reproduce. A worker would sort its slice by `pan_hmac` — the sort that
exists to create locality — and still scatter writes across every partition.

Range partitioning on the raw bytes gives the same balance, because HMAC output
is already uniform, and puts the boundaries under our control so that shard
routing and partition placement are the same function. Verified against a live
Postgres: 20,000 random keys, 20,000 agreements, all 64 partitions populated,
261–354 rows each around a mean of 312.5.

It also gets partition pruning on range scans, which `PARTITION BY HASH` does
not: an `EXPLAIN` of a bounded `pan_hmac` range touches one partition.

---

## 4. AES-GCM-SIV is vendored from Tink

**Design:** does not name an implementation.

**Code:** `core/gcmsiv` is Tink's `internal/aead` implementation, vendored under
Apache 2.0 with the nonce made a parameter.

No importable Go implementation takes an explicit nonce. The standard library
has no GCM-SIV; Tink's public wrapper generates a random nonce and prepends it,
and the real implementation is under `internal/`; `github.com/secure-io/siv-go`
has no tagged release. The design requires nonce = token, not stored.

Vendoring reviewed code and changing the nonce plumbing is a smaller risk than
writing POLYVAL and the RFC 8452 key derivation from scratch. Every change is
marked `MODIFIED` and listed in `core/gcmsiv/NOTICE`; the primitives are
untouched.

**Validation:** the full Project Wycheproof AES-GCM-SIV suite — 136 valid and
66 invalid vectors across AES-128 and AES-256, including the RFC 8452 Appendix C
known answers — vendored into `core/gcmsiv/testdata` so that `core` keeps zero
non-stdlib dependencies.

**Still worth doing:** independent crypto review of the diff. It is small, but
it is a diff against an AEAD.

---

## 5. Key material still reaches the Go heap, in three places the design's
## memory hygiene does not cover

Section 11 requires `k_index` to be held "in an `mlock`ed `mmap` region outside
the GC heap". `core/keys` does that. Three copies escape it anyway, and none is
fixable without replacing a standard library primitive:

| Where | What leaks | Why it cannot be avoided |
|---|---|---|
| `aes.NewCipher` | the AES key schedule, ~240 bytes derived from the DEK | the standard library allocates and owns it; GCM-SIV also rebuilds one per nonce inside `Seal`/`Open` |
| `hmac.New` | the ipad/opad state, equivalent to `k_index` | same |
| Vault client | the response body, JSON scratch buffers, any base64 intermediate | the key is in transit through `net/http` and `encoding/json` before `keys.Ring.Load` can take ownership |

`Ring.Load` zeroes the buffer it is handed, including on rejection, which
shortens the last one as far as the code can. The first two persist for the
lifetime of the cipher object.

This does not change residual risk 1 — the design already accepts that host root
reads the key. It does mean the mitigation is narrower than "the key is never on
the heap", and the deployed answer remains the hardened platform, not the
`mlock`.

---

## 6. The all-zero token is reserved

**Design:** does not mention it.

**Code:** `token.Zero` is invalid; `Generate` and `GenerateBatch` redraw it, the
schema rejects it with a check constraint, and `Parse` refuses it.

Without a reserved value, the zero value of a `Token` struct field is
indistinguishable from a real token, and every merge-scan miss, unset field and
uninitialised buffer becomes ambiguous. The cost is a 2⁻⁶⁴ chance of discarding
a good random value.

---

## 7. `GenerateBatch` enforces distinctness in process

**Design:** section 11 — "`UNIQUE(token)` remains the backstop".

**Code:** `token.GenerateBatch` deduplicates within the batch before returning.

At 500M tokens in a 2⁶⁴ space the birthday probability is around 7×10⁻³ over the
corpus lifetime — small, but a collision that reaches Postgres aborts a batch
mid-flight for something a map lookup resolves for free. The constraint is still
the backstop; this stops it being the first line of defence.

---

## 8. The vault service refuses some configurations rather than trusting policy

**Design:** section 4 requires store and fetch "under separate authorization".
Section 13 states that any application receiving detokenized data is CDE "not an
assumption — definitional".

**Code:** `vaultsvc.NewStaticAuthorizer` rejects, at startup:

- a principal holding both `vault:store` and `vault:fetch`
- a principal holding fetch without `CDEAttested`

Both are policy statements in the design that the code could have left to
configuration review. Enforcing them at startup means a scope leak fails a
deploy rather than passing a quarterly audit.

The BIN attribute is a separate capability from last four for the same reason.
Section 13 says last four alone is uncontroversial while BIN combined with last
four "carries truncation and reconstitution nuance in v4.0" and needs sign-off.
`CapAttributesBIN` is where that sign-off is recorded.

---

## 9. `/v1/fetch` is a point-lookup endpoint; bulk export is not built

**Design:** section 7 specifies envelope encryption to the recipient's key,
streaming to destination, a hard TTL with verified deletion, per-request authz
and audit including row counts.

**Code:** audit with row counts is implemented. Envelope encryption, streaming
export, and TTL are not — and `/v1/fetch` returns JSON, which is the wrong shape
for a 10M-row job.

Rather than build a half version, the endpoint carries a per-principal row
ceiling (`MaxRows`, raised by `CapFetchBulk` to `MaxRowsBulk`) so it stays
within the point-lookup case it suits. Bulk export should be a separate path.

Section 14's open decision 4 — dual control scope — lands here when it is built.

---

## 10. `token.Token` marshals as hex

**Design:** does not specify a wire format.

**Code:** `MarshalText`/`UnmarshalText` render the token as hex everywhere.

Without it a `Token` reaches JSON as its underlying `[8]byte` and encodes as an
array of numbers. That is valid JSON, unreadable in a log, and a different shape
from every other place a token appears — `/v1/fetch` called `String()`
explicitly while `/v1/attributes` embedded the raw type, and the two endpoints
disagreed. Implementing `TextMarshaler` on the type fixes it once.

---

## Open items from the design that the code has not yet had to decide

These are section 14's open decisions, listed here because they will become code
choices:

1. **Largest single batch** — sets buffer sizing and the sort spill threshold in
   the file path.
2. **Vault outage policy** — whether `keys.Key` is destroyed at run end or held
   for the process lifetime. `Destroy` supports both; nothing has chosen yet.
3. **30-day retention coverage** — not a code question, but it bounds how long
   `k1` stays exploitable after rotation.
4. **Dual control scope** — will become an authorization requirement on the
   gateway and on the rotation tooling.

---

## 11. The vault's audit attributes calls to the gateway, not the end caller

**Design:** section 7 requires "per-request authz and full audit including row
counts"; section 13 requires the gateway to be the single entry point.

**Code:** both are implemented, but they interact awkwardly. The gateway
authenticates the end caller and audits it correctly:

```
principal=settlement capability=api:detokenize rows=1 status=422
```

The vault service, one hop later, sees only the gateway's own credential:

```
principal=gateway missing=1 requested=1 sample=[deadbeefdeadbeef]
```

So neither audit is complete on its own. Correlating them needs both logs, and
the vault — the service that actually decrypted something — cannot attribute the
request to the application that asked for it.

**Why it is this way:** the alternative is for the gateway to forward the end
caller's identity, and for the vault to trust it. That is a real trust
relationship to introduce into the service holding the DEK, and it should be a
deliberate decision rather than a convenience.

**Options, for whoever picks this up:**

1. Propagate a signed assertion of the caller's identity, which the vault
   verifies. Correct, and the most work.
2. Have the gateway pass a correlation ID that both audits record. Cheap, and
   makes the join reliable without the vault trusting anything.
3. Give each end caller its own vault credential and have the gateway select
   it. Strongest attribution, but multiplies credential management and puts
   caller identity into the vault's configuration.

Option 2 is probably the right first step. Nothing here is blocking, but an
assessor asking "which application decrypted this card" should not need two log
sources and a timestamp join to find out.

---

## 12. Dual-write (step A2) is not implemented

**Design:** section 10.1 step A2 — "Enable dual-write: new assignments write
`HMAC(k1, PAN)` and `HMAC(k2, PAN)`. Cheap: the PAN is in hand at assignment
time, no vault read."

**Code:** not implemented. `rotatesvc` builds the v2 generation from everything
at or below the watermark, and the schema and the swap both support a second
generation, but the tokenize service does not write to both tables during a
rotation.

**What that means in practice.** A rotation today must be run against a quiesced
system, or the mappings assigned between the watermark and the cutover are
missing from v2. The verification gate catches that — the row counts will
differ — so the failure is loud rather than silent. But it turns Phase A from
"online with full rollback available throughout" into a longer window than the
design intends.

**What it needs:** a second `index.Hasher` under k2 in `batch.Tokenizer`, and an
insert into the v2 table alongside the v1 one, using the same `token_id`
(`OVERRIDING SYSTEM VALUE`, as the build already does). The rotation's final
catch-up at Phase B then has nothing to do, which is the point.

It is a contained change and the pieces it needs are all present. It was left
out rather than half-built because a dual-write that silently misses rows is
worse than none — the gate would catch it, but only at the end of a long build.
