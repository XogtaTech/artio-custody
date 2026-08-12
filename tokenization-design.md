# PCI Tokenization Platform — Design

Status: **draft for review**. Diagrams are mermaid; edit the fenced blocks directly.

---

## Contents

1. [What this system does](#1-what-this-system-does)
2. [The core idea](#2-the-core-idea-deterministic-lookup-random-token)
3. [What is stored where](#3-what-is-stored-where)
4. [Key architecture](#4-key-architecture)
5. [Flow — file tokenization](#5-flow--file-tokenization-dominant-path)
6. [Flow — API tokenization](#6-flow--api-tokenization-minority-path)
7. [Flow — detokenization](#7-flow--detokenization)
8. [Storage layout](#8-storage-layout)
9. [DR and the ordering rule](#9-dr-and-the-ordering-rule)
10. [Key rotation](#10-key-rotation)
    - [10.1 Rotation runbook](#101-rotation-runbook)
11. [Sizing](#11-sizing)
12. [Residual risks](#12-residual-risks)
13. [PCI scope and network boundary](#13-pci-scope-and-network-boundary)
14. [Open decisions](#14-open-decisions)
15. [Development and test environments](#15-development-and-test-environments)

---

## Decision status at a glance

| Area | Status |
|---|---|
| Token is random, assigned by vault | **decided** |
| Lookup key is `HMAC(k_index, PAN)` — deterministic, one-way | **decided** |
| PAN at rest is AES-GCM, never raw, never FPE | **decided** (2026-08-12: was GCM-SIV; see §3.1) |
| Postgres is system of record; parquet is derived | **decided** |
| Split tokenize / detokenize services, split key capabilities | **decided** |
| Single-primary Postgres, no sharded assignment | **decided** |
| Sort-merge for file path, point lookups only for API | **decided** |
| Batch turnaround — within the hour | **decided** |
| **Vault stores and provisions key material; crypto runs in our process** — no Transit, no Managed Keys, no HSM | **decided** |
| **Dedicated crypto platform** — hardened nodes, no co-resident workloads, no parsers | **decided** |
| **HashiCorp Vault holds key material at rest; keys are exportable** — platform fetches and computes. No HSM hardware | **decided** |
| Vault unseal mechanism — Shamir custodian shares vs Transit auto-unseal | **OPEN** |
| Key material in process memory, compensated by platform hardening; SGX available on Ice Lake-SP but **not adopted** | **decided** |
| `k_index` rotation — full recompute every **6 months**, `k1` destroyed each cycle | **decided** |
| Backup retention — **30 days**, comfortably inside the rotation interval | **decided** |
| Vault reachable equally from primary and DR, with its own DR replication | **decided** |
| Sync replication mode — `remote_apply` | **decided** |
| Hardware — Cisco UCS C240 M6L, 1 TB RAM, working set fully resident | **decided** |
| Largest single batch size | **OPEN** |

---

## 1. What this system does

Cards come in, tokens go out. The same card always produces the same token, so downstream systems can join, deduplicate and analyse without ever holding a card number. A separate, tightly controlled path converts tokens back into cards for the few consumers that genuinely need it — settlement, chargebacks, processor submission.

Two properties do all the work:

- **The lookup is deterministic.** The same PAN always hashes to the same index key, which is how we find an existing mapping.
- **The token is not.** It is random, assigned once, and carries no information about the card.

FPE was rejected as the tokenization function: a derived token means anyone who obtains the key can reverse every token ever issued. A vault-assigned random token has no such property — the token is a pointer, not a ciphertext.

---

## 2. The core idea: deterministic lookup, random token

```mermaid
flowchart LR
    subgraph FWD["Tokenize"]
        direction LR
        P1["PAN"] -->|"HMAC with k_index<br/>deterministic, one-way"| H["pan_hmac<br/>12 bytes"]
        H -->|"index lookup"| T1["token<br/>8 bytes, random"]
    end

    subgraph REV["Detokenize"]
        direction LR
        T2["token"] -->|"vault lookup"| C["pan_ct"]
        C -->|"decrypt with DEK"| P2["PAN"]
    end
```

What each direction costs an attacker:

```mermaid
flowchart TB
    A["Holds tokens only"] --> A1["Nothing derivable.<br/>Token has no relationship to the PAN."]
    B["Holds hot table dump<br/>pan_hmac plus token"] --> B1["Nothing derivable without k_index.<br/>Cannot test candidate PANs."]
    C["Holds hot table plus k_index"] --> C1["Brute-force the PAN space.<br/>Feasible. See residual risk 1."]
    D["Holds vault plus DEK"] --> D1["Full PAN recovery.<br/>This is why it is a separate service."]
```

**Deterministic is not the same as reversible.** The lookup key must be deterministic so we can find existing mappings, but it must not be reversible. HMAC gives both properties; deterministic encryption such as FPE or AES-SIV would give determinism *plus* reversibility, putting a decryptable PAN column inside the highest-volume service. That is the reason the index is a keyed hash and not a cipher.

---

## 3. What is stored where

```mermaid
flowchart TB
    subgraph HOT["Tokenization domain"]
        SH["Parquet shards<br/>pan_hmac to token<br/>20 bytes per row"]
        PG1["Postgres hot table<br/>token_id, pan_hmac, token,<br/>batch_id, created_at"]
    end

    subgraph VLT["Detokenization domain"]
        PG2["Postgres vault table<br/>token to pan_ct<br/>AES-GCM"]
    end

    N1["Contains no raw PAN<br/>and nothing reversible to a PAN"]
    N2["Encrypted PAN only.<br/>Separate DEK, separate service,<br/>separate authz, audited access"]

    HOT --- N1
    VLT --- N2
```

| Field | Size | Derivation | Reversible? |
|---|---|---|---|
| `pan_hmac` | 12 B | `HMAC-SHA256(k_index, PAN)` truncated to 96 bits | no |
| `token` | 8 B | CSPRNG, unique, assigned once | no |
| `pan_ct` | 24 B | `AES-GCM(DEK, nonce=token, PAN)` | yes, with DEK |

**Raw PAN exists nowhere at rest.** It lives only transiently in service memory during a tokenize or detokenize call.

Two notes on the field choices:

- **96-bit truncation** on `pan_hmac` gives a collision probability of roughly 1.6e-12 at 500M rows. 64 bits would give about 0.7%, which means two cards sharing a token — not acceptable.
- **Nonce = token.** The token is already unique by constraint, so the nonce never repeats and it does not need storing. GCM derives its initial counter block from the nonce and the tag covers it, so a row decrypted under the wrong token fails authentication rather than returning another card's PAN. Shuffling rows produces decrypt failures.

### 3.1 Why AES-GCM and not AES-GCM-SIV (2026-08-12)

The original choice was AES-GCM-SIV (RFC 8452), for nonce-misuse resistance. It was changed for one reason: **AES-GCM-SIV is not a FIPS-approved mode.** It was submitted to NIST in 2019 and remains unapproved, and it is absent from OpenSSL's FIPS provider for the same reason. A platform claiming FIPS 140-3 cannot encrypt its most sensitive ciphertext with an unapproved mode.

AES-GCM is approved under SP 800-38D, and it comes from the Go Cryptographic Module — CMVP certificate #5247 — so building with `GOFIPS140=v1.0.0` puts `pan_ct` encryption inside a validated boundary. GCM-SIV could never have that property.

**Why GCM is safe here despite not tolerating nonce reuse.** Repeating a `(key, nonce)` pair across two *different* plaintexts under GCM leaks the GHASH subkey and enables forgery. That is structurally impossible in this design, for three reasons that hold together:

1. The nonce is the token, and tokens are unique by `PRIMARY KEY (token)` — enforced at insert, not assumed from the random draw.
2. The token-to-PAN binding is immutable for life, so a nonce is never presented with a second, different plaintext. Re-encrypting a row reproduces an identical ciphertext, which is deterministic rather than leaky.
3. DEK rotation changes the key and not the token, so the same nonce under a new version is a different pair.

**What it costs.** `PRIMARY KEY (token)` changes status. Under GCM-SIV a repeated token would have been survivable; under GCM it is the control preventing catastrophe. Anything weakening it — a generator that skips the insert check, a bulk load disabling constraints, a restore merging two vaults — is now a cryptographic failure rather than a data-integrity one.

**What it does not cost.** A 12-byte nonce and 16-byte tag, same as GCM-SIV, so `pan_ct` keeps its stored width and the schema does not move.

**Migration.** Ciphertexts written under GCM-SIV cannot be read by GCM. The existing online DEK rotation is the mechanism: rotate to a new DEK version, and the resumable re-encrypt carries the corpus across. `core/gcmsiv` is retained for that window and for nothing else.

---

## 4. Key architecture

Two keys, and neither service can do the other's job. (Three since 2026-08-12, with `k_fpe` for format-preserving tokenization of `pii` columns — a separate capability on a separate host. See `core/fpe`.)

### 4.0 One key per purpose, globally — and what that forecloses

Stated up front because it is the first thing a privacy assessor asks and the first thing a reader assumes wrongly.

Each key is **global and versioned**. Versions are *temporal* — they exist so a key can be rotated while old ciphertext stays readable — and are **not** a partitioning of the data. There is no per-tenant, per-subject, per-dataset or per-record DEK, and no multi-tenancy concept anywhere in the platform.

The consequence:

> **Crypto-shredding is not supported.** An erasure request cannot be honoured by destroying a key. Deleting the DEK does not erase one data subject — it destroys every PAN in the vault. Erasure must be a row-level delete, with the ordinary difficulty that carries around backups, the warm standby, and sealed parquet segments.

This is a deliberate simplification, not an oversight. A per-subject key hierarchy would touch key custody, the rotation design in section 10, the DR posture in section 9 and the batch hit path in section 11 — it is a different system, not a setting.

Nothing here claims otherwise, and nothing built on top of it should. The privacy-regulation posture, including why tokenization gives PCI descoping but no GDPR or Law 25 equivalent, is in the Snook design document §6.4.

```mermaid
flowchart LR
    subgraph V["HashiCorp Vault"]
        KI["k_index"]
        DEK["DEK"]
    end

    subgraph TS["Tokenization service<br/>high volume"]
        T1["HMAC PANs"]
        T2["holds no DEK"]
    end

    subgraph DS["Vault service<br/>low volume, audited"]
        D1["store and fetch pan_ct"]
    end

    KI -->|"provisions k_index"| TS
    DEK -->|"provisions DEK"| DS
    TS -->|"store token and PAN<br/>narrow call, new PANs only"| DS
    DEK -.->|"never provisioned"| TS
    KI -.->|"never provisioned"| DS
```

| Service | `k_index` | DEK |
|---|---|---|
| Tokenize | yes | **none** |
| Vault service | **none** | yes |

> **Consequence of Vault-as-keystore.** When Vault performed the crypto, it could grant *encrypt-without-decrypt* on the DEK, and the tokenize service could write `pan_ct` while being structurally unable to read it. Holding raw key material removes that option — whoever has the bytes can do both.
>
> To preserve the separation, **the tokenize service must not hold the DEK at all.** New PANs are handed to the vault service through a narrow `store(token, PAN)` call; the vault service owns the DEK and exposes `store` and `fetch` under separate authorization. The high-volume service that holds all 500M mappings still cannot read the vault — enforced now by process boundary rather than key policy.

Without that indirection, a single compromise of the tokenization host yields the mappings *and* the ability to decrypt the vault, which collapses the two-independent-compromises property the whole design rests on.

### Isolate the HMAC from the parsers

```mermaid
flowchart LR
    F["Parquet / Avro input<br/>attacker-influenced binary"] --> E["ETL engine<br/>parsers, decompressors"]
    E -->|"unix socket<br/>batch of PANs"| HS["HMAC service<br/>holds k_index<br/>no file parsing<br/>no network listener"]
    HS -->|"batch of pan_hmac"| E
```

The process holding `k_index` should not be the process parsing untrusted binary input. Parquet and Avro decoders are a productive memory-safety attack surface; a parser bug in a process holding the key is a key compromise. Batched IPC at these rates is negligible.

---

## 5. Flow — file tokenization (dominant path)

No random-access index is needed. Sort the batch, merge-scan the shards. Memory is `O(batch)`, not `O(corpus)`.

```mermaid
sequenceDiagram
    autonumber
    participant F as Input file
    participant E as ETL engine
    participant H as HMAC service
    participant S as Sorted shards
    participant P as Postgres primary
    participant D as DR standby
    participant O as Output file

    F->>E: read batch
    E->>H: batch of PANs
    H-->>E: batch of pan_hmac
    E->>E: sort by pan_hmac, dedupe
    E->>S: merge scan
    S-->>E: hits with existing tokens
    Note over E: about 99 percent resolve here
    E->>P: insert misses, parallel per partition
    P->>D: stream WAL
    D-->>P: confirm
    P-->>E: all commits acknowledged
    Note over E,O: emit only after replication is confirmed
    E->>O: write tokens
```

Two duplicate-assignment hazards this path must handle:

- **Intra-batch.** The same new PAN appearing many times in one file. Dedupe by `pan_hmac` before assignment — this falls out of the sort you are already doing for index locality. Assign once, fan the token back out to every occurrence.
- **Concurrency.** `INSERT ... ON CONFLICT (pan_hmac) DO NOTHING RETURNING token`, and re-select on an empty return. The `UNIQUE(pan_hmac)` constraint is the backstop, which is why Postgres and not parquet is the authority.

Sorting by `pan_hmac` before insert also turns scattered B-tree leaf writes into near-sequential ones. Both index keys are uniformly random by construction, so this is the only locality available.

---

## 6. Flow — API tokenization (minority path)

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant A as API
    participant H as HMAC service
    participant X as Cache plus index
    participant P as Postgres

    C->>A: tokenize PAN
    A->>H: HMAC
    H-->>A: pan_hmac
    A->>X: lookup

    alt existing PAN
        X-->>A: token
        A-->>C: token, sub-millisecond
    else new PAN
        A->>A: hold for micro-batch window, 10 to 20 ms
        A->>P: assign, sync commit
        P-->>A: token
        A-->>C: token, 30 to 90 ms
    end
```

**Split the endpoints.** The latency gap between the two branches is 30x to 90x and trivially measurable, which makes it an oracle for "is this card already known to you".

| Endpoint | Behaviour | Latency |
|---|---|---|
| `/lookup` | never creates; returns only for known PANs; tight authz | full speed |
| `/tokenize` | may create; **fixed-floor response time** around 100 ms; rate-limited, audited | padded |

Only the creating endpoint pays the padding, and it is the low-volume one.

Micro-batching also makes synchronous replication affordable on this path:

| Commit granularity | Commits/s at 5K/s new | Concurrency needed at 80 ms RTT |
|---|---|---|
| One per PAN | 5,000 | ~400 in-flight |
| 10 ms window, ~50 per commit | 100 | ~8 |
| 20 ms window, ~100 per commit | 50 | ~4 |

---

## 7. Flow — detokenization

Pure lookup and decrypt. **No minting path exists here** — every token presented already exists.

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller or file
    participant D as Detokenize service
    participant R as Read replica or DR standby
    participant K as Vault DEK, decrypt-only
    participant O as Output

    C->>D: tokens
    D->>D: sort tokens
    D->>R: merge scan on token-sorted vault
    R-->>D: pan_ct rows
    D->>K: decrypt
    K-->>D: PANs
    D->>O: envelope-encrypted output to recipient key
```

Because it never writes:

- **Serve from a read replica**, including the otherwise-idle DR standby.
- **No replication gate.** The ordering rule in section 9 applies only to tokenization.
- **No delta merge in the common case** — tokens being detokenized were issued earlier and are already compacted. A single `token_id > watermark` check covers the exception.
- **A bug here can leak but cannot corrupt.** No path to duplicate tokens or orphaned mappings.

### Token-not-found is a security event

Not a routine miss. It means either a **forged or guessed token** (probing signal) or a **lost mapping** (the orphan case in section 9). Alert on it. In a 10M-row bulk job, a handful of silently skipped rows is exactly how the orphan case stays invisible for months.

### The output file is your largest exposure

Everything upstream holds zero raw PAN. Then a bulk detokenize writes a file of live card numbers. None of the cryptography above protects that artifact.

- Envelope-encrypt **to the recipient's key**, not a platform key — the platform should not be able to read what it just produced
- Stream to destination rather than staging on local disk
- Hard TTL with verified deletion, measured in hours
- Per-request authz and full audit including row counts; a 10M-row job should need different approval than a 100-row job

---

## 8. Storage layout

An LSM. New batches land in a small delta; compaction folds them into sorted, non-overlapping shards.

```mermaid
flowchart TB
    subgraph READ["Lookup path"]
        Q["pan_hmac"] --> RT["Route by hash prefix<br/>exact, arithmetic, no filter"]
        RT --> SI["Sparse in-memory index<br/>every 1024th key, 10 MB"]
        SI --> SHD["mmap sorted shard<br/>one cold page touch"]
        Q --> DL["Delta<br/>rows since last watermark<br/>in memory, small"]
    end

    PG["Postgres hot table<br/>system of record"] -->|"write parquet by batch"| DL
    DL -->|"daily compaction"| SHD
```

**No Bloom filters anywhere.** `pan_hmac` is uniformly distributed and we control compaction, so shards are built as **non-overlapping hash ranges** and routing is arithmetic rather than probabilistic. A global filter would only ever answer "definitely new", which saves one probe immediately before a synchronous commit — worthless. Per-shard filters are unnecessary once ranges do not overlap.

**mmap, not heap.** Sorted immutable regions mean the kernel page cache decides residency, Go's GC never walks the structure, and restart is instant rather than a multi-minute rebuild.

### The delta is a correctness dependency, not a cache

A false "this PAN is new" verdict costs a duplicate token, so the lookup structure must be **complete**, including mappings assigned seconds ago:

```
shards (up to watermark W)  ∪  delta (everything after W)
```

The delta must be exactly reconstructible on restart via `SELECT ... WHERE token_id > W`. If the watermark is wrong or the delta is lost with no rebuild, the system silently re-tokenizes known PANs. **Write a test for this.**

---

## 9. DR and the ordering rule

Tokens are assigned once, at the primary, and replicated. Parquet is derived from Postgres on each side — never independently assigned.

```mermaid
flowchart LR
    subgraph PRI["Primary site"]
        P1["Postgres primary<br/>assigns tokens"] --> PQ1["Parquet derived"]
    end
    subgraph SEC["DR site"]
        P2["Postgres standby<br/>read-only"] --> PQ2["Parquet derived"]
    end
    P1 -->|"streaming replication"| P2
```

### The rule

```mermaid
flowchart LR
    A["assign"] --> B["commit,<br/>replication confirmed"] --> C["emit output"]
```

**Never release a token to a caller before its mapping is durable on both sides.**

### What breaks without it

```mermaid
sequenceDiagram
    autonumber
    participant P as Primary
    participant C as Caller
    participant D as DR
    P->>P: assign token T for PAN
    P->>C: emit T in output file
    Note over P,D: WAL has not reached DR yet
    P--xD: primary dies
    Note over D: DR has no record of T.<br/>T is in the caller's hands.<br/>That card can never be detokenized.
```

This is not recoverable by backfill — the mapping never existed anywhere else.

Configuration: `synchronous_standby_names` set, `synchronous_commit = remote_write` (or `remote_apply` if DR reads must be immediately consistent), committing **once per batch**. At batch granularity the round trip amortizes over 100k+ rows and costs effectively nothing.

### Replication lag is a correctness gate

If the standby falls behind or drops out, **stop assigning new tokens** — fail the batch, or degrade to lookup-only for known PANs. This is a hard gate in the assignment path, not a dashboard alert. Postgres enforces it if `synchronous_standby_names` is set; the runbook must say not to clear it under pressure.

### Key material at DR

Vault is reachable equally from both sites and has its own DR, so the standby can fetch `k_index` and the DEK and therefore tokenize after failover rather than only detokenize.

**Failover has a hard ordering dependency.** Under Vault DR replication the secondary is a warm standby that does not serve client requests until promoted:

```mermaid
flowchart LR
    A["promote Vault<br/>DR secondary"] --> B["promote Postgres<br/>standby"] --> C["start tokenization<br/>platform, fetch keys"]
```

Start the platform before Vault is promoted and key fetch fails — presenting as an application fault at the worst possible moment. Confirm which replication mode is in use: under *performance* replication secondaries serve locally and this ordering does not apply.

**The promotion procedure is on the RTO critical path.** Vault DR promotion requires a DR operation token generated against unseal or recovery key holders. If that means assembling custodians out of hours, their availability is the recovery time — the technical failover may be minutes while the human step is hours. See dual-control scope in section 14.

**Unseal sits ahead of everything.** With no HSM in the estate, the promoted cluster is unsealed either by Shamir custodians or by a Transit auto-unseal cluster that must itself survive the failure. Under Shamir this is a second human step before Vault serves anything at all — compounding the point above.

**Vault availability gates batch processing.** With the short key window — fetch at run start, zeroize at run end — every run needs Vault up. Holding key material for the process lifetime reduces the coupling at the cost of more exposure. This is a deliberate trade, and the runbook needs an answer: does a Vault outage stop tokenization, or do we hold key material through it?

> **DR drills must exercise the key path.** Vault auth binds to service identity — AppRole, Kubernetes service account, TLS cert — so policies that work from the primary can silently fail from DR if nobody tries. A drill that only fails over the database proves nothing here. It must include: DR fetches both keys, tokenizes a new PAN, and detokenizes an existing token.

### Initial load is the exception

500M rows one-time. Use bulk `COPY`, build indexes after load, and run with async replication plus a **single verification barrier at the end** — confirm DR has every batch before any output is released — then flip to synchronous for steady state. During a controlled migration you own both ends and can verify completeness in bulk.

### Parquet equivalence

Deriving on both sides independently is fine and self-healing. Do not chase byte-identity — Postgres gives no row order without an explicit `ORDER BY`, and compression is not deterministic. Verify **semantic** equivalence per batch with a cheap aggregate: row count, `sum(token_id)`, min/max.

---

## 10. Key rotation

Three values, three completely different stories.

| Value | Rotates? | Mechanism | Window needed |
|---|---|---|---|
| `token` | **never** | — | — |
| `pan_ct` / DEK | freely | fetch both versions, re-encrypt inside the vault service | **none — runs online** |
| `pan_hmac` / `k_index` | expensive | see below | yes |

**Tokens are immutable for life.** They are the stable join key across every downstream consumer, including files already delivered and partner systems outside your control. Rotating them would break repeatability, which is the entire purpose of the platform.

**DEK rotation is contained, but no longer free.** Vault provisions `DEK_v1` and `DEK_v2`; the vault service streams its own table, decrypting under v1 and re-encrypting under v2. The index does not move, tokens do not move, downstream sees nothing, and it runs online.

The cost of Vault-as-keystore shows up here: **plaintext PAN now passes through our process** during the rewrite, where a server-side `rewrap` would have kept it inside Vault. Treat DEK rotation with the same controls as the `k_index` recompute — run it on the crypto node that already holds the DEK, stream one row at a time, zeroize, never stage to disk.

### Why `k_index` is different

```mermaid
flowchart LR
    subgraph OK["DEK — swap works"]
        C1["pan_ct v1"] -->|"decrypt with old"| PP["PAN"] -->|"encrypt with new"| C2["pan_ct v2"]
    end
    subgraph BAD["k_index — no swap exists"]
        H1["pan_hmac v1"] -.->|"NO PATH<br/>HMAC is one-way"| H2["pan_hmac v2"]
        PA["PAN"] -->|"HMAC k2"| H2
    end
```

You cannot compute `HMAC(k2, PAN)` from `HMAC(k1, PAN)`. The only input that produces the v2 value is the PAN itself. A create-old-key / create-new-key / swap rotation therefore **never completes**: old entries are frozen under `k1` forever, `k1` stays live because it still serves 99% of lookups, and you have doubled the index machinery while retiring nothing.

### The three real options

| Approach | Migrates old entries? | Needs PAN? | Can `k1` be destroyed? |
|---|---|---|---|
| Dual index and swap | **no, never completes** | no | no |
| Chaining `HMAC(k2, hmac_v1)` | yes | no | no — still needed for new onboards |
| Full recompute from vault | yes | **yes** | **yes** |

**Chaining** is the emergency path — it neutralises a past `k1` leak without touching a single PAN, because an attacker holding only `k1` cannot reach `hmac_v2` without `k2`. Costs: `k1` stays operationally live, chain depth grows about 11 deep after five years at a six-month cadence, and it is a non-standard construction that should get crypto review. A unique-constraint violation during rotation must be a hard stop.

**Full recompute** is the only complete rotation, and the enclave makes it safe:

```mermaid
flowchart LR
    subgraph ENC["Inside attested enclave"]
        direction LR
        A["pan_ct"] -->|"decrypt DEK"| B["PAN"] -->|"HMAC k2"| C["pan_hmac v2"] --> D["zeroize"]
    end
    ENC --> OUT["new index<br/>k1 destroyable"]
```

Plaintext exists only in enclave memory, one row at a time, never written to disk, not readable by the host OS. Stream 500M rows through during the maintenance window.

Without an enclave this job needs decrypt-DEK and `k_index` simultaneously — exactly the combination the capability split in section 4 exists to prevent, running over every card you hold.

---

## 10.1 Rotation runbook

**Assumptions:** a 1-hour downtime window is available for the cutover. Capacity exists to hold both generations simultaneously, but is restricted — see the capacity plan.

The build cannot fit in the window and does not need to. It runs **online, with the system live**, and the window is spent on quiesce, verification, swap and smoke test — with rollback margin left over.

### Timeline

```mermaid
gantt
    title Rotation timeline
    dateFormat HH:mm
    axisFormat %H:%M
    section Phase A — live
    Crypto pass                :a1, 00:00, 30m
    Postgres v2 load           :a2, after a1, 60m
    Shard v2 build             :a3, after a1, 25m
    section Phase B — window
    Quiesce and drain          :crit, b1, after a2, 5m
    Final catch-up             :crit, b2, after b1, 10m
    Verify                     :crit, b3, after b2, 15m
    Swap                       :crit, b4, after b3, 2m
    Smoke test                 :crit, b5, after b4, 10m
    Rollback reserve           :b6, after b5, 18m
```

42 minutes committed inside the window, 18 minutes reserve.

**Postgres dominates Phase A, not crypto.** Rotation is two operations per row — decrypt `pan_ct`, then HMAC with `k2` — so 1B operations total, which is roughly 15–30 minutes at software speed and parallel across cores. Loading the v2 table and building `UNIQUE(pan_hmac_v2)` over 500M random keys is the long pole.

Phase A runs **online with full rollback available throughout**, so its duration is an operational inconvenience rather than a risk. Parallelism across the 32–64 hash partitions is the lever if you want it shorter.

### Phase A — online build, no downtime

| # | Step | Notes |
|---|---|---|
| A1 | Record watermark `W = max(token_id)` | clean boundary between bulk build and dual-write |
| A2 | **Enable dual-write** — new assignments write `HMAC(k1, PAN)` and `HMAC(k2, PAN)` | cheap: the PAN is in hand at assignment time, no vault read |
| A3 | Stream `token_id <= W` through the enclave: `pan_ct → decrypt → HMAC(k2) → zeroize` | plaintext never leaves enclave memory |
| A4 | From that **single pass**, emit both the Postgres v2 load and the v2 shard sort input | avoids a second full read and halves temp space |
| A5 | Load v2 table, build `UNIQUE(pan_hmac_v2)`, build v2 shards | parallel across the 32–64 hash partitions |

A unique-constraint violation at A5 is a **hard stop**, not a skipped row.

### Phase B — the window

```mermaid
sequenceDiagram
    autonumber
    participant OPS as Operator
    participant APP as Tokenization service
    participant PG as Postgres primary
    participant DR as DR standby
    participant SH as Shard pointer

    Note over OPS,SH: window opens
    OPS->>APP: quiesce writes
    APP-->>OPS: in-flight drained
    OPS->>PG: final catch-up, token_id greater than W
    PG->>DR: replicate
    DR-->>PG: confirmed
    OPS->>PG: verify counts and checksums
    PG-->>OPS: v1 and v2 identical
    Note over OPS: GO / NO-GO decision
    OPS->>SH: flip pointer to v2 shards
    OPS->>PG: rename swap, lock_timeout 2s
    OPS->>APP: resume writes, k2 only
    APP-->>OPS: smoke test passed
    Note over OPS,SH: window closes, v1 retained for soak
```

**Verification gate (B3).** The failure mode here is silent, so this is not optional:

```sql
-- token sets must be identical
SELECT count(*), sum(token_id), min(token_id), max(token_id) FROM pan_index_v1;
SELECT count(*), sum(token_id), min(token_id), max(token_id) FROM pan_index_v2;
```

Plus a sampled round-trip: draw N random PANs from the vault and confirm each resolves to **the same token** through both generations. Catches truncation, a dropped partition, a silently skipped batch.

**The swap (B4).** Shard pointer first — that is an atomic swap of which files are mmap'd, no database lock. Then Postgres:

```sql
SET lock_timeout = '2s';
BEGIN;
  ALTER TABLE pan_index    RENAME TO pan_index_v1;
  ALTER TABLE pan_index_v2 RENAME TO pan_index;
COMMIT;
```

Metadata-only, sub-second when it lands. `ACCESS EXCLUSIVE` **queues ahead of new readers**, so one long-running query stacks everything behind it — use the short `lock_timeout` and retry in a loop rather than waiting.

### Abort criteria

Any of these means no swap, or roll back if already swapped:

| Trigger | Action |
|---|---|
| Count or checksum mismatch between generations | abort before swap |
| Sampled round-trip mismatch | abort before swap |
| Unique violation during build | abort in Phase A |
| DR replication lag above threshold at window open | postpone the window |
| Rename cannot acquire lock after 5 minutes of retries | roll back pointer flip, abort |
| Smoke test failure | flip pointer back, rename back |

**Rollback deadline: T+50.** Decide by then to leave 10 minutes to reverse inside the window.

Rollback is instant up to Phase C because dual-write keeps v1 complete and current throughout. That is what makes this safe to attempt.

### Phase C — soak and cleanup

| # | Step | Frees |
|---|---|---|
| C1 | Drop v1 shards after smoke test passes | 10 GB — rebuildable from Postgres in ~20 min |
| C2 | Soak on v2 for an agreed period, dual-write still on | — |
| C3 | Disable dual-write | — |
| C4 | Drop v1 table | 95 GB |
| C5 | **Destroy `k1`** | completes the rotation |

Until C5 the rotation is not actually complete — `k1` still exists and the old index is still recoverable.

**Destroy `k1` at C5; do not retain it to keep old backups convenient.** Doing so extends the exact exposure the rotation exists to end. The trade is acceptable because a pre-rotation restore loses **recovery time, not data**: rotation never touches `token → pan_ct`, so `pan_hmac` is always recomputable from the vault under whichever key is current. A restored pre-rotation backup needs an index rebuild — the same few hours as Phase A — and the irreplaceable part survives untouched.

> **DEK version retention must cover the backup window.** If `min_decryption_version` advances past what your oldest retained backup needs, that backup becomes genuinely unrecoverable rather than merely slow to recover. Keep DEK versions for at least the full 30 days.

### Capacity plan — restricted

| Moment | Postgres | Shards | Temp | Total |
|---|---|---|---|---|
| Steady state | 95 GB | 10 GB | — | 105 GB |
| Crypto pass and sort | 95 | 10 | ~30 | 135 |
| **v2 loading — peak** | **190** | **10** | **~30** | **230 GB** |
| v2 shards built, temp released | 190 | 20 | — | 210 |
| After C1 | 190 | 10 | — | 200 |
| After C4 | 95 | 10 | — | 105 |

Mitigations if 230 GB is tight:

- **Single-pass emit (A4)** — feed the Postgres load and the shard sort from the same crypto stream rather than re-reading Postgres. Largest single saving on temp.
- **Separate tablespace for v2** so the build does not compete with the live table's headroom, and can sit on temporarily attached storage.
- **Drop v1 shards immediately after smoke test** rather than after soak.
- If v1 Postgres must be dropped before soak, understand the cost: **rollback degrades from an instant pointer flip to a 2–3 hour rebuild from the vault.** That is a real reduction in safety, and it is the wrong place to save 95 GB.

**Do not overlook WAL.** Building ~95 GB of table and indexes generates on the order of 150–200 GB of WAL, all of which streams to DR. Check primary WAL retention, DR disk, and link capacity before starting. Building the v2 table `UNLOGGED` would avoid this but is **not an option** — unlogged tables are not replicated, so DR would not have v2 at cutover.

---

## 11. Sizing

### Index memory — why the original 15 GB estimate was misleading

| Approach | Forward | Reverse | Resident RAM |
|---|---|---|---|
| Go `map[[8]byte][8]byte` | ~11 GB | ~11 GB | **22 GB**, ~33 GB peak while growing |
| Custom open addressing, 12B+8B at 70% load | ~14 GB | ~10 GB | **24 GB** |
| **mmap sorted shards** | 10 GB on disk | 7 GB on disk | **hot pages only, 1 to 3 GB** |

15 GB was one direction, not both — and the whole framing assumed random access. **For the file path, sort-merge makes it `O(batch)` and the question disappears.**

### Postgres at 500M rows

| | Size |
|---|---|
| Hot table heap | ~60 GB |
| Hot table indexes | ~35 GB |
| Vault (`pan_ct` at 24 B) | ~12 GB |

Hash-partition 32 to 64 ways on `pan_hmac` for vacuum sanity and per-partition cache locality. Write volume at 5K/s new is about 1 MB/s heap plus 2 to 5 MB/s WAL — trivial. The real constraint is that both unique index keys are uniformly random, giving ~10K random leaf touches/s with zero locality. NVMe handles this; throttled cloud storage may not.

### Crypto throughput

FF1 measured at ~300K/s on a single M4 core. HMAC-SHA256 over a 16-digit PAN is **cheaper** — two compressions on one block versus roughly 20 AES block operations for FF1 — so expect low single-digit millions per core. 500K/s is two cores with headroom.

**Compute was never the constraint. Key custody is.**

**Vault's role is custody and provisioning, not computation.** It stores `k_index` and the DEK, authenticates the caller, releases key material under a lease, and audits every fetch. It does not perform crypto on our behalf — **this platform is the dedicated crypto platform.**

| Option | `k_index` on compromise | |
|---|---|---|
| Vault Transit / Managed Keys | never leaves Vault | **rejected** — Vault performing our crypto |
| Network HSM, HMAC in-device | never leaves the device | **rejected** — crypto outside our process, and no HSM hardware in the estate |
| SGX enclave | sealed to attested enclave | **available on Ice Lake-SP, not adopted** — see below |
| **Vault-held, exportable, computed on platform** | exposed to host root while in use | **CHOSEN** |

### What Vault does and does not cover

There is **no HSM hardware** in this design. HashiCorp Vault is a software secrets manager; the two are separate products, and Vault's HSM integration (auto-unseal, seal wrapping) requires third-party hardware — Thales Luna, Entrust nShield, Utimaco, CloudHSM — which is not in the estate.

Key material is stored in Vault and **exported** to the crypto nodes, which perform the HMAC and the AEAD locally. Two keys, 64 bytes.

| Vault provides | Vault does not provide |
|---|---|
| Encrypted storage at rest under the barrier key | Tamper-resistant hardware |
| Authentication, authorization, leases | Protection once key material is released |
| Audit of every fetch | Any change to residual risk 1 |
| Versioning and rotation workflow | A FIPS-validated *hardware* root of trust |

Vault Enterprise's **FIPS 140-2 Inside** build offers a validated *software* cryptographic module. That is a real assurance claim and worth having if the licence covers it — but it is not a hardware claim, and should not be presented to an assessor as one.

> **Do not read "keys are in Vault" as closing residual risk 1.** Vault governs key material at rest and in transit, not after release. Once fetched, the key sits in process memory and host root reads it. What mitigates that risk is the dedicated hardened platform below — nothing else in this design does.

**The unseal mechanism is the real at-rest question**, and it is still open:

| Mechanism | At-rest protection | Availability cost |
|---|---|---|
| **Shamir shares** | root key split across custodians, never assembled in one place | **manual unseal on every Vault restart** — custodians must assemble |
| **Transit auto-unseal** | root key wrapped by a separate Vault cluster | automatic; adds a dependency on the unseal cluster |

With no HSM and no cloud KMS on-prem, those are the practical options. The choice matters twice over: it sets how well key material is protected at rest, and — because the short key window means every batch run fetches from Vault — it determines whether a Vault restart halts tokenization until people can be found. See section 9.

Compute is not a constraint. Ice Lake-SP has SHA-NI, so HMAC-SHA256 runs at several million per second per core against a within-the-hour requirement of ~2.8K/s for a 10M-row file.

SGX is genuinely available on this hardware and is recorded as *not adopted* rather than unavailable — it can be revisited if the residual below is later judged unacceptable. It was passed over for Intel's strategic shift toward TDX, SGX's side-channel history, the DCAP/PCCS infrastructure it requires on-prem, and the engineering weight of partitioning the application.

### Dedicated crypto platform

Hardening substitutes for the enclave, and it is load-bearing rather than cosmetic. The original exposure was that the process holding `k_index` also parsed attacker-influenced Parquet and Avro. Dedicating the platform removes that:

| Control | Effect |
|---|---|
| **No parsers on crypto nodes** | PANs arrive already extracted over a controlled channel; no untrusted binary decoding near the key |
| **No co-resident workloads** | nothing to pivot from |
| **Minimal software surface** | small auditable service; no shell or package manager at runtime |
| **Ingress restricted** | reachable only from the gateway and ETL engine |
| **Egress default-deny** | an attacker who obtains `k_index` still has to exfiltrate it |
| **Separate nodes for `k_index` and DEK** | preserves two-independent-compromises — see section 4 |
| **CIMC hardening** | on UCS the management controller is a live path to a running system's memory. Separate management network, tight access control, MFA |

Remaining realistic paths: a bug in the crypto service itself, management-plane compromise, or physical access.

> **`k_index` cannot be streamed.** Plaintext PANs can be — batch in, zeroize, bounded exposure. The key must stay resident for every HMAC, so hygiene and platform isolation are the controls, not streaming. Since the workload is batch-shaped, fetch the key at run start and zeroize at run end; between runs it is absent from memory entirely.

> **DR needs key material too.** Vault must be reachable from the standby site, or the DR Vault cluster replicated, so that DR can tokenize after failover rather than only detokenize.

> **Vault is a secrets manager, not an HSM.** Fetching `k_index` at runtime puts it in the process heap. Vault protects it at rest and in transit and gives you authn, audit and versioning — but not against heap dumps, core dumps, `/proc/pid/mem`, swap images, an attached debugger, a container escape, or a crash report shipped to an error tracker.

Minimum hygiene if the key is fetched: `mlockall`; `RLIMIT_CORE = 0` and `prctl(PR_SET_DUMPABLE, 0)`; never in environment variables; in Go keep it in an `mlock`ed `mmap` region outside the GC heap, since the runtime copies and moves `[]byte` and `string`; scrub that process from crash telemetry.

### Hardware and tuning

**Cisco UCS C240 M6L — 2 × Intel Xeon Gold 6338 (Ice Lake-SP), 64 cores / 128 threads, 1 TB RAM.**

| Property | Consequence |
|---|---|
| **SHA-NI and VAES** | both primitives hardware-accelerated; HMAC-SHA256 runs at millions/s per core against a ~2.8K/s requirement |
| **64 cores** | one core covers steady state; the rest exist for index builds and rotation |
| **1 TB RAM vs ~120 GB working set** | the whole database, indexes and mmap'd shards stay resident — the random B-tree access pattern never reaches disk |
| **2 NUMA nodes, ~512 GB each** | the working set fits inside a single node. Left unpinned it scatters and pays cross-socket latency on every random access — **pin it or measure it** |
| **2.0 GHz base clock** | high core count, moderate per-core speed. Parallelize every stage; do not write a single-threaded batch loop and expect the box to save you |
| **12 × LFF bays** | capacity, not IOPS — which is all this workload needs from disk once the working set is resident. Natural home for backups and retired shard generations |

Postgres starting points, to be tuned against real data:

| Setting | Rough target | Why |
|---|---|---|
| `shared_buffers` | 128–256 GB | hold the whole database |
| `effective_cache_size` | ~700 GB | so the planner knows the cache is real |
| `maintenance_work_mem` | 32–64 GB **per parallel worker** | keeps the ~6 GB index sort in memory; check against `max_parallel_maintenance_workers` so you do not oversubscribe |
| `max_parallel_maintenance_workers` | 8–16 | parallel B-tree builds — the main lever on rotation Phase A |
| `max_wal_size`, `checkpoint_completion_target` | large, 0.9 | spread checkpoint writeback so dirty pages do not burst onto LFF |

Durability still needs disk — WAL must fsync before a commit is acknowledged, and page cache cannot help there. Two earlier decisions absorb it: **commits amortized across the batch** rather than per row, and **`synchronous_commit = remote_apply`**, whose 10–80 ms replication round-trip already dominates a 5–10 ms local fsync.

### Concurrency model

**128 threads and 1 TB of RAM are a design input, not a deployment detail.** Every stage below is written to parallelize; none should be implemented as a single-threaded loop.

| Stage | Parallelism | Notes |
|---|---|---|
| HMAC pass | embarrassingly parallel | shard the batch across workers, no coordination |
| Sort by `pan_hmac` | **partition, then sort** | bucket by hash-range prefix first — buckets are already shard-ordered relative to each other, so each sorts independently with **no merge step** |
| Merge scan vs shards | one worker per hash range | each worker's slice against its own shard; small working set, no cross-worker state |
| Postgres insert | parallel per partition | see below |
| Index build | `max_parallel_maintenance_workers` | the main lever on rotation Phase A |
| Rotation crypto pass | partition by `token_id` range | decrypt, HMAC, emit — no shared state |
| Shard compaction | one worker per hash range | ranges are non-overlapping by construction |
| Bulk detokenize | partition by token range | sort, then parallel merge scan |

Partition-then-sort is the pattern to reach for throughout: because shards are **non-overlapping hash ranges**, bucketing by prefix gives both parallelism and correctly-ordered output for free.

#### Parallel inserts do not need two-phase commit

There is an apparent conflict between "parallel per-partition inserts" and "one commit per batch." A single Postgres transaction is bound to one backend, so parallel inserts across partitions mean multiple transactions — which looks like it breaks batch atomicity and invites 2PC.

It does not, because **token assignment is idempotent per PAN**. If some partitions commit and the job dies before the rest:

- the committed mappings are durable, replicated, and *correct*
- nothing was emitted, because emit happens only after all commits confirm
- on retry the same PANs hash identically, find their existing tokens via `ON CONFLICT ... DO NOTHING` plus re-select, and emit **the same tokens**

So a partial batch is not a corruption, it is a resumable one. Avoid `PREPARE TRANSACTION` — orphaned prepared transactions block vacuum and are a well-known operational hazard on a table this size.

The invariant to hold is **"emit only after every insert is committed and replicated"** — not "every insert in one transaction." Parallel commits also preserve the replication economics: N concurrent round-trips still cost roughly one round-trip of wall-clock.

#### Go specifics

- **Pass chunks, not rows.** Channel overhead is real at millions of items — distribute slices of 1,000–10,000 rows per send.
- **Reuse per-worker buffers**; avoid per-row allocation and `[]byte` → `string` conversions. This converges exactly with the memory-hygiene requirement above: the same reusable `mlock`ed buffers that avoid GC pressure also stop PAN copies scattering through the heap.
- **Keep large structures off-heap.** The mmap'd shards already do this; it keeps the GC from walking gigabytes.
- **Size worker pools to `GOMAXPROCS`**, not unbounded goroutines.
- **NUMA:** Go exposes no NUMA control. Pin at process level with `numactl`/`taskset`, or run one process per socket, so a worker pool does not straddle both nodes.

#### Where concurrency needs care

- **Token generation** must use `crypto/rand`, which is concurrency-safe. Never a shared `math/rand` source. `UNIQUE(token)` remains the backstop.
- **The delta** should be per-worker, merged at batch end — not a shared structure under lock.
- **The watermark** is single-threaded, advanced only at batch boundaries.

### Initial load

500M HMACs at software speed is **minutes, not hours** — roughly 8 minutes on a single core at 1M/s, under 30 minutes even at a conservative 300K/s, and trivially parallel across cores.

Crypto is not the gate. The initial load is bounded by **Postgres ingest and index build**: bulk `COPY`, indexes created after load rather than maintained during it, async replication with a single verification barrier at the end, then flip to synchronous for steady state. Budget a few hours for that, dominated by building two unique indexes over 500M uniformly-random keys.

---

## 12. Residual risks

The design reduces risk. It does not eliminate it.

| # | Risk | Mitigation | Residue |
|---|---|---|---|
| 1 | **`k_index` compromise** — with the key, ~10⁹ candidates per BIN at ~5×10⁹ HMAC/s on commodity GPUs is about 0.2 s per BIN; the full active BIN space in hours on one GPU | dedicated hardened crypto nodes, no parsers, network default-deny both directions, CIMC hardening, memory hygiene, short key window | **Accepted, not eliminated.** Key material is in process memory by decision, so host root reads it. Hardening removes the largest realistic paths — untrusted parsing near the key, lateral movement, casual exfiltration — leaving a service bug, management-plane compromise, or physical access. Vault governs the key at rest and in transit, not after release |
| 2 | **Equality and frequency leakage** | none possible | **inherent and permanent.** Stable tokens mean anyone holding tokenized data can count occurrences, correlate the same token across datasets, and link records. One known PAN-token pair exposes every transaction for that card. This is the price of repeatability |
| 3 | **Timing oracle** — new PANs take 30 to 90 ms, existing under 1 ms | split `/lookup` and `/tokenize`; fixed-floor padding on the creating endpoint | padding cost, borne only by the low-volume path |
| 4 | **API as dictionary oracle** — anyone who can call tokenize builds PAN-to-token pairs for cards they hold | authz, rate limits, audit | not addressable by cryptography |
| 5 | **Bulk detokenize output** — a file of live PANs | envelope-encrypt to recipient key, stream, hard TTL, per-request authz | realistically where a breach happens |

**Two independent compromises** — `k_index` and the DEK, in separate Vault key domains held by separate services — are required to recover PANs. Token leakage alone is worthless; hot-table leakage alone is worthless.

**Forward secrecy is provided**, because `k_index` rotates by full recompute every 6 months with `k1` destroyed at the end of each cycle. Once C5 completes, a leak of `k1` is worthless against the current index.

The corollary is a bounded tail. A leaked `k1` remains exploitable against **retained snapshots from before the rotation** — Postgres backups, old DR copies, archived parquet shards, WAL archives:

```
T=0      rotation, k1 destroyed
T=0      pre-rotation backups exist, up to 30 days old, carrying pan_hmac_v1
T=+30d   last v1-bearing backup ages out  ->  exposure window closes
T=+6mo   next rotation
```

At 30-day retention against a 6-month interval there is **no permanent overlap** — the window closes 30 days after each rotation. That is the whole reason retention must stay inside the interval.

> **Verify that 30 days is actually all of it.** The number is usually wrong in one of five places: monthly/quarterly/annual archival fulls kept for regulatory reasons; WAL archives for PITR on a separate schedule; storage-array snapshots with their own policy; offsite or tape copies; and non-production environments refreshed from production, which typically have no retention policy at all. Any one of these extends the tail to match the longest.

---

## 13. PCI scope and network boundary

Scope reduction is the return on this platform. It is also the easiest thing to lose by accident.

### Where the boundary sits

| In scope | Why |
|---|---|
| Tokenize service, vault service, Postgres primary and DR standby | store, process or transmit CHD |
| Vault | key management protecting CHD is always in scope |
| Parquet shards | inside the CDE; `pan_hmac` is PAN-derived |
| **Backups of any of the above** | the most commonly forgotten item |
| **Bulk detokenize output and wherever it lands** | plaintext PAN — scope follows the file |
| **Any application receiving detokenized data** | see below |
| Anything that connects to the CDE | "connected-to" systems are in scope even without touching a PAN |

| Out of scope | Condition |
|---|---|
| Downstream consumers of token-only data | no CDE connectivity, and tokens irreversible to them |

The connected-to row is where reduction usually leaks. A platform reading token files from object storage is genuinely out; the same platform calling `/lookup` is connected-to and comes back in. Where keeping consumers out of scope matters, prefer **file handoff over API calls** — which is the dominant pattern here anyway.

### One entry point, two backends

```mermaid
flowchart LR
    EXT["Callers"] --> GW["Gateway<br/>TLS, authn, authz<br/>rate limits, timing padding, audit<br/>HOLDS NO KEY MATERIAL"]
    GW --> TS["Tokenize service<br/>k_index, no DEK"]
    GW --> VS["Vault service<br/>DEK, no k_index"]
    TS -->|"store token and PAN"| VS
```

A single network entry point is what makes segmentation provable rather than merely asserted, and it puts every oracle control — per-caller limits, fixed-floor padding on `/tokenize`, dual approval for bulk detokenize — in one enforceable place.

> **One entry point must not become one service.** A service handling both directions needs `k_index` *and* the DEK, so a single compromise yields the mappings and vault decryption together. Consolidate at the network layer; keep separation at the service layer. The gateway holds no keys.

### All four paths, not just the API

| Path | Direction | Carries |
|---|---|---|
| Gateway | in | PANs |
| **Input file landing zone** | in | PANs |
| Token output files | out | tokens — safe |
| **Bulk detokenize output** | out | **PANs** |

The workload is predominantly file-based, and files do not arrive through an API gateway. Close everything except the gateway and the file path either breaks or becomes an undocumented second ingress — which is precisely what a segmentation test is built to find. The landing zone needs the same treatment: authenticated drop, restricted source, audited.

### Default-deny in both directions

Ingress filtering is the half everyone does. **Egress is where exfiltration is stopped.** A compromised CDE host should reach nothing but its named dependencies — Vault, Postgres, the standby, the output destination. Given residual risk 1, this is concrete: an attacker who obtains `k_index` still has to get it out.

### Applications requesting detokenized data are CDE

Not an assumption — definitional. Receiving a PAN means storing, processing or transmitting CHD, which is heavier than connected-to status, and it cascades to that application's logs, backups, memory and downstream systems. **One detokenize consumer can pull an entire subtree into scope.**

Make it a precondition of access rather than an inference: documented business justification, attested CDE status, named data flows, an agreed row-count ceiling, periodic re-review. Tier it — an application pulling 10 PANs a day for chargebacks and one pulling 10M rows into a file are different problems, and the second creates a new CHD store on every run.

**The lever that removes most consumers:** check what each requester actually needs.

| They ask for | They often need | CHD? |
|---|---|---|
| Full PAN | last 4 for display | no |
| Full PAN | BIN for routing or issuer logic | no, with caveats |
| Full PAN | a stable identifier to join on | **the token already does this** |
| Full PAN | genuinely the card number — settlement, chargebacks, processor submission | yes |

A small **card-attributes endpoint** on the vault service — last 4, brand, issuer country, BIN where justified — serves the first three without emitting CHD, keeping those consumers out of scope entirely and shrinking the detokenize population to those that truly need a card number. Have the attribute list signed off: last 4 alone is uncontroversial, but BIN combined with last 4 carries truncation and reconstitution nuance in v4.0.

### Segmentation is an ongoing obligation

Segmentation controls must be validated by penetration testing — annually, and every six months for service providers. If a test finds a path, everything beyond it was in scope all along. Budget the reduction as a recurring commitment, not a one-time architectural win.

> Scoping decisions belong to your QSA. The facts above are what they will ask about; agree the boundary before it is built rather than after.

---

## 14. Open decisions

| # | Question | Why it matters |
|---|---|---|
| 1 | **Largest single batch.** Within-the-hour turnaround sets the required rate from file size, not daily volume. | Sizes cores and IO. Not a constraint at any plausible size — a 10M-row file is ~2.8K/s against several million per second per core. |
| 2 | **Vault outage policy.** Does a Vault outage stop tokenization, or is key material held in memory through it? | Falls out of the short key window — see section 9. Needs an answer in the runbook, not at 3am. |
| 3 | **Confirm 30-day retention covers every copy** — archival fulls, WAL archives, array snapshots, offsite/tape, non-production refreshes. | Any longer-lived copy extends the post-rotation exposure tail to match it. See section 12. |
| 4 | **Dual control scope.** Which operations need two-operator authorization — rotation cutover, bulk detokenize above N rows, key provisioning, **Vault DR operation token generation**. | Strict posture implies dual control somewhere; where exactly is a policy call. Note the DR token sits on the recovery critical path, so its custodians need to be named and rehearsed, not just listed. |

---

## 15. Development and test environments

Development is on **Mac M4 Pro**, with the platform moving to **UCS** once development completes. The design is architecture-neutral, so the logic proves out locally — but several commitments cannot be validated there.

| Environment | Validates | Cannot validate |
|---|---|---|
| **macOS native** | business logic, tokenization semantics, schema and query work | anything Linux-specific — no `prctl`, no `/proc` |
| **Docker, `linux/arm64`** | memory hygiene syscalls, replication topology with realistic RTT, logical crash consistency, Shamir vs Transit unseal | physical durability, `ptrace_scope`, NUMA, scale, benchmarks |
| **UCS, `linux/amd64`** | everything | — |

Run containers as **`linux/arm64`**, not emulated amd64. Native speed, and ARM's weaker memory model makes it a *stricter* test for 128-way concurrency than x86 would be. Reserve real amd64 for CI and hardware runs.

Useful container flags: `--cap-add IPC_LOCK --ulimit memlock=-1` so `mlockall` succeeds, and `--cap-add NET_ADMIN` with `tc qdisc add dev eth0 root netem delay 40ms` to give `remote_apply` a realistic cross-site round-trip instead of ~0.

### Build so the move is mechanical

| Practice | Reason |
|---|---|
| **Parallelism from config, never hardcoded** | worker, partition and pool counts. 14 → 128 threads must be configuration, not a refactor |
| **Hygiene layer behind build tags** | stub on `darwin`, real on `linux`, one interface — otherwise the code will not compile locally at all |
| **Instrumentation from the first commit** | so the UCS run produces numbers comparable to the POC |
| **Proportional data volumes** | millions of rows locally, not hundreds — enough to exercise partitioning, sort spill and merge logic, all of which a toy dataset hides |
| **Audit for CGO early** | `CGO_ENABLED=0` cross-compilation is trivial; a single CGO dependency makes those paths container-only |

> **Do not defer first contact with UCS to the end of development.** A thin slice early — build for linux/amd64, run one batch end to end, confirm the hygiene syscalls actually take — costs a day and de-risks the whole transition. Failures that appear only at 128-way parallelism are real: connection pool exhaustion, delta merge contention, and Go GC behaviour at large heap sizes.

### Two things provable only on UCS

Both are procedures with no recovery path if wrong, and neither should wait for a change window discovered after go-live:

1. **Full rotation rehearsal** — Phase A through C on real data volumes, including cutover and rollback. The timings in section 10.1 remain estimates until this runs.
2. **DR drill** — Vault unseal, DR operation token, promote, fail over Postgres, then **tokenize a new PAN and detokenize an existing token**. Section 9 is explicit that a database-only failover proves nothing here.

Performance figures do not transfer. M4 uses ARMv8 crypto extensions, Ice Lake-SP uses SHA-NI and VAES, and Go selects different assembly paths for each. Treat local benchmarks as evidence that crypto is not the bottleneck, never as production numbers.

---

## Appendix — invariants worth testing

- Same PAN always yields the same token, across restarts, compactions and rotations
- No token is ever assigned to two PANs — `UNIQUE(token)` holds under concurrent load
- No PAN ever receives two tokens — intra-batch dedupe and `ON CONFLICT` both exercised
- Delta reconstructs exactly from Postgres after an unclean restart; watermark is never ahead of committed rows
- No output is emitted before its mapping is confirmed on DR — kill the primary mid-batch and verify
- Token-not-found alerts fire and are never silently skipped in bulk jobs
- Rotation preserves every mapping; unique violations halt the job
