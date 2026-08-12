# Snook — Secure On‑Prem Cloud Ingestion Platform
## Design Document & Development Plan

**Org:** xogtatech.com  •  **Status:** Draft v0.1  •  **Date:** 2026‑08‑11
**Working name:** *Snook* (game‑fish naming scheme; ingestion product line). All component working names (`copyparq`, `pullparq`, `cloudcopy`, `pushparq`, `parq`) retained until branding is finalized.

---

## 1. Vision

A push‑based, run‑anywhere, on‑premises ingestion platform that moves data from mainframes and relational databases into cloud lakehouses (Iceberg‑first, Delta append) — with **vault‑based tokenization applied before any byte leaves the premises**.

**The claim no other ingestion product makes:**

> The cloud never sees the PAN, never sees ciphertext of the PAN, and never holds anything that can become the PAN. Keys never leave the premises. The vault never leaves the premises. Every run is chained into a tamper‑evident evidence trail.

**Market gap.** Ingestion vendors (Fivetran, Airbyte, ADF) have no tokenization vault. Tokenization proxies (Skyflow, VGS, Basis Theory) protect API traffic, not bulk mainframe/DB‑to‑lakehouse movement. Mainframe movers (Precisely) have no vault. The intersection — *secure bulk ingestion for regulated industries* — is empty. This platform occupies it.

---

## 2. Goals and Non‑Goals

### Goals
1. **Cleartext never persists post‑extract.** Sensitive values exist only inside the streaming decode/extract window; every artifact written to disk is already tokenized.
2. **Cloud descoped from PCI.** Post‑tokenization artifacts (local files, transfer path, object store, lakehouse) hold only irreversible random tokens for vault‑mode columns.
3. **Push, not pull.** No cloud‑side agents, no inbound connectivity to the premises, credentials stay on‑prem.
4. **Run anywhere.** Single static Go binaries; linux/amd64, linux/arm64, and aix‑ppc64 on the extract side. Any cloud target (Azure, AWS, GCS, S3‑compatible).
5. **Contract‑driven and evidenced.** Every run is defined by a durable per‑job contract, produces a per‑run manifest, and links into the cross‑suite tamper‑evident hash chain (OpenLineage + sha256 chain).
6. **Fail closed.** If the vault is unreachable or a control cannot be verified, the run aborts. There is never a cleartext fallback.

### Non‑Goals
- Cloud‑side transformation (ETL is a separate product; ingestion carries only change‑capture semantics).
- Connector‑count breadth. Depth on mainframe + major RDBMS engines over long‑tail SaaS connectors.
- Scheduling. Airflow owns scheduling/retries/alerting; `parq` remains the contract‑aware single‑run engine. Raaga provides cross‑Airflow orchestration where present.
- Vault clustering. The vault is deliberately single‑node with a warm standby (active‑standby DR); this is a design decision, not a gap.

---

## 3. Component Inventory (existing assets)

| Component | Role | State |
|---|---|---|
| **copyparq** | Pure‑Go EBCDIC/copybook decode + DB2 z/OS UNLOAD (SYSPUNCH‑driven) → Parquet. Full Latin‑1 code pages, DBCS, aix‑ppc64 cross‑compile. | Built; UNLOAD path conformance‑tested |
| **pullparq** | DB extractor. SQL/incremental via native drivers; bulk snapshot via engine‑native paths (SQL Server CETAS, Postgres COPY binary). | Built (v1 snapshot modes) |
| **cloudcopy** | Any‑cloud transfer: azure/aws/gcs/s3‑compat, SHA‑256 checksums, manifest‑as‑trigger, HCV credentials. | Built; needs native Go SDK backend for AIX |
| **pushparq** | Cloud storage → Iceberg/Delta ingest (iceberg‑go CoW CDC; Delta append‑only). Manifest carries Chain struct. | Built |
| **parq** | Contract‑driven orchestrator: execs the three tools, drift detection, DQ, manifest chaining, filesystem run state. | Built |
| **Tokenization vault** | Vault‑based tokenization: random 8‑byte token ↔ `pan_hmac = HMAC‑SHA256(k_index, PAN)[:12]` lookup index, with `pan_ct = AES‑GCM(DEK, nonce=token, PAN)` at rest. Postgres is the system of record; parquet shards are derived. Split tokenize/detokenize services with split key capabilities behind a single gateway; ~10k/s sync API, ~1M/s batch hit path; durability‑before‑visible; RHEL (FIPS 140‑3); warm‑standby DR. | **Built and tested** — see `tokenization-design.md` |

The combined platform is an **integration and extension effort**, not a greenfield build.

> **Reconciled against the implementation, 2026‑08‑12.** The vault row above previously
> described "random UUID surrogate ↔ deterministic ciphertext xref (AES‑KWP primary)". That
> did not match what is built, in three ways that matter:
>
> - **The xref is a keyed hash, not a cipher.** `tokenization-design.md` rejects
>   deterministic encryption for the lookup index explicitly: determinism is required to
>   find an existing mapping, but reversibility is not, and FPE or AES‑SIV there would put
>   a decryptable PAN column inside the highest‑volume service. HMAC gives determinism
>   without reversibility. "Deterministic ciphertext xref" describes the design that was
>   rejected, and for a good reason.
> - **The at‑rest cipher is AES‑GCM, not AES‑KWP.** Both are FIPS‑approved; the
>   implementation is GCM, with the token as nonce (design §3.1).
> - **The token is 8 random bytes, not a UUID** — 64 bits, unique by
>   `PRIMARY KEY (token)`, not 128. See §4.3.
>
> The vault is also further along than "designed": it is built and tested, including DEK
> rotation, DR failover and the file batch path.
>
> **Component naming — decided 2026‑08‑12: use the implementation names.** "Entry Server"
> and "Entry Gaia" are dropped throughout. They named nothing that exists, and a document an
> assessor reads should use the names they will find in the code and on the hosts:
>
> | Was | Is | Role |
> |---|---|---|
> | Entry Server / Entry Gaia | **`gateway`** | The single entry point. TLS, authn, authz, rate limits, fixed‑floor timing padding, audit. Holds no key material. |
> | Entry Server | **`tokenizesvc`** | Tokenize path, sync API and file batch. Holds the `k_index` capability. |
> | Entry Gaia | **`vaultsvc`** | Detokenize path and sealed export. Holds the DEK. |
>
> **Token naming — decided 2026‑08‑12: it is a *token*.** UUID is a type, not a name,
> and the token is not one. The mode is `vault-token`, the value is a token, and §4.3
> gives its width.

---

## 4. Target Architecture

```
 ON‑PREMISES (CDE boundary shown as ║)                          CLOUD (out of PCI scope)
┌─────────────────────────────────────────────────║──────────────────────────────────────┐
│                                                 ║                                      │
│  Mainframe UNLOAD ─┐                            ║                                      │
│                    ├─► copyparq / pullparq      ║                                      │
│  RDBMS ────────────┘        │                   ║                                      │
│                     [inline tokstage]           ║                                      │
│                        │        ▲               ║                                      │
│                        │   batch API (mTLS)     ║                                      │
│                        │        │               ║                                      │
│                        │  ┌───────────────┐     ║                                      │
│                        │  │ Tokenization  │     ║                                      │
│                        │  │ Vault (RHEL)  │     ║                                      │
│                        │  │ keys: OpenBao │     ║                                      │
│                        │  └───────────────┘     ║                                      │
│                        ▼                        ║                                      │
│              tokenized Parquet + manifest ──► cloudcopy ──► object store ──► pushparq ──► Iceberg / Delta
│                                                 ║                                      │
└─────────────────────────────────────────────────║──────────────────────────────────────┘
        parq drives every stage · manifests hash‑chained · OpenLineage emitted throughout
```

### 4.1 Inline tokenization stage (`tokstage`)

A shared Go library embedded in the streaming pass of `copyparq` and `pullparq`:

- The **contract declares** which columns are tokenized and in which mode.
- Records flow through the decoder; sensitive values are batched client‑side (windowed, e.g. 10k records) and resolved against the vault's **batch API**: hits return existing tokens from the in‑memory tier; misses fall through to the mint path (durable‑before‑visible — a token is returned only after the Postgres commit).
- The output row is written **only with the token**. Cleartext exists solely in the in‑flight streaming window — never on disk, never in a spill file.
- Vault unreachable, batch timeout, or partial‑batch ambiguity ⇒ **abort the run** (fail closed).

### 4.2 Per‑column token modes

| Mode | Cloud‑side value | Descoping strength | Use case |
|---|---|---|---|
| `vault-token` *(default for `pci`)* | Random 8-byte vault token, no mathematical relationship to source | Maximal — irreversible without the vault | Greenfield lakehouse — **paid vault add‑on (§8.1)** |
| `fpe` | Format‑preserving ciphertext (FF1) | Weaker — reversible with key; descoping leans on custody | Non‑PCI PII (phone numbers, SIN, account numbers); 1:1 legacy schema replication |
| *(future)* `mask` / `hash` | One‑way | N/A (no detokenize) | Analytics‑only columns |

The tradeoff is a **customer choice expressed per column in the contract**, not a product limitation. Contracts containing `fpe` columns are flagged in the manifest so the compliance evidence reflects the applicable posture.

**Data‑class‑driven defaults.** Columns carry a `class` (`pci` | `pii`) that selects the default mode: `pci → vault-token` (descoping is the objective), `pii → fpe` (format preservation and statelessness are the objective — no vault growth for high‑cardinality PII, deterministic output preserves join keys, downstream format validation keeps passing). This extends the platform's claim beyond PCI into general pseudonymization‑at‑ingestion (PIPEDA/GDPR).

Two FPE design details:
- **Check digits.** SIN validates via Luhn, as PANs do. Encrypt the payload digits and recompute the check digit so tokenized values still pass downstream validation. For phone numbers, decide per contract whether to preserve country/area code — it keeps analytical utility but leaks geography.
- **Tweak scoping.** Deterministic FPE means the same value tokenizes identically everywhere, enabling cross‑dataset linkage. Contracts expose a `tweak_scope` (per column, per dataset, or shared) so linkage is an explicit opt‑in rather than an accidental property.

### 4.3 Schema consequence

`vault-token` columns change type at the target: PAN char(16–19) → the vault token. `pushparq` maps these via the contract schema, which carries the post‑tokenization types as the authoritative target schema. Drift detection compares the run fingerprint against the *tokenized* contract schema.

> **Corrected 2026‑08‑12.** This section assumed a 128‑bit UUID. The implemented token
> is **8 random bytes** (`token.Len = 8`), unique by `PRIMARY KEY (token)` rather than by
> width. So the target column is 16 hex characters or `fixed(8)` binary — not 36 characters
> or `fixed(16)`. That halves the storage cost of the decision in §11 and makes the compact
> option more attractive than it looked.
>
> **Renamed 2026‑08‑12: `vault-uuid` → `vault-token`.** UUID is a *type*, not a name, and
> the value is not one. A compliance document saying "UUID" about a 64‑bit token invites
> exactly the wrong question from an assessor. Done before the contract schema is frozen in
> U0, so nothing downstream has to migrate.

---

## 5. Seed Mode (initial‑load pattern)

The mint path is a deliberate trickle in steady state; initial historical loads must not be gated by it. **Seed mode** decouples minting from extraction entirely:

1. **Value‑only pre‑pass.** A projection extract of only the tokenized columns streams distinct values through an **in‑memory dedupe set** — no sort‑spill, no temp files; memory‑only is a hard rule, since this stream is the entire card corpus in cleartext and is the most sensitive artifact the pipeline will ever produce.
2. **Bulk mint.** Deduplicated values go to the vault batch API once. Cardinality does the work: billions of rows collapse to the unique‑cards count, so even the throttled mint rate finishes the pass in minutes to hours.
3. **Durability gate.** The seed stage's manifest reports complete only when the vault confirms sealed durability (Parquet‑sealed, per durability‑before‑visible). `parq` blocks the ingest stage on this manifest — a hard dependency in the contract.
4. **Main runs are pure lookups.** Ingestion then proceeds at the full batch hit rate (~1M/s memory reads). Misses occur only for cards issued after the pre‑pass — exactly the steady‑state trickle.
5. **Completeness check.** Distinct source values vs. tokens confirmed minted, recorded in the manifest and hash chain.

**Properties:** idempotent and rerunnable (existing values simply hit), which makes seed mode double as the **vault‑rebuild repair tool**.

---

## 6. Security & Compliance Model

### 6.1 PCI scope boundary
- **In scope (CDE):** source systems, extract/decode hosts running `tokstage`, the vault, OpenBao/Vault key store. This is intentional — the vault's purpose is to be in scope so everything downstream is out.
- **Out of scope:** tokenized Parquet on disk, `cloudcopy`, the object store, `pushparq`, the lakehouse — for `vault-token` columns these hold random tokens only: no keys, no ciphertext, nothing reversible.
- Descoping holds only with clean network segmentation of the CDE; the deployment guide must ship a reference segmentation diagram.

### 6.2 Controls
| Control | Design |
|---|---|
| Fail closed | Vault unavailable ⇒ run aborts. No cleartext fallback path exists in the code. Policy is stated in the contract and enforced by `tokstage`. |
| Cleartext‑never‑lands | Enforced by construction (streaming‑window only) and verified in CI by a filesystem‑audit test that fails on any sensitive‑value write. |
| Key custody | Service accounts only; no human key access. OpenBao/Vault. FIPS 140‑3 mode on RHEL. |
| Transport | mTLS between `tokstage` and the vault batch API; service‑to‑service only (`gateway` is the sole vault interface; it holds no key material). |
| DLP guard | Closed‑set DQ rule: Luhn scan over 13–19‑digit numeric runs in **non‑tokenized** string columns, catching PANs hiding in free text. Per‑contract action: fail / quarantine / warn. Heuristic — residual risk documented, not hidden. |
| Detokenize tripwire | `vaultsvc` access control, `gateway` rate limiting, volume alerting (compensating control for the hot reverse index). |
| Evidence trail | OpenLineage emitted from every stage incl. seed and tokstage; manifests hash‑chained (`chain_n = sha256(chain_{n‑1} + entry)`); chain nodes are runs keyed by UUID; sha256 for anything physicalized. A chain‑verification tool fails closed on digest mismatch. |

### 6.3 What the evidence pack proves
For an assessor: (a) data‑flow diagram with the CDE boundary, (b) per‑run chained manifests showing which columns were tokenized, in which mode, with hit/mint/miss counts, (c) seed completeness figures, (d) DLP scan results, (e) detokenize volume history. The platform doesn't just make the security claim — it **emits the proof of it on every run**.

---

## 7. Contract & Manifest Extensions

### Contract (per job, durable) — new `tokenization` block
```yaml
tokenization:
  vault: vault-prod            # named endpoint reference (mTLS identity)
  fail_policy: closed           # only value; present for auditability
  requires_seed: true           # gate ingest on seed manifest
  columns:
    - name: card_number
      class: pci                # default mode: vault-token
    - name: sin
      class: pii                # default mode: fpe (check digit recomputed)
    - name: phone
      class: pii
      tweak_scope: dataset      # linkage across datasets is opt-in
  dlp:
    luhn_scan: fail             # fail | quarantine | warn
```

### Manifest (per run) — new fields
- Token stats: lookups, hits, mints, misses, batch count, elapsed.
- Seed runs: distinct values seen, tokens confirmed durable, completeness delta.
- Vault segment watermark at run time (reproducibility anchor).
- `fpe`‑mode column flags.

Drift rule: a type or nullability change on a tokenized column always escalates to contract review (never auto‑applied).

---

## 8. Deployment Model

- **Binaries:** static Go, no cgo on the extract side. Targets: linux/amd64, linux/arm64, aix‑ppc64 (extract tools). Vault: RHEL only (FIPS 140‑3 mode).
- **cloudcopy:** native cloud‑SDK Go backend replaces azcopy/rclone shell‑outs — required for AIX parity with copyparq.
- **Orchestration:** Airflow invokes `parq` per run; contracts' schedule hint feeds the DAG factory; Raaga coordinates across Airflow instances where deployed.
- **Vault topology:** primary + geographically separated warm standby; Postgres WAL replication is the durability/replication anchor; memory and Parquet segments are derived, rebuildable per site.

### 8.1 Packaging & licensing (open core)

| Tier | Contents |
|---|---|
| **OSS core (free)** | Full ingestion suite (copyparq, pullparq, cloudcopy, pushparq, parq), contracts/manifests/hash chain, DLP rule, and **embedded FPE tokenization** — stateless, fully offline, keys via OpenBao/env. Zero dependency on any paid component. |
| **Paid add‑on** | The vault‑based tokenization service (`vault-token` mode): `gateway`, `tokenizesvc` and `vaultsvc`, seed bulk mint, durability‑before‑visible guarantees, warm‑standby DR, support. |

- **Clean boundary by architecture.** The vault is a separate process behind an mTLS network API — a license boundary that requires no code forking and no linking entanglement. `tokclient` ships in the OSS core; `vault-token` mode activates when a licensed vault endpoint is configured in the contract.
- **Honest free tier.** FPE mode is complete and self‑contained: PII pseudonymization (phone, SIN, account numbers) works entirely within the OSS binaries. The paid tier maps to the buyer with the compliance budget: PCI descoping genuinely requires the stateful vault, its durability guarantees, and its DR posture — the price attaches to real operational value, not an artificial gate.
- **Land and expand.** OSS adoption via FPE/PII use cases; the moment a card program appears, `vault-token` — and the vault — is the upgrade path.

---

## 9. Failure Modes

| Failure | Behavior |
|---|---|
| Vault unreachable mid‑run | Abort (fail closed). Nothing sensitive is spooled. Rerun after recovery; already‑minted values hit. |
| Partial batch mint | Idempotent retry with idempotency keys; vault’s first-seen uniqueness invariant prevents duplicate tokens. |
| Transfer interruption | `cloudcopy` manifest‑as‑trigger prevents `pushparq` from ingesting partial file sets; checksums re‑verified. |
| Schema drift on tokenized column | Abort + contract review. |
| Vault failover | `gateway` repoints to standby; Postgres commit is the durability anchor, so no minted token is lost. Runbook deliverable in Phase 6. |
| Chain digest mismatch | Verification tool fails closed; run flagged in evidence trail. |

---

## 10. Development Plan

Effort figures are rough estimates for the current build cadence (solo + agentic terminal loop) and will be revised at each phase gate.

### Phase 0 — Vault batch API + client library *(≈1–2 wks)*
- Finalize the vault batch tokenize/mint API contract (request/response, idempotency keys, partial‑batch semantics, mTLS identity model).
- Build `tokclient` (Go): client‑side windowed batching, retries, idempotency, fail‑closed error taxonomy.
- Benchmark the hit path on the dev box (i5 iMac / 64GB, corpus scaled accordingly).
- **Exit:** sustained batch lookups at target rate; mint durable‑before‑visible verified under kill‑test.

### Phase 1 — `tokstage` inline library + decoder integration *(≈2–3 wks)*
- Streaming tokenize stage embedded in `copyparq` and `pullparq`; per‑column modes; contract‑driven column selection.
- CI filesystem‑audit test proving zero cleartext writes; conformance tests via the existing oracle‑harness pattern.
- **Exit:** decode + tokenize single pass, output Parquet carries tokens only, throughput within 10% of untokenized decode.

### Phase 2 — Seed mode *(≈1–2 wks)*
- Value‑only projection extract; in‑memory dedupe (hard memory‑only rule); bulk mint via `tokclient`.
- `parq` seed stage with dependency gating on durable‑seal confirmation; completeness check.
- **Exit:** seed + ingest end‑to‑end on the live‑run harness; rerun idempotency demonstrated; completeness figures in manifest.

### Phase 3 — Contract/manifest extensions + DLP rule *(≈1–2 wks)*
- `tokenization` contract block (schema + validation), manifest token stats, drift escalation rule.
- Luhn DLP scan as a closed‑set DQ rule with fail/quarantine/warn actions.
- **Exit:** fully contract‑driven tokenized run with stats chained into the manifest.

### Phase 4 — cloudcopy native SDK backend + pushparq token schemas *(≈2 wks)*
- Native Go SDK backend (Azure Blob, S3, GCS) replacing shell‑outs; aix‑ppc64 cross‑compile verified.
- `pushparq` type mapping for token columns (resolve token physical type — §11); tokenized contract schema as target authority.
- **Exit:** end‑to‑end transfer + ingest with no external binaries; AIX build green.

### Phase 5 — Evidence & compliance pack *(≈2 wks)*
- OpenLineage emission from `tokstage` and seed; chain unification across all five tools plus the vault watermark.
- Chain‑verification tool covering a full run including seed; detokenize tripwire monitoring wired.
- PCI evidence artifacts: scope/data‑flow diagrams, control mapping, reference segmentation guide.
- **Exit:** single command verifies the full evidence chain for a complete pipeline run.

### Phase 6 — Hardening, performance, packaging *(≈2 wks)*
- Failure injection: vault kill mid‑run, partial batches, transfer interruption, standby failover; soak test simulating initial‑corpus load.
- Vault failover runbook; operator docs.
- Branding finalization (Snook naming, trademark screening follow‑through) and licensing pass reflecting the open‑core split (§8.1): OSS license for the ingestion suite + embedded FPE; commercial license/EULA for the vault add‑on.
- **Exit:** release candidate; demo script for the regulated‑industries pitch.

**Total: ~11–15 weeks** to release candidate. Phases 0–2 deliver the demonstrable core claim (tokenize‑before‑egress + seed) and should be treated as the milestone for first external conversations.

---

## 11. Risks & Open Questions

**Risks**
- *FPE mode dilutes the flagship claim.* Mitigation: `vault-token` is the default; `fpe` is opt‑in, flagged in every manifest.
- *Vault availability couples to pipeline SLA.* Accepted by design (fail closed + warm standby); the failover runbook and rerun‑idempotency are the mitigations.
- *Free‑text PAN leakage.* The Luhn scan is heuristic; residual risk is documented, and the scan's presence is itself a differentiator most competitors lack.
- *iceberg‑go maturity for CoW CDC at scale.* Soak‑tested in Phase 6; Delta remains append‑only by design.

**Open questions**
1. Token physical type in Iceberg: `string` (16 hex chars, human‑friendly) vs `fixed(8)` (compact, index‑friendly). **Revised 2026‑08‑12** — the token is 8 bytes, not a 16‑byte UUID, so both options are half the size previously assumed (§4.3). Decide in Phase 4.
2. Where `tokclient`/`tokstage` live: the shared platform repo vs. vendored per tool (gomainframe precedent suggests shared repo, vendored copies).
3. Batch window size and backpressure tuning between decoder throughput and vault batch API — measure in Phase 1, don't guess.
4. Whether the seed pre‑pass should optionally emit a sealed distinct‑count attestation for the evidence pack even when `requires_seed: false`.

---

*Draft for review. No external code publication or license grant is implied by this document.*
