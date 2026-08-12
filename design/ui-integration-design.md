# Snook — UI, Spark Discovery & Presidio Classification
## Design Addendum to `secure-ingestion-design.md`

**Org:** xogtatech.com  •  **Status:** Draft v0.1  •  **Date:** 2026‑08‑12
**Parent:** [`secure-ingestion-design.md`](secure-ingestion-design.md) (Draft v0.1, 2026‑08‑11)

---

## 0. Verdict

Yes — and most of the parts exist. The pattern has already been built twice in this
estate (Raaga's authoring UI, `etl-engine`'s canvas + control plane + on‑demand Spark
discovery). Snook's contract is a *simpler* document than an `etl-engine` pipeline: no
canvas, no join graph, no transform registry — a source, a destination, a load mode, and
a column table. The genuinely new component is **classification**: using Microsoft
Presidio to propose which columns are `pci` / `pii` so the `tokenization` block of §7
writes itself instead of being hand‑authored.

The one thing this addendum argues for hardest is a boundary: **Spark and Presidio are
design‑time only.** They never appear in a run. That boundary is what keeps the parent
document's claims intact.

### 0.1 Decided (2026‑08‑12)

> **The UI is a development‑phase tool. Spark and Presidio live there and are never
> promoted to the execution phase.**

This is settled, not a recommendation. It is recorded here as an invariant so that later
phases inherit it rather than relitigate it. Two things follow directly, and both *reduce*
scope:

- **The UI is not a production operations console.** Parent §2 already makes scheduling a
  non‑goal — Airflow owns scheduling, retries and alerting, and `parq` is the
  contract‑aware single‑run engine. A dev‑phase UI is consistent with that: it authors a
  contract, commits it to git, and stops. Production runs are invoked by Airflow, with no
  UI in the loop and nothing to keep available.
- **Evidence viewing is Raaga's, not Snook's.** Raaga already holds project‑scoped
  governance storage and APIs for OpenLineage 2.0.2 run events, with idempotent append and
  run/job queries. Snook emits OpenLineage from every stage (parent §6.2); Raaga is where
  it is read. Building a second evidence viewer would duplicate a component that exists
  and split the audit trail across two tools.

The `parq` run path, the vault, and every artifact reaching the cloud remain pure Go with
no JVM and no Python — unchanged by anything in this document.

### 0.2 Decided (2026‑08‑12)

> **The UI ships in the OSS core.** When classification finds PCI, the UI flags that
> `vault-token` requires a paid licensed vault. Without one, the contract uses `fpe` — and
> the downgrade is made loud.

This resolves open decision 1 and is consistent with parent §8.1: the vault is the paid
thing, and a good authoring experience is what drives adoption toward it. The mechanics of
"loud" are in §4.4, and they are load‑bearing rather than cosmetic — a quiet downgrade here
would turn the free tier into a compliance trap, which is the precise opposite of §8.1's
"honest free tier".

A second paid axis sits alongside the vault: **FIPS validation**. The FF1 source ships free
and runs anywhere; the *validated build*, its certificate, its named operational
environments and the assessor‑facing documentation are chargeable, because a FIPS
certificate attaches to a build and an environment rather than to source code. See
[`fips-posture.md`](fips-posture.md), which also raises a platform‑level gap in the
parent documents that is larger than anything in this one.

Worth naming: this is the rare case where the compliance incentive and the commercial one
point the same way. The moment a user discovers they have card data is both the moment they
most need to be told FPE will not descope them, and the moment they are most likely to buy
the vault. Loudness serves §8.1's land‑and‑expand motion directly — there is no tension to
manage between doing right by the user and selling the add‑on.

---

### 0.3 The house idiom: safe default, loud override, on the record

Three separate decisions in this document have converged on the same shape, and it is worth
naming once so that all three implementations match and later decisions inherit it rather
than improvising:

| Decision | Safe default | Override |
|---|---|---|
| Unlicensed PCI column (§4.4) | FPE, flagged as not descoped | Acknowledged per column |
| Spark disk spill (§5.3) | tmpfs, no event log, no UI, no heap dump | `allow_disk_spill` + ack string |
| Classification environment (§5.2) | Dev with mocked data | Acknowledged prod connection |

**The idiom:** the product picks the safe option by default; deviating is possible but
requires a deliberate, identified, timestamped acknowledgment; and the acknowledgment is
written into the contract, so it reaches the manifest and the evidence pack rather than
living in someone's memory of a dialog box.

This is what makes "the team assumes that risk" a true statement rather than a disclaimer.
A risk is only genuinely transferred when the person taking it was told plainly, chose
explicitly, and left a record — all three, or none. It also means the same three questions
are answerable from the contract alone, months later, without asking anyone what they did.

Where a future decision offers a similar choice, use this shape rather than inventing
another one.

---

## 1. The three planes

```
 DESIGN TIME (human in the loop, CDE, supervised)          RUN TIME (unattended, CDE, fail-closed)
┌──────────────────────────────────────────────┐          ┌────────────────────────────────────────┐
│  ① Authoring plane — TypeScript / React      │          │  ③ Execution plane — Go, no JVM        │
│     contract editor, classification review,  │          │                                        │
│     run console, evidence viewer             │          │     parq                               │
│                    │                          │          │      ├─ copyparq / pullparq + tokstage │
│                    ▼                          │          │      ├─ cloudcopy                      │
│  ② Discovery plane — Python / Spark / Presidio│  ─YAML─► │      └─ pushparq                       │
│     • schema discovery (Cobrix, JDBC)        │ contract │                                        │
│     • stratified sample (memory-only)        │  in git  │     Tokenization vault (batch API)     │
│     • Presidio analyze → class proposals     │          │                                        │
│     • proposals are ADVISORY, never applied  │          │     No Python. No Spark. No Presidio.  │
│       without human confirmation             │          │     Static binaries, aix-ppc64 intact. │
└──────────────────────────────────────────────┘          └────────────────────────────────────────┘
        Spark driver is on-demand and dies with the request.
```

**Why the split is load‑bearing.** The parent document's differentiators are all runtime
properties: static Go binaries on `aix-ppc64` (§8), fail‑closed with no cleartext
fallback path *in the code* (§6.2), and cleartext‑never‑lands enforced by construction
(§2 goal 1). A Presidio dependency in the run path would take a JVM and a spaCy model
onto the extract host and destroy all three. Classification is an authoring act performed
once per contract by a person; tokenization is a machine act performed on every row of
every run. They belong in different processes with different languages and different
lifetimes.

---

## 2. What already exists (reuse map)

| Need | Existing asset | State |
|---|---|---|
| UI shell, design system | `~/Desktop/raaga/ui` — React 18 + Vite + TS, vitest, zero heavy deps | Built |
| Closest structural template | `~/Desktop/etl-engine/ui/src` — `screens/`, `panels/`, `state/`, `api/client.ts` | Built |
| Control plane | `~/Desktop/etl-engine/services/api` — FastAPI; `connections`, `discoveries`, `pipelines`, `runs` routers | Built |
| Async discovery pattern | `routers/discoveries.py` — POST enqueues → 202 + `Location`, editor polls. Written *because* Spark driver startup exceeds a request budget. | Built |
| Discovery runner port | `stores.py: DiscoveryRunner` Protocol + `UnavailableDiscoveryRunner` default | **Port only — Spark driver not implemented** |
| Contract‑as‑schema precedent | `etl-engine/schemas/pipeline.schema.json` — validated on both UI and engine side | Built |
| The five Go tools | `~/Desktop/xogtatech-platform/{copyparq,pullparq,cloudcopy,pushparq,parq}` | Code complete |
| Go contract struct | `xogtatech-platform/parq/internal/contract/contract.go` (416 lines) | Built — **no `tokenization` block yet** |
| Vault + batch API | `~/Desktop/tokenization` — `gateway/`, `vaultsvc/`, `tokenizesvc/api` `/v1/batch/tokenize` with micro‑batching | Built, tested |
| Bulk file tokenization | `tokenization/fileio` — pure‑Go Parquet/Avro parser; `cmd/filetokenize`, `cmd/fileexport` | Built, 13 integration tests |

Roughly two thirds of the surface is assembly rather than construction.

**Two findings worth acting on:**

1. **Phase 0 may be largely done.** The parent plan budgets 1–2 weeks for "vault batch
   API + client library". A batch tokenize endpoint with micro‑batching already exists
   and is tested. The real Phase 0 question is narrower than the plan implies: does the
   existing endpoint carry *idempotency keys, partial‑batch semantics, and an mTLS
   identity model*? Audit before rebuilding.

2. **A demo path exists today without `tokstage`.** `fileio/cmd/filetokenize` can
   tokenize a landed Parquet file end to end. That means UI → contract → extract →
   tokenize → transfer → ingest is demonstrable *before* the streaming stage is written.
   **But it lands cleartext Parquet on disk first**, which violates goal 1 of the parent
   document. If used, it must be a loudly labelled dev‑only mode, gated out of any
   shipped binary, and never shown to an assessor. It buys a demo, not a product.

---

## 3. What is new

1. **`snook-ui`** — React/Vite app. Five screens: Connections, Contract, **Classify**,
   Run, Evidence. Reuses Raaga's design system and `etl-engine`'s UI structure.
2. **`snook-api`** — FastAPI control plane. Forked from `etl-engine/services/api`, with
   `discoveries` retained and a new `classifications` router.
3. **The Spark discovery runner** — the missing implementation behind the existing
   `DiscoveryRunner` port. On‑demand local driver: connect, read schema, draw a sample,
   die. Cobrix for copybook/EBCDIC sources, JDBC for relational.
4. **The classifier** — two halves (§4.5): Presidio over sampled *values*, and a name
   matcher over *identifiers* built from Presidio's own harvested context lists plus a
   site overlay (§4.5.1). Aggregates both to a column verdict, proposes `class` and
   therefore `mode`, and surfaces name/value disagreement for review.
5. **`snook-contract.schema.json`** — JSON Schema for the contract, shared by UI and
   engine, following the `pipeline.schema.json` precedent.
6. **`Tokenization` struct in `parq/internal/contract/contract.go`** — the §7 block, so
   the engine can read what the UI writes.

---

## 4. Classification design

### 4.1 Flow

```
  dev source ──► Spark driver ──┬──► schema / copybook field names
                                │              │
                                │              ▼
                                │    name dictionary  (Snook-owned)
                                │              │
                                └──► N-row sample (memory only)
                                               │
                                               ▼
                                     Presidio AnalyzerEngine
                                     per column, per value
                                               │
                                    ┌──────────┴──────────┐
                                    ▼                     ▼
                          aggregate: hit_rate,   name/value agreement
                          mean_score, entities   (disagreement = signal)
                                    └──────────┬──────────┘
                                               ▼
              proposal: {column, entity, confidence, basis, class, mode}
                                               │
                                               ▼
                       ┌─────── UI review table ────────┐
                       │  human accepts / overrides     │  ◄── the gate
                       │  licence gate fires here (§4.4)│
                       └────────────────────────────────┘
                                               │
                                               ▼
                           contract  tokenization.columns[]
```

Basis is a per‑connection option — `names`, `sample`, or `both` (default). Either branch
above can be switched off; §4.5 covers when to.

### 4.2 Entity → class → mode mapping

Presidio's built‑in recognizers cover most of what the parent document cares about. The
mapping is a lookup table, and it is the product's opinion — it should live in one file,
versioned, and be visible in the UI.

| Presidio entity | `class` | Default mode | Note |
|---|---|---|---|
| `CREDIT_CARD` | `pci` | `vault-token` | Presidio's recognizer is Luhn‑checked — the same primitive as the §6.2 DLP rule. **Triggers the licence gate (§4.4).** |
| `CA_SIN`, `US_SSN` | `pii` | `fpe` | `CA_SIN` is built in, Luhn‑validated, with EN/FR context — the same check digit §4.2 commits to recomputing |
| `PHONE_NUMBER` | `pii` | `fpe` | `tweak_scope` decision surfaces here |
| `IBAN_CODE`, `US_BANK_NUMBER` | `pii` | `fpe` | |
| `EMAIL_ADDRESS`, `PERSON`, `LOCATION` | `pii` | `fpe` | Free‑text; low precision — review carefully |
| *(no detection)* | — | none | Column passes through in cleartext |

Two properties fall out of this that are worth naming. First, Presidio's `CREDIT_CARD`
recognizer and the §6.2 Luhn DLP rule are **the same detection logic at two different
times** — design time as a proposal, run time as a guard. Sharing the definition means
the DLP rule can be described to an assessor as "the control that catches what
classification missed", which is a coherent story rather than two unrelated heuristics.

Second, Presidio detects entities in *free text*, not just in well‑typed columns. Running
it across every column at design time is a direct preview of where the §6.2 DLP scan will
fire — so the Classify screen doubles as the tool that tells you which free‑text columns
need `luhn_scan: fail` before the first run rather than after it.

### 4.3 Rules the classifier must obey

- **Proposals are advisory.** No contract is written from a classifier verdict alone. The
  parent document's evidence claim rests on a human having declared the columns; an
  auto‑applied guess is not a declaration. The UI must require an explicit accept.
- **Under‑detection fails safe, over‑detection is cheap.** A missed PAN column is a
  breach; a falsely flagged column costs a tokenized field nobody needed. Tune
  thresholds accordingly, and let the reviewer *remove* proposals rather than hunt for
  missing ones.
- **Evidence.** The accepted proposal set, its Presidio version, recognizer set,
  thresholds, and sample size go into the contract's provenance and therefore into the
  hash chain. "Why is this column tokenized?" must have an answer on the record.
- **Never show matched cleartext.** The review table shows the column, the entity, the
  confidence, and the hit rate. It does not show the values that matched. A UI that
  renders sampled PANs into a browser has put cleartext on a workstation and pulled the
  operator's laptop into the CDE.

---

### 4.4 Unlicensed PCI: the loud downgrade

Per §0.2, the OSS UI classifies honestly and then tells the user what the honest answer
costs. Classification is a *fact* about the data; mode is a *licensing consequence*.
Quietly reclassifying a card column as `pii` to avoid the awkward conversation would be
the dishonest move, and it is not available.

**The trap this must avoid.** A user classifies `card_number` as PCI, has no vault license,
gets FPE, and believes they are descoped. They are not — parent §4.2 rates `fpe` as "weaker;
descoping leans on custody", against `vault-token`'s "maximal, irreversible without the
vault". A silent downgrade would hand someone a false PCI‑descoping belief, which is worse
than refusing them outright. Everything below exists to make that specific outcome
impossible.

**Loud means loud at five points, not one:**

1. **In the Classify screen.** A PCI‑classified column with no licensed vault renders in a
   warning state, not a normal one: *"`card_number` classified PCI. `vault-token` requires a
   licensed vault — none configured. This contract will use FPE, which does **not** provide
   PCI descoping."*
2. **As an explicit acknowledgment, per column.** Not a dismissible toast, not a banner that
   scrolls away — a deliberate act, recorded with identity and timestamp. Parent §6.3's
   evidence story rests on humans *declaring* their columns; a downgrade nobody
   acknowledged is not a declaration.
3. **In the contract, as presence rather than absence.** `class: pci` with `mode: fpe` is a
   contradiction — `pci`'s default is `vault-token` (parent §4.2). It must be recorded as a
   deliberate exception, never inferred:

   ```yaml
   - name: card_number
     class: pci
     mode: fpe
     downgraded_from: vault-token
     downgrade_reason: no_licensed_vault
     descoping: none              # explicit: this column is NOT descoped
     acknowledged_by: <identity>
     acknowledged_at: <timestamp>
   ```

4. **As a validation rule in `parq`.** A contract carrying `class: pci, mode: fpe` **without**
   the downgrade block fails validation and does not run. This is what makes loudness
   machine‑enforced rather than UI decoration — someone hand‑editing the YAML to dodge the
   warning hits the same wall, and the OSS engine enforces it against itself.
5. **In every manifest, every run.** Parent §7 already flags `fpe` columns; downgraded‑PCI
   columns must be flagged *distinctly* from chosen‑FPE PII columns. The two look identical
   in a naive `mode: fpe` check and mean entirely different things to an assessor. Reported
   on every run, not once at authoring — the compliance posture is a standing fact.

**The distinction that must not blur.** There are two different situations here and
conflating them would destroy parent §6.2's fail‑closed guarantee:

| | When | Behaviour |
|---|---|---|
| **No licensed vault** | Design time, authoring | Author an FPE contract knowingly, per above. Legitimate. |
| **Vault unreachable** | Run time, mid‑run | **Abort.** Parent §6.2. |

`tokstage` must never evaluate a licence or a fallback at runtime. The mode is *baked into
the contract* at authoring time and executed literally. A runtime downgrade path — even to
FPE, even well‑intentioned — would mean a `vault-token` contract could silently produce
FPE tokens during a vault outage, and the fail‑closed claim would be false. **There is no
mode‑selection logic in the run path.** The licence check lives in the UI and in contract
validation; the engine only obeys.

One consequence for later: if the user subsequently buys a vault licence, flipping
`fpe → vault-token` changes every token value (a random vault token versus an FPE ciphertext). That is a
re‑tokenization event, not a config change. The downgrade block should force contract
review on upgrade rather than silently flipping — the same escalation parent §7 already
applies to type changes on tokenized columns.

---

### 4.5 Classification basis: names, sample, or both

Classification runs on **column names**, on **sampled values**, or on both. Spark supplies
either — schema metadata over JDBC or a parsed copybook for names, a bounded projection for
values — so this is one code path with a switch, not two subsystems. It is an explicit
per‑connection option, surfaced in the UI and recorded in the contract.

| Basis | What Spark reads | Reads data? | Strongest for |
|---|---|---|---|
| `names` | Schema / copybook field names only | **No** | Mainframe copybooks (`CARD-NUM`, `SIN-NO`), poorly‑populated dev environments, any source where data access is unavailable or unwanted |
| `sample` | Bounded row projection | Yes | Relational sources with opaque names (`FIELD_17`, `COL_A`), free‑text columns |
| `both` *(default)* | Both | Yes | Highest recall — and the disagreements are the useful part |

**Why `both` is the default.** Recall is what matters: a missed PAN column is a breach, a
false positive is a wasted tokenized field. But the real value is in *disagreement*, which
the UI should surface as its own review category rather than averaging away:

| Name says | Values say | Reading |
|---|---|---|
| card | card | High confidence. Auto‑propose, quick accept. |
| card | nothing | Empty, masked, or synthetic dev column — **the case §5.2 warns about**. Trust the name; do not let clean dev data talk you out of tokenizing it. |
| nothing | card | **The dangerous one.** A PAN in a column nobody named as one. Highest‑value finding the classifier produces. |
| nothing | nothing | No proposal. |

The `card / nothing` row is precisely why name‑based classification is not a fallback for
when sampling is unavailable — it is the check that keeps unrepresentative dev data from
producing a confidently wrong contract.

### 4.5.1 Use Presidio's context lists — do not reinvent them

Presidio is open source and every recognizer ships a **`context` word list** maintained
upstream: `CreditCardRecognizer` carries `credit`, `card`, `visa`, `amex` and friends;
`CA_SIN` carries bilingual EN/FR terms a hand‑rolled English dictionary would simply miss.
Those lists are richer, better maintained, and more multilingual than anything we would
curate locally, and they are reachable programmatically off each recognizer in the
registry. **Harvest them; do not retype them.**

Two distinct mechanisms, and using the right one for each basis matters:

| Basis | Mechanism |
|---|---|
| `sample` / `both` | `analyze(text=value, context=[column_name])`. Presidio's `analyze()` takes an explicit **`context` parameter** for exactly this — the upstream docs use a `column_name` field as the worked example. The `LemmaContextAwareEnhancer` lemma‑matches those terms and boosts the score. Name evidence and value evidence combine *inside* Presidio's scoring, with upstream's tuning. |
| `names` (no data) | Context boosting cannot help here — it boosts an existing `RecognizerResult`, and with no rows there is no result to boost. So match the column name **against the same harvested context terms**, used as a standalone matcher rather than as an enhancer. |

The word lists are shared across both paths, so `names` mode and `sample` mode agree by
construction instead of drifting apart.

**What remains Snook‑owned** is much smaller than an earlier draft claimed: an **overlay**
carrying house and mainframe naming conventions no upstream project will anticipate —
`CIOICCPY`‑style copybook abbreviations, site‑local prefixes, `WS-`/`PIC` artefacts.
`etl-engine/schemas` already has the idiom for this (`transform-registry.json` plus
`transform-registry.overlay.json` and its schema); follow it. Base list from upstream,
overlay from the site, both versioned, the merge visible in the UI.

This is less work than the from‑scratch dictionary and inherits upstream maintenance. The
only genuinely new code is the standalone name matcher for zero‑data `names` mode, which is
small.

**One thing to keep separate.** If you pass `context=[column_name]` you get a single blended
score and lose the decomposition the disagreement matrix above depends on. To keep that
signal, run value analysis *without* context to get clean value evidence, match the name
separately, then combine for display — and optionally show Presidio's context‑boosted score
as the headline confidence. Blending is better for accuracy; decomposition is better for
review. Do both and show both.

The contract records which basis produced each proposal, so §6.3's evidence pack can state
it and a later reviewer can tell a name‑inferred column from an observed one.

---

## 5. Sampling posture — scope follows credentials, not tooling

**Decided 2026‑08‑12: the preferred contract‑build environment is development, carrying
mocked data (§5.2). A team pointing contract generation at production assumes that risk
itself.** With that, most of what an earlier draft of this section treated as a hard risk
dissolves, and the residue is smaller and differently shaped than first written. The
reasoning matters as much as the conclusion, so both are recorded.

### 5.1 The scope argument

An earlier draft called the classification sampler "a new component inside the CDE". That
overstates it, and the correction is worth making precisely because it redirects effort to
the control that actually does the work.

**PCI scope follows access, not tooling.** If a developer holds credentials that can return
a PAN, their workstation is already in scope — it can retrieve cardholder data, and that is
true whether they use Snook, a JDBC client, or `psql`. Snook's classifier does not create
that exposure; it uses access that was already granted. A shop where developers hold prod
CHD credentials is already on a breach path, and the endpoint is already assumed to see
PCI.

So the real control here is **credential governance, not tool design**. If you don't want
developer machines in the CDE, don't issue developers prod CHD credentials — which is the
correct posture independently of anything in this document, and is what §5.2 assumes.
Hardening Snook's sampler while that credential grant stands would be securing the window
next to an open door.

### 5.2 The stated preference: dev environment with mocked data

> **The preferred contract‑build environment is a development environment carrying mocked
> data. A team that points contract generation at production is assuming that risk
> themselves.**

This is the product's stated position, not merely a default — it is what the UI defaults
to, what the deployment guide documents, and what the evidence pack records. Consequences:

- The dev machine and its Spark driver stay **out of the CDE** entirely.
- §5.3's forced Spark configuration still applies — it costs nothing and holds by default —
  but it is protecting mocked data rather than standing between a laptop and a live PAN.
- Pointing classification at a production connection is possible, because §5.1 is true and
  we are not in a position to prevent access someone has already been granted. But it is a
  **deviation from the recommended path, acknowledged explicitly and recorded in the
  contract** (§0.3). The team that chooses it owns the consequence.

A disclaimer nobody encounters protects nobody, so this has to be built rather than merely
written: the UI defaults to dev, marks connections as dev or prod, and treats classifying
against a prod connection as an acknowledged act with an identity and a timestamp against
it — the same shape as §4.4 and §5.3.

**Mocked data is not a weaker classification path, if it is mocked properly.** The concern
that synthetic data classifies clean and hides a real PAN column is real, but it is a
property of *bad* mocks rather than of mocking. Presidio's `CREDIT_CARD` recognizer is
Luhn‑checked, and the standard test PANs (`4111111111111111` and friends) are Luhn‑valid —
so a dev environment mocked with format‑realistic values classifies essentially as well as
production would. The quality bar for mock data here is **format‑realistic, not merely
non‑null**: valid check digits, plausible lengths, right character classes. That is worth
stating in the deployment guide as a prerequisite, because it converts the recommendation
from a safety‑versus‑accuracy trade‑off into a straightforward win.

Where mocks are poor — nulls, `XXXX`, random strings — the `names` basis (§4.5) is the
backstop: a column named `CARD-NUM` proposes correctly whatever its sampled values look
like. That is the pairing that makes dev‑only classification sound.

### 5.3 Forced Spark configuration (Snook owns the session)

**Decided 2026‑08‑12: Snook builds the Spark session and forces a no‑disk configuration.
The user may override it, loudly, if they accept the risk.**

This is cheap to implement and it protects us as much as the customer: the default posture
is defensible without depending on anyone reading a deployment guide. The distinction it
buys is narrow but real — a developer seeing a PAN in a result set is transient, whereas
Spark writing ten thousand PANs to `spark.local.dir` puts them on disk: plausibly
unencrypted, plausibly swept into Time Machine or a cloud backup, plausibly outliving the
session. Parent §5 sets a **hard memory‑only rule** for the seed pre‑pass on exactly these
grounds; a classification sample is a smaller instance of the same artifact.

**Do not leave this to operator configuration.** The control‑plane sets it on the session it
constructs, so it holds by default:

| Setting | Forced value | Why |
|---|---|---|
| `spark.local.dir` | tmpfs path (`/dev/shm/snook-*`) | Scratch, shuffle and spill land in RAM, never on a persistent volume |
| `spark.eventLog.enabled` | `false` | Event logs persist query plans and can carry literals |
| `spark.ui.enabled` | `false` | The SQL tab renders plans and sampled values into a locally‑served page |
| `-XX:-HeapDumpOnOutOfMemoryError` (driver JVM opts) | disabled | An OOM heap dump is a full memory image — the single largest cleartext artifact Spark can produce, and the one most often forgotten |
| Plan shape | projection + `LIMIT`, no shuffle stages | A plan with no shuffle has nothing to spill in the first place |
| Sample size | ~10³ rows | Bounded small enough that spill never triggers |
| Driver lifetime | dies with the request | Parent §4's on‑demand model; no long‑running metadata service |

**One honest limitation.** Spark's spill cannot be switched off — it is intrinsic to the
execution model, and the old `spark.shuffle.spill` toggle has not been a real control for
many versions. So the guarantee is *not* "Spark never spills". It is **"if Spark spills, it
spills to RAM, and the plan and sample size are shaped so it should not need to."** State it
that way in the docs and the evidence pack. Claiming an off switch that does not exist is
the kind of detail an assessor finds.

**The override.** Some environments have no usable tmpfs, or a sample large enough to need
real scratch. The override follows the same idiom as §4.4's licence downgrade, which is
deliberate — one pattern for "we chose safety, you may override it loudly":

```yaml
sampling:
  basis: both
  environment: dev
  allow_disk_spill: true              # default false; forced config applies
  disk_spill_ack: "risk accepted"     # required when true — no silent enable
  acknowledged_by: <identity>
  acknowledged_at: <timestamp>
```

Recorded in the contract, surfaced in the UI as a warning state, and carried into the
evidence pack. A user who overrides has made a decision on the record; a user who does
nothing gets the safe path.

**Assert it in CI.** Parent §6.2 already commits to a filesystem‑audit test that fails on
any sensitive‑value write. Extend that test to the discovery plane — run a classification
against seeded fixture data and fail if anything lands outside tmpfs — rather than writing a
second harness.

**For the evidence pack (§6.3):** record which basis each contract was classified on
(§4.5) and against which environment. An assessor's question is not "did a tool read a
PAN" but "who can read PANs and how is that governed" — and the honest answer to the second
is the same with or without Snook.

---

## 6. Build order

The scheduling insight worth acting on: **the authoring and classification work is
independent of the vault work.** The UI's output is YAML. It can be built, demoed, and
put in front of a design partner before `tokstage` or the batch mint path exists — the
contract simply cannot be *run* in `vault-token` mode yet. That decouples this track from
Phases 0–2 of the parent plan and lets both run in parallel.

| Phase | Work | Depends on | Est. |
|---|---|---|---|
| **U0** | `snook-contract.schema.json` + `Tokenization` struct in `parq` contract.go, **incl. the §4.4 downgrade block and the `pci`+`fpe` validation rule**; round‑trip test UI ↔ Go | — | ≈1 wk |
| **U1** | `snook-api`: fork `etl-engine` control plane, retain connections/discoveries, stub classifications | U0 | ≈1 wk |
| **U2** | Spark discovery runner behind the existing port — schema + bounded sample, **§5.3 forced no‑disk session config + override protocol** | U1 | ≈1–2 wks |
| **U3** | Classifier: Presidio over values, name matcher over harvested context lists + site overlay (§4.5.1), basis switch, proposal aggregation | U2 | ≈1–2 wks |
| **U4** | `snook-ui`: Connections, Contract, Classify screens on the Raaga design system | U0–U3 | ≈2–3 wks |
| **U5** | Dev test‑run: invoke `parq` against a dev target from the editor, surface token stats and validation errors inline | Parent Phase 3 | ≈1 wk |

**≈7–10 weeks**, essentially all of which can start now — the authoring track does not wait
on the vault.

U5 is deliberately small and deliberately *not* an operations console (§0.1). It exists so
an author can prove a contract runs before committing it, which is a design‑time need. It
renders no production run history and no evidence chain; that is Raaga's surface.

The demonstrable milestone is end of **U4**: point the UI at a real DB, watch Presidio
find the card column, accept the proposal, and get a valid contract out. That is the
pitch, and it does not need the vault to exist.

---

## 7. Open decisions

~~**What data does the classifier see?**~~ **Decided 2026‑08‑12** — classification runs
against a **dev environment**, on a per‑connection basis of `names`, `sample`, or `both`
(default). See §4.5 for the option and §5 for the posture and its rationale.

1. ~~**Which tier does the UI belong to?**~~ **Decided 2026‑08‑12 — OSS core**, with the
   unlicensed‑PCI downgrade protocol of §4.4. See §0.2.
2. **Does the existing `/v1/batch/tokenize` satisfy Phase 0?** Audit for idempotency keys,
   partial‑batch semantics, mTLS identity before budgeting a rebuild.
3. **Repo layout.** New `snook/` repo containing `ui/` + `api/`, versus folding into
   `xogtatech-platform` alongside the five tools. The latter keeps the contract schema
   next to the Go struct that must match it, which is where drift will otherwise happen.
4. **Presidio deployment.** In‑process in the FastAPI control plane (simple, one spaCy
   model load, adequate for 10³‑row samples) versus a Spark UDF (scales, much heavier).
   **Recommendation: in‑process** — sample sizes never justify the UDF.
5. **Does the Classify screen also propose `tweak_scope`?** §4.2 makes cross‑dataset
   linkage an explicit opt‑in. A classifier that silently defaults it has undone that
   decision. Surface it as a required choice on every `fpe` column, not a default.
6. ~~**Copybook classification without data.**~~ **Decided 2026‑08‑12** — subsumed by the
   `names` basis in §4.5, matched against Presidio's harvested context lists plus a site
   overlay (§4.5.1).
7. **What goes in the site overlay?** The base list is upstream's (§4.5.1), so this is now a
   narrow question: which house and copybook conventions to ship as the default overlay.
   Too narrow and PCI columns slip through in `names` mode; too broad and every `ACCOUNT`
   column proposes as PII. Worth one pass with someone who has read a lot of copybooks —
   `CIOICCPY-reconstructed.cpy` is a reasonable first corpus.
8. **Is tmpfs always available?** §5.3 forces `spark.local.dir` to `/dev/shm`, which is
   Linux‑shaped. macOS dev machines have no `/dev/shm` and need a mounted ramdisk; the
   control plane should detect this and fail loudly at session build rather than silently
   falling back to `/tmp`. Decide the macOS story before U2.

---

*Addendum for review. Extends but does not amend the parent design document; where the two
disagree, the parent governs.*
