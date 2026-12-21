# User guide

For application teams using the tokenization platform. How to turn card numbers
into tokens and back, through the API or a file, and how to stay out of PCI scope
while doing it.

Operators standing the platform up want `docs/implementation-guide.md`.

---

## 1. Concepts

- **PAN** — a card number. Cardholder data. Handling it puts your system in PCI
  scope.
- **Token** — what the platform gives you in exchange: 16 hex characters, e.g.
  `a12586cc4fb05d9f`. It is random, has no relationship to the card, and is
  **immutable for life**. Storing, logging and joining on tokens is safe and does
  not put you in scope.
- **Same card, same token, forever.** Tokenizing a PAN you have seen before
  returns the token you already have. This is what makes tokens a stable join key
  across systems and files.

The golden rule: **hold tokens, not PANs.** Only ask for a PAN back when you
genuinely need the card number itself, and know that doing so brings your system
into scope.

---

## 2. Getting access

You are issued a **credential** (a bearer token) mapped to a **principal** with a
fixed set of capabilities. Talk to the platform team to get one. What you can
hold is deliberately narrow:

| Capability | Lets you | Requirements |
|---|---|---|
| `api:tokenize` | create tokens from PANs | a rate limit |
| `api:lookup` | resolve PANs you already hold to tokens (never creates) | — |
| `api:detokenize` | get PANs back | **CDE attestation** + a rate limit + a row ceiling |
| `api:attributes` | get last-four and card brand (no PAN) | — |
| `api:attributes:bin` | additionally get the BIN | a separate grant |

Every principal also carries:

- **`max_rows`** — the most rows one request may contain (your row ceiling).
- **`rate_per_second` / `burst`** — how fast you may call, charged **per row**,
  not per request. Tokenizing 500 PANs in one call spends 500, not 1.

`api:detokenize` is the sensitive one. Section 13 of the design is definitional:
any application that receives detokenized PANs is in the CDE, and that cascades to
its logs, backups, memory and downstream systems. Prefer `api:attributes`
wherever you can — it keeps you out of scope entirely (see §7).

---

## 3. API reference

All requests are `POST`, JSON, through the gateway, with
`Authorization: Bearer <credential>`. Responses are `Cache-Control: no-store`.
Base URL is your gateway endpoint (the test environment is
`http://127.0.0.1:18500`).

### Tokenize — create tokens

```
POST /v1/tokenize
{ "pans": ["4111111111111111", "5555555555554444"] }

200 OK
{ "tokens": ["a12586cc4fb05d9f", "5c1df3df9cb74abd"] }
```

Tokens are returned in request order. The call is **idempotent** — the same PAN
always returns the same token. Responses are padded to a fixed ~100 ms floor by
design, so you cannot tell from timing whether a card was new or already known;
budget for that latency.

### Lookup — resolve known PANs, never create

```
POST /v1/lookup
{ "pans": ["4111111111111111", "0000000000000000"] }

200 OK
{ "tokens": ["a12586cc4fb05d9f", null], "known": 1 }
```

A `null` means that PAN has never been tokenized. Lookup runs at full speed
because it cannot create anything. Use it when you only want to know if a card is
already on file.

### Detokenize — get PANs back

```
POST /v1/detokenize
{ "tokens": ["a12586cc4fb05d9f"] }

200 OK
{ "entries": [ { "token": "a12586cc4fb05d9f", "pan": "4111111111111111" } ] }
```

If some tokens are not found, you get **422** with the ones that resolved plus a
`missing` list — never a silent gap:

```
422 Unprocessable Entity
{ "entries": [ ... ], "missing": ["deadbeefdeadbeef"] }
```

Requires `api:detokenize`, CDE attestation, and is bounded by your row ceiling
and rate limit.

### Reveal — authorised reads for engines

`/v1/detokenize` is for an application holding a static credential. An engine
(artio-etl, a Spark job, a notebook) holds no vault credential at all: it
presents a short-lived **workload identity token** and declares a **purpose**,
a **column** and a **class**, and the gateway answers only when a grant in its
reveal policy covers all of them.

```
POST /v1/reveal/detokenize
Authorization: Bearer <workload identity token>
{ "purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci",
  "query_id": "run-20261219-0001", "tokens": ["a12586cc4fb05d9f", "..."] }

200 OK
{ "values": ["4111111111111111", "..."] }
```

- **Positional.** `values[i]` is the card behind `tokens[i]`; repeat a token
  and you get its card twice. The gateway asks vaultsvc once per distinct
  token, in fetches no larger than its own principal's ceiling there
  (`-reveal-upstream-batch`, default 1,000), a few at once
  (`-reveal-upstream-concurrency`, default 4).
- **Identity.** An RS256 JWT from an issuer the policy trusts (Artio
  Orchestra's per-run issuer, a Kubernetes projected service-account token,
  a platform's workload identity), addressed to `artio-custody`
  (`-reveal-audience`). Its `sub` is the principal a grant names; `run_id` and
  `job` go on the audit line. A token carrying `artio_purpose` may only be
  used for that purpose. A static `/v1/detokenize` credential is not an
  identity here.
- **Bulk is per run.** One run may reveal at most `bulk_above` card numbers
  through this route (default 10,000, the threshold above which vaultsvc's
  export needs two approvers). The gateway counts the tokens each run has
  requested, keyed by the identity token's `run_id` (or its `jti`, or its
  `sub` when it has neither), and keeps the count until the token expires. A
  request that would take the run above it is refused **403** `bulk`,
  "values above 10000 per run leave only through the sealed export
  (POST /v1/reveal/export)", and nothing is fetched.
- **Counters are shared and durable.** The grant's volume window, its rate
  bucket and each run's `bulk_above` count are rows in vaultsvc's Postgres
  (`reveal_grant_window`, `reveal_grant_rate`, `reveal_run_count`), reached
  through vaultsvc's `POST /v1/reveal/state/charge` and `/used` with the
  gateway's vault credential. Every gateway replica charges the same rows, a
  restarted gateway resumes them, and each increment checks its ceiling in the
  statement that makes it, so two replicas racing for the last of a ceiling
  cannot both pass. A request refused by one ceiling charges none. If the
  counters cannot be reached the request is refused **503** `state` and
  nothing is fetched. Replicas need synchronised clocks, as they already do
  for identity-token expiry.
- **Refusals** name the term that failed, in `reason`, and the closest grant
  in `grant`: `identity` (401), `no-grant`, `purpose`, `column`, `class`,
  `expired`, `request-limit`, `volume`, `bulk`, `recipient`, `approval`
  (403), `rate` (429 with `Retry-After`), `malformed` (400). A token the vault
  does not hold is **422** with no values at all; grant counters that cannot
  be reached are **503** `state`, and a vaultsvc fetch that fails is **502**:
  there is never a partial answer.
- **Audit.** Every request, allowed or refused, is one `"msg":"reveal"` line on
  the gateway's log with `op` (`detokenize`, `check` or `export`), `outcome`,
  `reason`, `principal`, `issuer`, `purpose`, `column`, `class`, `grant`,
  `job`, `run_id`, `query_id`, `request_id`, `requested`, `distinct`,
  `returned`, `status`, `duration`, `remote` and, for an export, `recipient`.
  No token and no card number. vaultsvc's own fetch and export lines carry
  the same `request_id`.

#### Check a grant before a run

```
POST /v1/reveal/check
Authorization: Bearer <workload identity token>
{ "purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci" }

200 OK
{ "allowed": true, "grant": "chargebacks-2026q4", "principal": "payments/chargeback-recon",
  "purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci",
  "not_after": "2027-01-01T00:00:00Z", "max_rows": 500000, "max_rows_per_request": 10000,
  "remaining": 487500, "approvers": 2 }
```

The check matches exactly as a reveal does (the token's purpose binding, the
principal, purpose, column, class and the grant's lifetime) and charges
nothing: it does not count against the volume, the rate or the run's
`bulk_above`, and does not consult the per-request ceiling. `remaining` is
`max_rows` less what the grant's current window has used; `approvers` is the
number of distinct approvers on the grant other than its principal. A refusal
is the same as a reveal's: 401 `identity`, 403 with `reason` and the closest
`grant` (empty when the principal holds none), 400 `malformed` for a body with
other fields. Each check is one audit line with `op` `check`.

#### Sealed export under a grant

Card numbers in bulk leave as an artifact sealed to the recipient's public
key, not as JSON:

```
POST /v1/reveal/export
Authorization: Bearer <workload identity token>
{ "purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci",
  "query_id": "settle-20261219", "tokens": ["a12586cc4fb05d9f", "..."],
  "recipient_key": "<hex MLKEM768-X25519 public key>", "recipient_name": "acquirer-settlement",
  "ttl_seconds": 86400 }

200 OK
Content-Type: application/octet-stream
Trailer: X-Rows, X-Missing-Count
<sealed artifact>
```

- **Grant.** The grant must cover the purpose, column and class and be within
  its lifetime, and its volume window is charged with every token in the
  export.
- **Recipient bound to the grant.** The grant names the keys its exports may
  be sealed to, in `recipients`: each a hex MLKEM768-X25519 public key or its
  fingerprint, `sha256:` and the hex SHA-256 of the key's bytes. An export
  whose `recipient_key` is not one of them is refused **403** `recipient`
  before anything is charged or fetched, and a grant naming no recipients
  cannot export. The per-request ceiling, the rate and the run's `bulk_above` do not
  apply: an export is one request, bounded by the grant's volume and by
  approvals.
- **Approvals.** Above `bulk_above` tokens the grant must name two approvers
  other than its principal, or the gateway refuses **403** `approval` before
  anything is charged. The gateway sends vaultsvc the grant's `approved_by`
  (distinct, the principal left out) as the export's approvals; the request
  cannot carry approvals of its own, and a body that tries is 400. vaultsvc
  applies its own rule as well (two approvers above 10,000 rows); its refusal
  is **403** `approval`, "export requires two approvers on the grant above
  10000 rows".
- **Upstream.** The gateway calls vaultsvc's `POST /v1/export` with its own
  vault credential and the request id, and streams the sealed body back as it
  arrives, without holding it. `X-Rows` and `X-Missing-Count` follow as HTTP
  trailers. A vaultsvc 400 is **400** `malformed`; unreachable or anything
  else is **502** `upstream`. Tokens, `recipient_name` (required) and
  `recipient_key` (hex MLKEM768-X25519; a classical X25519 key is refused)
  are checked before the grant is charged.
- **Audit.** One line with `op` `export`, the `recipient`, `requested`,
  `distinct`, `returned` (from `X-Rows`), `grant` and `request_id`. An export
  with missing tokens is still a well-formed artifact; its line has outcome
  `failed`, reason `missing`.

The gateway's vault principal needs `vault:fetch:bulk` and a `MaxRowsBulk` in
vaultsvc for this call (the test environment gives it 1,000,000), while its
`MaxRows` stays the ceiling for the fetches behind `/v1/reveal/detokenize`.

The recipient opens the artifact with `envtool` (`core/cmd/envtool`):

```sh
envtool -keygen -pub recipient.pub -priv recipient.key
# prints {"recipient_key": "<hex>"}: send that as recipient_key; keep recipient.key
envtool -open export.sealed -priv recipient.key > rows.ndjson 2> manifest.json
```

`-open` writes one `{"token": "...", "pan": "..."}` object per line on stdout,
and the manifest on stderr as one JSON object: `recipient`, `requester`,
`request_id` (the audit join), `created_at`, `expires_at`, `expired`, `rows`
(the count asked for) and `opened`. It exits non-zero if the artifact does not
open or is truncated.

The policy is a JSON file the gateway loads with `-reveal-policy`:

```json
{
  "issuers": [{"issuer": "https://orchestra.example/identity", "jwks_file": "jwks.json"}],
  "dual_approval_above": 100000,
  "grants": [{
    "id": "chargebacks-2026q4", "principal": "payments/chargeback-recon",
    "purposes": ["chargeback"], "columns": ["raw.card_txn.card_number"], "classes": ["pci"],
    "max_rows_per_request": 10000, "max_rows": 500000, "window": "24h",
    "rate_per_second": 20000, "not_after": "2027-01-01T00:00:00Z",
    "approved_by": ["risk-officer", "ciso"], "cde_attested": true,
    "recipients": ["sha256:3f6c...e1"]
  }],
  "bulk_above": 10000
}
```

Every grant here is a detokenize grant, so it needs what `api:detokenize`
needs: `cde_attested` and a `rate_per_second`. It also needs a purpose, a
per-request ceiling, a volume ceiling per window and a `not_after`; a grant
whose `max_rows` exceeds `dual_approval_above` must name two approvers, neither
of them the principal. A policy that breaks any of these stops the gateway at
startup. `bulk_above` (optional, default 10,000) is the per-run limit on
`/v1/reveal/detokenize` and the export size above which a grant needs two
approvers; Artio Keyring applies it the same way on `/v1/reveal/decrypt`. The
policy file is decoded strictly: an unknown key is refused at startup, naming
it. The counters live in vaultsvc's database (above), so the gateway's vault
principal needs `vault:reveal-state` there as well. The design, and how
the same grants serve Artio Keyring, is
[artio-ingest ADR 0004](https://github.com/xogtatech/artio-ingest/blob/main/docs/adr/0004-the-reverse-path.md).

In the test environment, `deploy/testenv/up.sh` starts the gateway with a
policy holding two grants (`etl/reveal-demo`, which names two approvers so it
can export above 10,000 rows, and `etl/reveal-capped` with a ceiling of ten
values) and a test issuer whose key stays in `.testenv/`:

```sh
go run ./core/cmd/revealtoken -key .testenv/reveal-issuer.pem \
  -iss https://testenv.artio.local/identity -aud artio-custody -sub etl/reveal-demo > token
```

### Attributes — last four, brand, BIN (no full PAN)

```
POST /v1/attributes
{ "tokens": ["a12586cc4fb05d9f"], "include_bin": false }

200 OK
{ "attributes": [ { "token": "a12586cc4fb05d9f", "last4": "1111", "brand": "visa" } ] }
```

Set `"include_bin": true` (needs `api:attributes:bin`) to also get the BIN.
Missing tokens come back as **422** with a `missing` list, same as detokenize.
This endpoint returns no cardholder data and is how most display/routing/reporting
consumers stay out of scope.

---

## 4. File-based tokenization and export

For bulk work, use files instead of the API. Supported formats are **parquet**
and **avro**, flat wide tables — any columns you like, with one designated column
carrying the PAN (or token). Every other column passes through untouched.

### Tokenize a file

The PAN column is replaced by a token column; all other columns are preserved.

```
filetokenize -in cards.parquet -out cards.tokenized.parquet \
  -endpoint https://tokenize:8081 -pan-column pan -token-column token \
  -credential-file ~/.config/artio/batch-credential
```

The credential file must be readable only by you (`chmod 0400`). `-credential`
and `TOKENIZE_BATCH_CREDENTIAL` are refused unless you add `-allow-env-secrets`
(or set `ARTIO_ALLOW_ENV_SECRETS=1`), and then warned about: they put the
credential where other processes can read it.

```
INPUT   id, name, pan,               amount
OUTPUT  id, name, token,             amount
```

Null cells in the PAN column stay null. Re-running the same file yields identical
tokens. The output is written atomically (a `.partial` file renamed on success),
so a downstream job never sees a half-written file.

### Export a file of PANs (bulk detokenize)

Bulk detokenize does **not** produce a plaintext file. It produces an artifact
**sealed to your public key** — only you can open it.

1. Generate an MLKEM768-X25519 keypair (`envtool -keygen -pub recipient.pub -priv recipient.key`, or any HPKE library with
   the X-Wing KEM); give the platform your **public** key. A classical X25519 key is
   refused: an export has to stay closed against an attacker who keeps a copy until
   quantum computers can break X25519.
2. Run the export against a file with a token column:

```
fileexport -in tokens.parquet -out pans.sealed \
  -endpoint https://vaultsvc:8443 -token-column token \
  -recipient-key recipient.pub -recipient-name your-team \
  -approvals alice,bob \
  -credential-file ~/.config/artio/export-credential
```

3. Open `pans.sealed` with your private key:
   `envtool -open pans.sealed -priv recipient.key` (rows as JSON lines on
   stdout, the manifest on stderr).

An engine with a workload identity and a grant takes the same export through
the gateway, `POST /v1/reveal/export` (see Reveal above).

The output file is HPKE-encrypted before it is written, so even a misdelivered or
leaked artifact is ciphertext, not card numbers. Large exports require **dual
approval** and carry a hard TTL — coordinate with the platform team. This is the
single largest exposure in the whole system (section 7); treat the opened
plaintext accordingly.

---

## 5. Status codes

| Code | Meaning | What to do |
|---|---|---|
| 200 | success | — |
| 422 | some tokens not found | read `missing`; do not treat the partial result as complete |
| 400 | malformed request or token | fix the request; a malformed token is a client error |
| 401 | bad or missing credential | check your `Authorization` header |
| 403 | capability missing, or over your row ceiling | the row-ceiling message tells you the limit; a bare "forbidden" means you lack the capability |
| 429 | rate limit exceeded | back off; honour the `Retry-After` header |
| 503 | token assignment suspended (no confirmed standby) | retry later; the platform is protecting durability |
| 5xx | our fault | retry with backoff; report if it persists |

Error bodies never contain a PAN, and never echo your input.

---

## 6. Rate limits and row ceilings

Two independent limits, both per principal:

- **Row ceiling (`max_rows`)** — the most rows in one request. Exceed it and the
  whole request is refused with 403 before anything happens.
- **Rate (`rate_per_second` / `burst`)** — charged per row across all your
  requests. Exceed it and you get 429 with `Retry-After`.

These exist because anyone who can tokenize or detokenize in volume can build a
PAN↔token dictionary for cards they hold — a risk cryptography cannot address
(residual risk 4). Batch sensibly, honour `Retry-After`, and request only the
ceiling you actually need.

---

## 7. Staying out of PCI scope

- **Store the token, not the PAN.** Tokens are safe to persist, log, and join on.
- **Use `api:attributes`, not `api:detokenize`,** unless you truly need the full
  card number. Last-four + brand covers display; the BIN covers routing; the token
  itself is your stable identifier. None of those is cardholder data.
- **If you do detokenize,** your system is in the CDE by definition — and so are
  its logs, its memory, its backups and anything you send the PAN to. Keep that
  surface as small as possible and never log the result.
- **Opened exports are live cardholder data.** The sealed file is safe; the moment
  you decrypt it, you are holding a file of card numbers with all that implies.

---

## 8. Token properties and best practices

- Tokens are **16 hex characters**, 64 bits of randomness. Treat them as opaque
  strings; do not parse or derive anything from them.
- Tokens are **immutable** — they survive key rotation and are stable across every
  system and file, including ones already delivered. That is the whole point.
- A token is **not** a secret in the way a PAN is, but it is still an identifier
  for a real card. Don't publish token↔anything mappings that could aid an
  attacker who also holds cards.
- **Retry safely.** Tokenize is idempotent, so a retried request is harmless. A
  429 or 503 is a signal to back off, not to change the request.

---

## 9. FAQ

**Will the same card always give the same token?** Yes, for the life of the
platform.

**Can I reverse a token myself?** No. It is random; reversing it requires two
separate services holding two separate keys, behind authorization and audit.

**What if I send a card the platform has never seen to `/v1/lookup`?** You get
`null` for it and it is *not* created. Use `/v1/tokenize` to create.

**Why is `/v1/tokenize` slower than `/v1/lookup`?** Deliberate. The creating
endpoint is padded to a fixed floor so its timing cannot reveal whether a card
was new — otherwise a caller could learn which cards the business has seen.

**Which do I want, detokenize or attributes?** Attributes, almost always. Reach
for detokenize only when a downstream system genuinely needs the raw card number,
and accept the scope that comes with it.
