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
| Vault client | TLS record buffers inside `net/http` | the key is in transit before this code can take ownership |

`Ring.Load` zeroes the buffer it is handed, including on rejection. The Vault
provider narrows its own contribution further than first written: the response
body is read into a buffer this code owns, the hex material is extracted as
bytes rather than unmarshalled into an immutable string, and every intermediate
is zeroed. What remains outside our control is the TLS record buffer inside
`net/http`. The AES key schedule and the HMAC ipad/opad persist for the lifetime
of the cipher object and cannot be avoided at all.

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
- a principal holding a capability that moves rows (store, fetch, bulk,
  attributes) with no `MaxRows`: zero is a ceiling of zero, and a principal
  with no ceiling says `"UnlimitedRows": true` in so many words

Both are policy statements in the design that the code could have left to
configuration review. Enforcing them at startup means a scope leak fails a
deploy rather than passing a quarterly audit.

The BIN attribute is a separate capability from last four for the same reason.
Section 13 says last four alone is uncontroversial while BIN combined with last
four "carries truncation and reconstitution nuance in v4.0" and needs sign-off.
`CapAttributesBIN` is where that sign-off is recorded.

---

## 9. Bulk export is a library call, not an endpoint — RESOLVED

**Design:** section 7 specifies envelope encryption to the recipient's key,
streaming to destination, a hard TTL with verified deletion, per-request authz
and audit including row counts.

**Code:** `vaultsvc.Export` implements all of it. `core/envelope` seals the
stream with HPKE (RFC 9180, Go 1.26 stdlib) to the recipient's MLKEM768-X25519
(X-Wing, a hybrid post-quantum KEM) public key — the platform holds no matching private key, so it genuinely cannot read
what it produced. One KEM encapsulation covers the stream and each chunk is
sealed as it is produced, so nothing is buffered and nothing touches disk.

Chunk indices are additional data and the stream ends with a sealed trailer, so
a reordered, substituted or truncated artifact fails to open rather than
returning a partial file of card numbers. The manifest is cleartext but
authenticated: a reaper can read the expiry without any private key, and editing
that expiry destroys the artifact.

Dual approval is enforced above a configurable row count, requiring two distinct
approvers neither of whom is the requester. `MaxRows` is a hard ceiling that
approvals cannot lift.

**Since resolved (§21):** `Export` is now served as `POST /v1/export` on the
vault service, called by the separated `fileexport` client, which supplies the
recipient key, the approvals and the destination file. The gateway does not
expose it. `/v1/fetch` keeps its row ceiling and remains the point-lookup path.

**Also not done:** verified deletion. The TTL is authenticated metadata, and once
bytes leave this process the destination owns them. What the format provides is
an authoritative expiry readable without a key, which makes a reaper
straightforward to write against whatever the destination turns out to be.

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

## 11. Cross-service audit correlation — RESOLVED

**Design:** section 7 requires "per-request authz and full audit including row
counts"; section 13 requires the gateway to be the single entry point.

**Was:** the gateway audited the end caller correctly, but the vault — one hop
later — saw only the gateway's credential and recorded `principal=gateway`.
Neither audit was complete alone, and correlating them needed a timestamp join.

**Code:** `reqid` (in `artio-ingest/artio-obs`) propagates a request identifier. The gateway generates
one per request, echoes it to the caller, and stamps it on every upstream call;
the vault and tokenize services pick it up and record it alongside their own
view. The two trails now join on `request_id`:

```
gateway  principal=settlement capability=api:detokenize rows=1 request_id=8f3a…
vault    principal=gateway    capability=vault:fetch    missing=1 request_id=8f3a…
```

Of the three options previously listed, this is the second — the cheap one. It
was chosen over forwarding a signed caller identity because that introduces a
trust relationship into the service holding the DEK, and the vault should not
have to believe anything the gateway says in order for the audit to be
complete. The id grants nothing and is useless to forge: forging one merges two
unrelated lines, which the principal fields immediately contradict.

Inbound ids are accepted so a caller can correlate its own logs, but they are
length- and hex-checked first, because the value lands in log lines.

---

## 12. Rotation dual-write — RESOLVED

**Design:** section 10.1 step A2 — "Enable dual-write: new assignments write
`HMAC(k1, PAN)` and `HMAC(k2, PAN)`. Cheap: the PAN is in hand at assignment
time, no vault read."

**Code:** implemented across three layers.

The wire protocol carries two key versions and returns both index blocks from
one exchange. That matters more than it looks: dual-write is only "cheap" if the
PAN crosses the process boundary once, and asking twice would double the IPC and
put the same plaintext on the wire again — the opposite of what section 4's
isolation is for.

`hmacsvc` holds multiple `k_index` versions, with the first as primary. This is
not a widening of its capability: it already holds `k_index`, and both
generations are the same kind of secret.

`batch.Tokenizer` writes both generations with the same `token_id`, using
`OVERRIDING SYSTEM VALUE` on the secondary insert. The same id in both is what
makes the verification gate's `sum(token_id)` comparison meaningful and what
lets the swap advance the sequence correctly.

The secondary write runs after the primary because it needs the ids the primary
produced, and because a mapping present only in the generation being built would
be invisible to the live system. A failure there does not invalidate the
assignment — the token is real and correct; what it costs is a gap the
verification gate at B3 will refuse to swap on.

Setting a dual-write table without a key version, or the reverse, is refused at
startup: writing one generation with the other's index values is worse than not
writing it at all.

---

## The design's open decisions, and what the code does

Section 14 of the design leaves four questions open. Where the code has come to an
answer since, this is what it does. It is not a policy: that is the owner's to set,
and can ask for more than the code does.

1. **Largest single batch.** There is no sort on disk, and no spill threshold. A file
   is streamed: `filetokenize` and `fileexport` send `-batch` rows at a time, 10,000
   unless told otherwise, so neither the file's size nor its row count is a limit. One
   request to `/v1/batch/tokenize` is held and sorted in memory, and its body may have
   64 MiB. On the way it is cut into 65,535 card numbers for `hmacsvc` and 20,000 for
   `vaultsvc`.
2. **Vault outage.** The keys are fetched when a service starts and held until the
   process ends, which is when `Destroy` is called. So an outage of Vault, or of the
   KMS, stops nothing that runs, and a service that starts during one does not come up
   until it is over. `deploy/testenv/failures.sh` checks the first. `rotate` holds its
   keys for the one command.
3. **30-day retention of every copy.** Still open, and not a code question: it bounds
   how long `k1` stays exploitable after a rotation, and only the owner of the backups
   can answer it.
4. **Dual control.** More than the operator is needed for:
   - a bulk export above `DualApprovalAbove` rows, 10,000 by default: two approvers
     other than the requester, each with a record made with their own credential, for
     that one export, used once (`POST /v1/export/approvals`). An export under a reveal
     grant takes the approvers that the reviewed grant file names;
   - moving the keys from one KMS to another, and giving the earlier one up: the
     approver's signature, from a machine that is not the vault's (`tok-keys set
     request-switch`, [ADR 0001](adr/0001-keys-wrapped-by-a-kms.md)).

   One person can do the rest. `rotate swap`, `rollback`, `drop-v1` and `abandon` ask for
   a typed `yes`, and `-yes` answers it; `vaultsvc -rotate-dek` records the operator's
   name; and a key is provisioned, added and removed by one person. Whether any of these
   needs a second person is open. Vault's own DR token is the Vault team's (§17).

Section 9 leaves a fifth one: what happens while there is no standby, as after a
failover. New tokens are refused until one is in sync, and lookups and detokenization
go on. `-dev-allow-unreplicated` on `tokenize` goes on without one. It is for the initial
load and for tests, and logs a warning at each start.

---

## 13. The test environment does not model the Vault unseal

**Design:** section 14's second open decision is Shamir custodians versus
Transit auto-unseal, and section 9 warns that "unseal sits ahead of everything"
on the DR critical path — under Shamir it is a human step before Vault serves
anything at all.

**Code:** `deploy/testenv` runs Vault in dev mode: in-memory storage,
auto-unseal, a known root token. Everything downstream of "Vault is unsealed and
serving" is exercised for real — AppRole authentication, per-service policies,
KV v2 versioning, and the key fetch on every service start. The unseal itself is
not modelled.

That is a deliberate limit rather than an oversight. The unseal ceremony is a
human process — assembling custodians, or standing up a Transit cluster that
must itself survive the failure — and a script that pretended to rehearse it
would give false confidence about the thing section 9 says is on the RTO
critical path.

**What still needs a real rehearsal:** the DR drill in section 9, which the
design is explicit must include Vault promotion and unseal, not just a database
failover. That needs the decision in section 14 made first.

---

## 14. The HMAC client did not reconnect — found by the permutation matrix

Not a deviation from the design so much as a defect the design's own shape made
easy to miss, recorded here because the failure mode is instructive.

`hmacwire.Client` held one unix-socket connection for the process lifetime and
never redialled. hmacsvc reaps connections after ten minutes idle, so the first
batch after any quiet period failed — and then every batch after that, forever,
with nothing but `write: broken pipe` to explain it. A restart of hmacsvc did
the same.

**Why it survived the test suite.** Every test dialled, exchanged, and exited
inside a second. The containerised environment's `verify.sh` ran within seconds
of startup for the same reason. The bug needed a connection to sit idle past a
timeout, which nothing did until the environment had been up two hours and the
permutation matrix ran against it.

**The fix:** one retry on transport failure only — hashing is idempotent, so
resending a batch is safe, while a protocol-level rejection is not retried
because the second attempt would be rejected identically. `Close` also had to
learn that the connection may already be nil after a failed redial, which the
new test found immediately.

Two tests now cover it: one drops every server-side connection and requires the
client to recover, repeatedly; the other shuts the service down entirely and
requires a clean error rather than a hang or a false success.

**The general lesson for this codebase:** long-lived idle connections between
services are the shape that breaks quietly here, and there are several — the
tokenize service to the vault service, the gateway to both upstreams. Those go
over `net/http`, which pools and redials on its own. The hand-rolled one did
not.

---

## 15. Concurrency: what is covered, and what the numbers mean

Interleavings, as distinct from the state combinations the matrix walks. Two
layers.

**In process, under `-race`.** Compaction snapshotting the delta while
assignment merges into it; `Delta.Rebuild` replacing the map underneath live
lookups, including when the rebuild fails; the shared `hmacwire.Client` under
concurrent callers, and the same again while the connection is being replaced
by a reconnect. That last pair matters because the API path shares one client
across every request handler, so a torn exchange would hand one caller another
caller's `pan_hmac` — which is to say, another card's token.

**Across processes, against the live environment** (`deploy/testenv/races.sh`):

  20 concurrent clients, 40 identical new PANs
    -> exactly 40 rows, all 20 clients returned identical tokens

That is section 5's concurrency hazard under real contention. The intra-batch
dedupe cannot help across separate processes; only `ON CONFLICT DO NOTHING`
plus the re-select can make them converge, and this is the check that it does.

**Two numbers worth reading carefully rather than as pass marks:**

  standby bouncing under load    18 served, 42 refused
  cutover racing live traffic    32 lookups served, 18 failed

Both are correct behaviour, not degradation to be tuned away. The refusals are
section 9's gate holding under concurrency — every one of those 42 is a token
that was not released while there was no confirmed standby. The 18 failed
lookups are the `ACCESS EXCLUSIVE` rename in section 10.1 B4 doing exactly what
the design says it does: queueing ahead of new readers. The cutover took one
attempt and no mapping was lost or duplicated either time.

**Fault injection** is now covered separately — see §16.

---

## 16. Fault injection is behind a build tag, not a flag

**Design:** section 9 names one failure as unrecoverable — "this is not
recoverable by backfill, the mapping never existed anywhere else." That is the
orphan: a token in a caller's hands whose PAN was never stored. Section 11 makes
the complementary claim that a partial batch "is not a corruption, it is a
resumable one."

Neither can be tested without failing the process at a chosen instant.

**Code:** `core/fault` provides named injection points at the boundaries where a
crash could leave unrecoverable state. The ability to fail a process at a chosen
instant is also a way to attack one, so it must not exist in a production
binary — not disabled by a flag, not gated behind config, not present.

A build tag gives that. Without `-tags faultinject`, `fault.Point` returns nil,
the compiler eliminates it, and there is no registry to reach. `make
verify-no-faults` builds the production binary and greps it: the fault point
names do not even survive as strings, because nothing references them at
runtime. The injecting build contains them.

**What the tests establish:**

| Crash point | Design claim | Result |
|---|---|---|
| Between the vault write and the `pan_index` insert | no orphan is reachable | 0 index rows, 25 vault rows, **0 orphans** — wasted tokens, which is the acceptable side |
| Partway through the per-partition inserts | partial is resumable, not corrupt | 55 of 200 committed; the retry returned **all 55 original tokens** and completed the rest |
| After commit, before emit | nothing is released | 0 tokens returned, all mappings durable, retry assigns nothing new |
| After commit, before the delta is published | no re-tokenization | the next batch resolves all 60 from Postgres, assigns 0 |
| Inside the vault store | nothing left behind | 0 index rows, 0 vault rows |
| The same point, five times | no accumulation | exactly one mapping per PAN throughout |

The ordering that makes the orphan unreachable is the vault write preceding the
`pan_index` insert. That was a deliberate choice recorded when the batch path
was written; this is the test that it actually holds under failure rather than
only in the comment explaining it.

**Still not covered:** a crash *inside* the Postgres commit itself, which needs
the database to fail mid-transaction rather than the application to fail around
it. Postgres's own durability is the thing being relied on there, and testing it
would be testing Postgres.

---

## 17. Process DR drill — two sites, and Vault DR is out of scope

**Scope, corrected.** An earlier version of this note treated Vault's own DR
replication as a gap in our testing. It is not ours to test. The Vault
application team owns replication, DR secondary promotion, the DR operation
token and the unseal ceremony; their contract to this platform is that the Vault
endpoint a DR-site service is configured with resolves to the right keys. This
drill assumes that contract and tests what we own.

**What we own is process DR**, and that needs two complete sites rather than one
set of containers pointed at a different database. Restarting the primary's
processes against a promoted standby proves the database failed over; it does
not prove the platform did.

	site A   tok-a-* services + tok-pg
	site B   tok-b-* services + tok-pg-standby

Site B runs warm against the read-only standby throughout, which is what
section 7 asks for: "Serve from a read replica, including the otherwise-idle DR
standby."

**What the drill establishes:**

  - Site B's services fetch their own keys with their own AppRoles. A policy or
    identity that only works from the primary fails here rather than during an
    incident — which is the concern section 9 raises, minus the part the Vault
    team owns.
  - Site B **serves detokenization from the standby before any failover**, so
    the DR site is not idle capacity.
  - Site B **refuses to assign while it is a standby**. Two sites minting
    independently is the one thing section 9 forbids outright, and the
    read-only database is the backstop.
  - After site A is stopped entirely — every process, not just Postgres — and
    site B is promoted, site B tokenizes a NEW PAN and detokenizes a token
    issued on site A. All pre-failover tokens resolve identically.

**The finding.** Site B's tokenize service rebuilt its delta when it started,
against a database that was then still a standby, so it needs a restart at
promotion to pick up everything site A assigned in between. A warm DR site is
warm for reads; the assignment path is not hot-swappable without that rebuild.
That is worth stating in the runbook because it is the difference between
"promote and go" and "promote, restart the tokenize tier, then go."

**The trap, unchanged.** The promoted node has no standby, so the replication
gate blocks writes until one is attached or the risk is explicitly accepted.
Reads and detokenization are unaffected. Section 9 offers both answers — stop
assigning, or degrade — but does not say which applies during a recovery
window, and that decision belongs in the runbook rather than in code. It sits
alongside section 14's open decisions.

---

## 18. Failback needs `wal_log_hints` set before the failover

Found while building the failback drill, and worth stating plainly because the
window to act on it closes before you know you need it.

**The problem.** After a failover the old primary has not merely fallen behind —
it diverged, at the instant the standby was promoted. Bringing it back as a
standby of the new primary requires rewinding it to the last common point.
`pg_rewind` does that in minutes; without it the only option is a fresh base
backup of the whole database.

`pg_rewind` requires either `wal_log_hints=on` or data checksums, and requires
them to have been **on while the node was running**. Enabling either after a
failover does not help — the information it needs was never written.

**What this environment had.** Both off, which is the Postgres default:

    wal_log_hints  off
    data_checksums off

So failback would have meant re-cloning. At the 95 GB in section 10.1's capacity
plan that is hours rather than minutes, spent during a recovery window with one
site already gone.

**Fixed** by setting `wal_log_hints=on` on both nodes in `deploy/testenv/up.sh`.
It costs some extra WAL in steady state — full-page images for hint-bit updates
— which against section 11's "2 to 5 MB/s WAL, trivial" is not a meaningful
change. Data checksums would also satisfy `pg_rewind` and catch silent
corruption besides, but they can only be enabled at `initdb` time, so that is a
decision for the build of the real cluster rather than a change to make later.

**Runbook implication.** This belongs in the cluster build standard, not the DR
procedure, because by the time the DR procedure runs it is too late to set it.

---

## 19. Failback also needs matching parameters on both nodes

The second thing the failback drill found, and it fails later and more
confusingly than §18.

**The symptom.** `pg_rewind` succeeds, the old primary is repointed at the new
one, and then it will not start:

    FATAL: recovery aborted because of insufficient parameter settings

**The cause.** A standby aborts recovery if `max_connections`,
`max_worker_processes`, `max_locks_per_transaction`,
`max_prepared_transactions` or `max_wal_senders` is lower than its primary's.
Site A was configured with `max_wal_senders=8`; the promoted site B was running
the default 10. Following B therefore requires at least 10, and A had 8.

**Why it is easy to get wrong.** Before a failover the asymmetry is invisible —
the standby only has to be large enough to follow, and a DR node sized
conservatively works fine. The roles swap at promotion, and the setting that was
adequate in one direction is insufficient in the other.

**Why it fails at the worst time.** It happens *after* the rewind has succeeded,
which is the step an operator expects to be the risky one. By then the failback
looks nearly done.

**Fixed** by giving both nodes identical settings in `deploy/testenv/up.sh`. The
rule is simply that either node may end up primary, so both carry the same
parameters — and like §18 this belongs in the cluster build standard rather than
the DR procedure.

**Status: verified.** On the re-run the rewound node started in recovery — "site
A is now a standby of site B" — which is the exact step that previously died.
The full round trip then completed: site A caught up 6 of 6 mappings, the token
issued on B during the outage reached A, and after the switchover every token
resolved unchanged with no PAN acquiring a second one.

One cosmetic bug remained in the drill itself and is fixed: the standby was
named `standby-a`, and `synchronous_standby_names` rejects a hyphen unless the
value is double-quoted inside the SQL string. A plain name avoids the trap
entirely. It only affected re-establishing synchronous replication back to A
after the rewind; asynchronous streaming and the catch-up were unaffected, which
is why the mapping checks all passed.

## 20. Internal penetration test found two enforcement gaps

Before commissioning an external assessment we attacked the live deployment
ourselves — `deploy/testenv/pentest.sh`, 64 checks, scoring inverted so a held
defence passes and a successful attack fails. Full write-up in `docs/pentest.md`.
Two real findings; both fixed.

**P1 — the live-PAN endpoints were not rate-limited (medium).** The gateway
charged a per-caller rate on `/tokenize` and `/lookup` but not on `/detokenize`
or `/attributes`, even though the principals carry a `RatePerSecond`. The row
ceiling bounds one request to 10 tokens; nothing bounded the *rate* of requests,
so a compromised detokenize credential could pull live PANs at 10 × unlimited
rps. This is residual risk 5 — the endpoint the design itself calls where a
breach realistically happens. Fixed: both handlers now run the same per-token
rate charge as `/tokenize`, and the authenticator refuses a detokenize grant
with no rate limit at startup, mirroring the tokenize rule. Regression tests
added.

**P2 — malformed tokens returned 500, not 400 (low).** A wrong-length or non-hex
token surfaced as a server error rather than a client error. No data leaked (the
body is a constant), but garbage input logged as a server fault pollutes
error-rate monitoring and lets a prober manufacture 500s. Fixed with a
`token.ErrInvalid` sentinel that the vault handler maps to 400.

**Observations recorded, not fixed** (for the assessor to sign off): detokenize
has no anti-replay at the gateway; tokens are 64-bit, which is a capacity
consideration at scale rather than a confidentiality one; and `//v1/...` paths
return a 307 normalisation redirect that does not bypass authz.

**What this is not.** An internal test from the host against Docker networking is
not the external penetration test and segmentation test PCI DSS requires. It did
not exercise the mTLS client-cert path, the file-ingest ingress, OS-level or
container-escape attacks, sustained load, or fuzzing. It is the floor, not the
ceiling.

## 21. File paths built and tested — parquet and avro, both directions

The coverage review found that the file ingress the design calls the *dominant*
path (section 5) was unbuilt, and that bulk export (section 7) existed only as a
library called from tests. Both are now built and tested end to end, in both
parquet and avro.

**Where the parser lives, and why.** Section 4 is explicit and in bold: the
process holding `k_index` must not parse attacker-influenced binary, because
"Parquet and Avro decoders are a productive memory-safety attack surface." The
parser code is a separate module, `fileio`, with its own dependencies
(`parquet-go`, `hamba/avro` — both pure Go, confirmed by `make cgo-audit`) and it
never imports `core/keys`. It runs in its **own process**, separate not just from
the key-holder but from the engine — see §22 for why that split is stronger than
the design's co-located "ETL engine" box.

**What it does.** A flat wide table streams through with one designated column
transformed in place and every other column passed through:

- **Ingest** (`filetokenize` client → tokenize `/v1/batch/tokenize`): the parser
  reads the file, sends a batch of PANs, and writes the returned tokens into the
  PAN column's place. The engine hashes over the HMAC socket, merge-scans the
  shards, and assigns misses under the replication gate. Emit-after-replication
  falls out of the engine — the batch call returns only once its commits are
  confirmed by the standby.
- **Export** (`fileexport` client → vaultsvc `/v1/export`): the parser reads the
  token column and receives a sealed stream. Decryption and re-sealing happen in
  the vault service, on the node that holds the DEK; the parser handles only
  tokens and ciphertext and never sees a PAN. The output is envelope-encrypted
  before it reaches disk, written to a temp file renamed on success.

**What it refuses.** Flat scalar tables only. Nested groups, repeated fields and
non-string key columns are rejected with a clear error rather than parsed —
every type accepted is more decoder to attack. A single cell is capped at 1 MiB.
Malformed input is `ErrMalformed` (a 400-class error), never a 500 or a panic:
every entry point recovers parser panics into errors.

**Testing.** `fileio` has unit tests for the in-place round-trip (both formats,
passthrough columns, nulls, dup PANs) and for the hardening: garbage, truncation,
missing column, wrong-type column, oversized cell, nested schema, and no PAN in
any error. `deploy/testenv/filepath.sh` runs it live through the separated
clients (see §22): 50 rows tokenized in each format, a token detokenized back to
its original PAN to prove the mapping is real, idempotency, a sealed export only
the recipient key can open, and six malformed-file attacks that fail cleanly. It
is wired into `runall.sh`.

**Still open.** The landing zone itself — authenticated drop, restricted source,
scheduling — is deployment, not code, and remains for the platform team. The
schema is flat wide tables; nested/repeated data would need explicit design (the
key/value split in §22 makes that the parser's problem alone, not the engine's).
And avro decodes string cells into Go strings the library owns, so a PAN read
from an avro file lingers on the heap until GC — the same accepted residual as §5.

## 22. The file parser is a separate process, not just a separate module

§21 first put the parser inside the tokenize service — a separate module, but the
same process that holds the shard lookup structure, the HMAC socket and the
database connection. That co-locates the untrusted decoder with nearly everything
sensitive except the keys themselves, which is a smaller version of the exact
problem §4 warns about. The design's own "ETL engine" box does the same: it
parses *and* holds the shards and the DB.

So the parser was pulled out into its own process that holds **nothing**. It
parses the hostile file, speaks a key/value request to the engine, and writes the
result. Its whole world is the file it reads and one client credential.

- **Ingest.** A new unpadded batch endpoint, `POST /v1/batch/tokenize` on the
  tokenize service, runs a whole batch through the engine at once. It is internal
  and never exposed at the gateway, so it does not need the interactive
  endpoint's timing-oracle padding. The `filetokenize` client calls it.
- **Export.** A new streaming endpoint, `POST /v1/export` on the vault service,
  takes tokens and a recipient key and streams back the sealed artifact. The
  `fileexport` client calls it and only ever holds tokens and ciphertext.

**What the split buys.** A parquet/avro CVE in the co-located version was RCE with
the HMAC oracle, the full `pan_hmac → token` lookup structure, a Postgres
connection and the vault-store credential all in reach. In the split, the same
CVE yields a process with the file, the current batch, and the client certificate
it calls the engine with — nothing more. That certificate is authority, not just
identity: any certificate `-client-ca` signed may use every endpoint of the
tokenize service, which has no per-caller capability, rate limit or audit line
(it logs each batch's counts, not who sent it). Those controls are the gateway's,
and this path does not go through it. The holder can turn card numbers into
tokens, and so ask whether a card is known, but not tokens into card numbers. On
export the credential is a vaultsvc principal, whose capabilities, row limit and
audit do apply. It does **not** remove the parser from PCI
scope (it still touches plaintext PANs on ingest), but it collapses the blast
radius, and the export parser touches no PAN at all.

Both client binaries import only `fileio` and the standard library — no engine,
key, or crypto packages — so the separation is enforced by the compiler, not just
the deployment. `filepath.sh` proves the parser container runs on the app network
only, with no shard, hmac or config volume: a parser bug is a crash in an empty
box, not a key.

**Enforced by mTLS on the PAN hop.** PANs now cross a network boundary
(parser → engine) instead of a function call. The link is TLS 1.3, and the
tokenize service refuses to start on anything but a loopback address without
`-client-ca` (and `-tls-cert`): with it, a caller that presents no certificate, or
one another CA signed, is refused before its request is read. `filetokenize`
presents its own with `-client-cert`/`-client-key`. The bearer credential it also
accepts is not checked by the tokenize service. `deploy/testenv` runs this way.

---

## 23. The vault write is per request; the index inserts stay per partition

**Design:** section 11 — "insert misses parallel per partition"; section 5 has
the vault written before `pan_index` for each new mapping.

**Code:** `batch.(*Tokenizer).assign` collects the misses of every partition
first, generates all their tokens, and makes **one** `VaultWriter.Store` call
for the whole request (vaultclient still splits it at `MaxBatch` under the
service's body cap). Only then do the `pan_index` inserts run, in parallel per
partition as before, with the tokens already generated. The replication gate
moved with it: it runs once, in `assign`, only when there is at least one miss,
and before the vault write.

**Why the two writes are shaped differently.** `pan_index` is partitioned by
`pan_hmac`, so a per-partition insert touches one child table and one index:
partition-local work that parallelises cleanly, which is what section 11 asks
for. The vault is partitioned by the *token*, which is random — so any Put,
whatever its size, lands rows in every vault partition. Issued per `pan_hmac`
partition, an 8,192-value request made 64 Puts, each locking the parent, 64
children and 64 primary-key indexes: far past Postgres's 16 fast-path relation
lock slots per backend, so every one went through the shared lock manager.
That is the most plausible source of the `LockManager` wait (402 active) that
capped parallel minting at about 101k rows/s (estate-lab
`MINT-FINDINGS.md`, "Parallel mints scale once commits are cheap"). One Put per
request pays that lock set once.

**What is unchanged.** The ordering rule: every vault row is durable before any
index insert starts, so a failure between them — or partway through the
per-partition inserts — wastes tokens and never orphans one. The fault points
keep their meaning: `AfterVaultStore` is now once per request, `MidPartitions`
still fires between partitions' inserts, `AfterAssign` after all of them.

**Cost.** A request's whole set of new PAN copies is alive at once for the vault
call (zeroed on return), rather than one partition's at a time; and a vault
failure now fails the whole request instead of only the partitions not yet
written — which, since nothing is emitted either way, only changes how much a
retry has to redo.

---

## 24. A credential in the environment is refused unless the operator opts in

**Design:** section 11 delivers credentials to the services (the AppRole
secret_id, a Vault token, the tokenize service's store credential) and says
nothing of how they reach the process.

**Code:** each is read from an owner-only file — `VAULT_SECRET_ID_FILE` /
`-vault-secret-id-file`, `VAULT_TOKEN_FILE` / `-vault-token-file`,
`VAULT_CREDENTIAL_FILE` / `-vault-credential-file`, and for the file commands
`TOKENIZE_BATCH_CREDENTIAL_FILE` / `VAULT_EXPORT_CREDENTIAL_FILE` /
`-credential-file`. A file group or other can read is refused. The inline forms
(the plain variable, or the flag without `-file`) are refused by default: a
startup error naming the variable or flag — never the value — the `_FILE` form
to use instead, and the opt-in. The variable is removed from the environment
once read, refused or not.

The reason is an exposure a reviewer flagged: `/proc/<pid>/environ` keeps the
kernel's copy for the life of the process, and `docker inspect`, a crash
reporter or an inherited child can see it before it is removed.

Where a file truly cannot be provided, every service and command that reads
one of these credentials (hmacsvc, vaultsvc, tokenize, rotate, filetokenize,
fileexport) accepts `-allow-env-secrets`, and `ARTIO_ALLOW_ENV_SECRETS=1` does
the same from the environment (every Artio component honours the name). Opted
in, an inline credential is accepted and logs one warning at startup naming the
variable or flag and recommending the `_FILE` form. A credential given both
inline and as a file is an error in either mode.

Until the release after 1.1.0 the default was the other way round: inline was
accepted with a warning, and `-require-secret-files` /
`ARTIO_REQUIRE_SECRET_FILES=1` refused it. Both are still accepted, as aliases
of the new default; set together with the opt-in, they win. A value of either
variable that is not a boolean is a startup error.

**Cost:** none at run time. A deployment that passed credentials inline stops
starting until it moves them to files, or opts in.

**DSNs.** A Postgres DSN that carries a password is a credential too, so it
is read the same way: `TOKENIZE_DSN_FILE` / `VAULT_DSN_FILE` /
`ROTATE_DSN_FILE`, or `-dsn-file`, name an owner-only file holding the whole
DSN (tokenize, vaultsvc and rotate respectively). An inline DSN (`TOKENIZE_DSN`,
`VAULT_DSN`, `ROTATE_DSN`, `-dsn`) with a password in it — in the userinfo, a
`password=` query parameter, or a `password` keyword — is refused by default
and warned about once when opted in, exactly as an inline credential is; a URL that
does not parse is treated as carrying one. An inline DSN with no password (the
password in a `.pgpass`-format file named by `passfile=` or `PGPASSFILE`, or
certificate authentication) is configuration and is accepted in either mode
without a warning. Both forms set is an error. The variable is removed once
read.

**Not covered:** `PGPASSWORD` and other libpq variables are read by the driver,
not by the services, and the refusal does not see them; do not set them.
