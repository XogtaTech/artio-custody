# Changelog

Earlier releases are described on the GitHub releases page.

## Unreleased

### Fixed
- `vaultsvc` said at its start of a DEK that opened none of the rows it was tried on that it "opens SOME of the rows". It
  ended with the right reason all the same. The line says now that it opens none.

## v1.7.3

The gateway and `vaultsvc` have changed, and no other part. No table and no setting changes.

### Upgrade notes
- **Put the new gateway and the new `vaultsvc` in place together, or `vaultsvc` first.** The new gateway names a numbered request
  to `vaultsvc`, and one of v1.7.2 refuses a field that it does not know: until it is replaced, reveals of a client that numbers its
  requests (artio-etl v1.7.6 or later) are refused with 503. Artio's installer replaces both at once.

### Fixed
- **A reveal whose answer was lost on its way was charged to its grant again when the client asked again.** So a run on a poor
  network could be refused (`volume` or `bulk`) before it had revealed what its grant allows. It never revealed more than that. A
  client can number a request now (`X-Reveal-Batch`), and one that is sent again within ten minutes is charged once
  ([user guide](docs/user-guide.md#reveal--authorised-reads-for-engines)). The audit line has a new field, `repeat`.

## v1.7.2

### Upgrade notes
- **A database made by v1.6.2 or before gets the tables of the reveal counters and of export approvals that it lacks**, from
  `tok-schemagen -key-custody`, before the new `vaultsvc` starts. Until this version that command left them out, and every
  `vaultsvc` since v1.6.3 refuses to start on such a database: "table reveal_grant_span is missing". What was counted in
  tables that are there stays. Artio's installer runs the command in each install on the host that has the database. After a
  failover the database is on the other host: go back first, or run the command there. The table `reveal_grant_window` of
  v1.5 goes, so stop a `vaultsvc` of that release first. The statements wait for a long transaction on these tables, and
  reveals wait behind them: end such a one before.
- **From v1.6.3 or before: put the new gateway and the new `vaultsvc` in place together. If that cannot be, the gateway
  first.** Since v1.6.4 the two name the slot that was charged (`slot_len`), and each refuses a field that it does not know.
  With the new `vaultsvc` and an older gateway no card number is revealed, and each try is still charged to its grant. With
  the new gateway and an older `vaultsvc` card numbers are revealed, and each refund is refused: a request that failed stays
  charged to its grant until its window is over, and a token with no card behind it does not count toward the grant's ceiling
  for failures. The gateway logs "the grant stays charged".
- **For a vault whose keys are in a KMS:** `tok-keys set activate` and `tok-keys set tidy` compare the keys now, and not
  their names (artio-keyring v1.8.1). Until this version is in place, activate a set right after it was prepared, keep a copy
  of the key directory until the services have restarted on it and `tok-keys set check` opens every key, and only then tidy.
- **Where root gives the `tok-keys set` commands, the key directory has to be root's** with the service's group, and every
  directory above it root's too (`chown -R root:<group> $B; chmod -R u=rX,g=rX,o= $B`). The commands refuse one that another
  account can change. A login file may stay the service's own, of mode 0400, but not a credential file of Google's of the type
  `external_account`, which names another file: that one is root's then too. Where the service's own account gives the
  commands, nothing changes. Artio's installer sees to it with the platform release that brings this version; the one of
  1.0.0.105 leaves Google's file to the service. To go back to v1.7.1, every login of mode 0440 has to be the service's own
  again, of mode 0400.

### Fixed
- **A key set goes live only when it opens to the vault's keys, and an earlier one is deleted only when the set in use has
  the same keys.** A set that was damaged on the disk after it was prepared could go live, and the last good one could be
  deleted after it. If a KMS does not answer, nothing changes and nothing is deleted; that it is lost for good is stated for
  one named set, with `-kms-lost`.
- **A primary that lost its place to its standby stays able to follow the new one.** `tokenize` compacted when it was
  stopped, or when its delta was large, and recorded that in the database also without a standby. One such commit puts the
  old primary ahead of the new one, and then it has to be made anew. The service also did not stop by itself then, as it
  waited for the standby. It does not compact any more while no standby confirms.
  Nothing is lost: the next start reads those mappings from the database.
- `tok-schemagen -key-custody` prints every table that a database of an earlier release may lack.
- `deploy/postgres/schema.sql` has the table `key_version`, as `tok-schemagen` prints it.

### Changed
- All modules name the same version of `core`. `ci/standalone.sh` builds each by itself, from the released modules that its
  `go.mod` names, and `ci/check.sh` runs it.

### Known
- A reveal under a grant is charged in the vault's database also while no standby confirms. If somebody still asks an old
  primary for one after its standby took its place, that is such a commit, and the grant's ceiling counts on both servers by
  itself. Keep an old primary from its callers until it follows the new one. Artio's installer cuts it off when it rejoins.

## v1.7.1

### Fixed
- `rotate` and `shardinit` open the shard directory once and work in it by name alone. New shard files belong to
  the account that has the directory, also when `rotate` runs as root, so nobody has to give them to it.
  A link, or anything else that is no plain file, under a shard's name is refused, and named.

## v1.7.0

### Fixed
- **After a failover that lost rows, or an older database put back, a card could be given
  a token that no vault opens.** The shard files on the tokenize service's machine still
  had the lost rows, and answered from them. `tokenize` now compares the shards with the
  database when it starts, and refuses shards of another history or another index. One
  that is running asks each second, and before each compaction, whether the server is the
  one it began with, and ends if not, for systemd to start it: a restart of PostgreSQL
  costs one restart of `tokenize`. If it refuses the shards, they are made anew
  ([guide](docs/implementation-guide.md#dr--failover-to-the-standby-site)).
- `vaultsvc -rotate-dek` was cut off 30 seconds after it started, with "context deadline
  exceeded". Each run went on where the last one was, but a large vault needed many.
- A vault whose primary was brought back from an older image went on taking cards.
  PostgreSQL confirms a commit once the standby has flushed that far, and a standby with
  newer rows had, so it confirmed tokens that it never records. A synchronous standby now
  counts once it has replayed something written after it connected, and not at all if it is
  ahead. Without one, known cards are still answered and new ones are refused,
  as they are without a standby, and the reason names the cause.
- **A card could get a second token when `hmacsvc` was started again under a running
  `tokenize`.** `hmacsvc` without `-key-version` serves the newest `k_index`. Once a
  rotation had written the next version, any restart of it served that one, and the
  tokenize service, which reconnects by itself, was not told: every known card looked
  new and got another token. The same happened with a `-key-version` other than the
  live one. Each request now carries a number that is no card, and the answer is taken
  only if `hmacsvc` has the keys it had when the tokenize service began, both of them in
  a dual write. On a mismatch nothing is looked up or tokenized, `/ready` names
  `k_index`, and the tokenize service has to be started again.
  **On v1.6.5 and before, start `hmacsvc` with `-key-version` and the live version,
  before the next one is written to Vault** (its log has it as `primary_version`; 1 if
  `k_index` was never rotated). It is right to do so on every version: a tokenize
  service that starts when `hmacsvc` has the wrong key already cannot know it.
  `rotate build` stops at a card that has two tokens.
- A clean stop of the tokenize service during a `k_index` rotation damaged the
  new generation. Such a stop compacts the delta into the shard files, and:
  - after `rotate build`, it wrote over the shards `rotate swap` was to put in
    place, under the same `.new` name, and the swap refused;
  - at any time before the swap, or when the service compacted on its own
    because its delta was large, it moved the recorded watermark past where the new
    shards end. The swap succeeded, and the cards in between were answered
    "unknown" by `/v1/lookup` and with a 500 by `/v1/tokenize`;
  - during or after the swap, it wrote the old generation over the new one, with
    the same result for every card.

  The index in the database held every row throughout, and these three gave no card a
  second token. A vault with the second closes the gap at its next
  start. One with the third needs new shards: stop the service, move the shard
  files away, run `shardinit` and start it, and it reads the index again.
  - A rotation's files are named `.v2`, and a compaction leaves shards alone that
    are not the ones the service opened.
  - The service reads rows from where its shards end, if that is before the
    recorded watermark.
  - `rotate swap` and `rollback` hold the shard directory until the tables are
    renamed too, and a tokenize service that starts then waits.
- A tokenize service that a swap went past, or that was restarted on the old
  `k_index` with its dual-write flags after one, wrote a row under the old key into
  the new index for each new card, or each card, it was asked for, and then failed
  the request. **Such a card could end up with two tokens:** the service, stopped and
  started once more on the old flags, read that row back and answered with its token,
  and under the new `k_index` the card got another, or the one it had before. It
  refuses to assign, or to start, and says what to change.
- `rotate build`, run again after an interruption, wrote shards with only the rows
  of its last run. They hold every row of the generation, which it now counts.

- **`rotate rollback` gave a card first seen since the swap a second token.** Its
  row was in the new index alone, so to the old one it was a new card. Rollback now
  takes those rows back under the old key, in the transaction that renames the tables:
  give `-k1-version`. Without it, and with such cards, it refuses and changes nothing.
  A failed rollback leaves the shards and the tables as they were. After one, run
  `build` again, with a new watermark, before another `swap`.
- **`rotate swap` could give a card a second token.** It checked the two indexes and
  then asked for a yes. A request cut short while it waited left its card in the first
  index alone. The rows since the check are now compared inside the swap, with writes
  stopped, and a difference is a refusal. The check compares tokens and not only ids.
- `rotate swap` held writes up for most of the time that it waited for a long query on
  the index. It now waits four times as long between attempts as in one.
- `rotate swap` with no next index refuses, and did not without `-shard-dir`.
- `rotate swap` and `rotate rollback` that were killed between the shards and the tables
  could not be run again. Now the same command finishes the change and the other one
  undoes it. Until then `build`, `drop-v1` and the tokenize service refuse: a service that ran
  on one generation's shards and the other's table wrote the one into the other.

### Added
- `k_index` and the DEK can be kept in a KMS: HashiCorp Vault Transit, Ranger KMS, AWS KMS,
  Google Cloud KMS or Azure Key Vault. `-key-set <directory>` makes `hmacsvc`, `vaultsvc`
  and `rotate` take their key from the vault's key set, ciphertext that a KMS opens once, at
  start. A service's login opens its own key and no other. The default, Vault's KV, is
  unchanged ([ADR 0001](docs/adr/0001-keys-wrapped-by-a-kms.md)). Google Cloud KMS, Azure Key
  Vault and AWS KMS are tested, in Artio Keyring, against simulated servers and not yet
  against the real services.
- **The vault moves from one KMS to another** with `tok-keys set switch`, which needs the
  signature of the approver of the KMS it leaves, and back with `tok-keys set back`, which
  needs the previous KMS alone. No row and no token changes. `tok-keys set` also makes the
  set from the present custody, and adds, removes and wraps keys again. `tok-keys match`
  says when the present custody's copy may be destroyed.
- **The database keeps every version the keys have had** (`key_version`), under every custody.
  A service that comes with another key under a known number is refused, and a new key never
  gets a used number.
- `rotate abandon` gives up a `k_index` rotation before its swap, or after a rollback.
- `tokenize` refuses to start with a `k_index` the index was not built with,
  under any custody. The first start on an empty index records what it needs for that.
- `rotate prove` compares the `k_index` of the running `hmacsvc` with cards, and records
  it for an index that has cards and no record. It holds the DEK alone. It compares a sample
  and says of how many; `-all` compares every card, and lists those that another key wrote,
  each with the row its card has under this one.
- `SIGHUP` makes `vaultsvc` move to the database its DSN file names now, so a
  failover needs no restart.

### Changed
- `vaultsvc` checks its DEKs against stored rows under every custody: it refuses
  to start when a DEK opens none of a sample of its rows, or when a row is
  recorded under a version above all the DEKs it was given.
- `tokenize` asks `hmacsvc` for a `k_index` by its version, which the database knows, and
  `hmacsvc` refuses a request without one when it has more than one key. The two changed
  their protocol together: an upgrade restarts both, and one of each release refuse each other.
- `rotate`, except `watermark`, and `vaultsvc -rotate-dek` refuse to run without a confirmed
  synchronous standby. `-dev-allow-unreplicated` is for tests.
- `rotate build` refuses a `k_index` that is not newer than the live one's.
- `vaultsvc` writes no card under a DEK that was retired, and says at start when a DEK of
  this vault is missing.
- **Upgrade:** a database made before this release gets three small tables from
  `tok-schemagen -key-custody`, and then `rotate prove -hmac-socket …` once, with
  `hmacsvc` running and before `tokenize` starts. Until then `tokenize` refuses to start.
  The same is needed after a dump and restore.
- A rotation under way when this is installed has shards under the old name. Run
  `rotate build` again before `rotate swap`, which otherwise refuses.

## v1.6.5

### Fixed
- The tokenize service accepted callers with no credential on a network
  address: `-client-ca` was optional whatever `-addr` was, and `/v1/lookup`,
  `/v1/tokenize` and `/v1/batch/tokenize` check nothing else. It now refuses to
  start when `-addr` is not a loopback address (127.0.0.0/8, `::1`,
  `localhost`) and `-client-ca` is unset, and the error names the flag. An
  empty host, `0.0.0.0`, `::` and any other name count as not loopback.
- `-client-ca` without `-tls-cert` was ignored. Off loopback it is refused.
- `docs/deviations.md` §22 called the file parser's credential "rate-limited,
  audited". The tokenize service does neither; the section now says what the
  parser's client certificate allows.

### Changed
- **Upgrade impact:** a tokenize service on a network address needs
  `-client-ca` (and TLS), and its callers a certificate that CA signed: the
  gateway's `-upstream-client-cert`/`-upstream-client-key`, `filetokenize`'s
  `-client-cert`/`-client-key`, and any forwarder or probe of `:8081`,
  `/health` included. `-admin-addr` is unaffected, and so is a loopback
  listener. There is no opt-out: a container network's other members are the
  callers this keeps out.
- `deploy/testenv` runs the tokenize service with `-client-ca`. Volumes
  `tok-client-gateway` and `tok-client-batch` hold its callers' certificates
  (`client.pem`, `client.key`). Something that calls `tok-tokenize:8081`, as
  the platform demo's batch forwarder does, mounts `tok-client-batch`.

### Tests
- `TestListenerNeedsAClientCAUnlessLoopback` (address, client CA and TLS
  through the command's own flags),
  `TestServerRequiresAndVerifiesTheClientCertificate` (handshakes with no
  certificate, another CA's, an expired, a server-only and a valid one), and
  two checks in `deploy/testenv/verify.sh`.

## v1.6.4

### Fixed
- Iteration-18 low "refund span lock-in" (pentest round 5 residual "refund
  span lock-in/forfeiture"): a refund was lost when its grant's window
  lengthened between the charge and the refund, because it looked for the
  charged slot at the window's new slot length. A charge's `Outcome` now
  names the slot's length (`SlotLen`) as well as its index, `reveal.Spend`
  keeps both, and a `Refund` credits exactly that slot, whatever the window
  is now. It credits nothing once that slot has left the window, never takes
  a count below zero, and a spend is never refunded more than it charged.
  `revealstate.ValidRefund` and `reveal.ValidRefund` refuse a refund that
  names no slot. Tests: `TestRefundSurvivesALengthenedWindow`
  (`gateway/reveal`), `TestStatesAgree/a_refund_survives_a_lengthened_window`
  and `TestStatesAgree/a_refund_of_a_slot_gone_from_the_window_credits_nothing`
  (`vaultsvc/revealstate` against Postgres, `gateway/reveal` against
  `MemoryState`, one table). vaultsvc's charge answers `slot_len` and its
  refund requires it; the gateway sends it back.
- Pentest round 5 residual "window_us overflow wrap held to span": a grant's
  `window` is at most `reveal.MaxWindow`, a year and a day (8784h). A longer
  one is refused when the policy loads, and by every `State` (`Charge`,
  `Refund`, `Used`), with the named error `ErrWindowTooLong`
  (`gateway/reveal` and `vaultsvc/revealstate`). vaultsvc's `POST
  /v1/reveal/state/charge`, `/refund` and `/used` answer **400** with that
  error to a `window_us` above it, before converting it, so a value that
  would wrap is never used. Tests: `TestPolicyRefusesAnOverlongWindow`
  (`gateway/reveal`), `TestOverlongWindowIsNamed` (`vaultsvc/revealstate`),
  `TestRevealStateRefusesAnOverlongWindow` (`vaultsvc`).
- Pentest round 5 residual "PG vs MemoryState divergence (memory stricter)":
  `MemoryState` recorded a longer window from a charge it refused, and the
  Postgres store rolled that back, so while a grant sat at its ceiling under
  a longer window a replica still configured with the shorter one went on
  charging it. The Postgres store now records the longer window on a refused
  charge too (the stricter of the two). It also checks the ceilings in
  `MemoryState`'s order (the window's, then the rate, then the run) instead
  of refusing some charges before reading the window, so both answer a
  request refused by more than one ceiling with the same reason, and the
  rate bucket and run count are charged in a savepoint so a run refusal
  leaves the bucket. Test: `TestStatesAgree`, one table of sequences, run
  against Postgres (`vaultsvc/revealstate`) and `MemoryState`
  (`gateway/reveal`) with the same answers; Artio Keyring's runs the same
  table against both in one test.
- Iteration-18 low "`Store.SetClock` exported test hook": the hook that
  stands a test clock in for the database's is gone from
  `vaultsvc/revealstate`'s exported API; it is defined in `export_test.go`,
  so no build of vaultsvc can reach it. No behaviour change.
- The same changes are in Artio Keyring v1.6.4.
- `vaultsvc` requires artio-keyring core v1.6.4. No schema change. The
  release tags `core/`, `gateway/`, `vaultsvc/` and `fileio/` at v1.6.4.

## v1.6.3

### Security
- Pentest R4-2 (low): a reveal charge's time no longer decides its grant's
  window. The window, the rate bucket and the run counts are kept on the
  vault database's clock (`clock_timestamp()`, read once the grant's lock is
  held), and the charge's `Now` is not used (vaultsvc's `POST
  /v1/reveal/state/*` still accept the gateway's `now` and ignore it). A
  charge stamped two hours ahead had pruned the live window (181 values
  against a `max_rows` of 100), and a replica with a skewed clock wiped its
  grants' usage; now neither can prune a value still inside the real window,
  charge a slot the real window does not count, or make a charge age out
  early. `gateway/reveal.MemoryState` likewise keeps its window on its own
  clock. Tests: `TestFutureNowCannotPruneTheWindow` (`vaultsvc/revealstate`,
  against Postgres; `gateway/reveal`, no database).
- Pentest R4-3 (low): changing a grant's `window` no longer prunes or resets
  its ceiling. A grant's window only lengthens: its first charge records the
  slot length (new table `reveal_grant_span`), a longer window lengthens it
  and enforcement at once, a shorter one is held to the longer, and every
  slot that overlaps the window is counted whatever its length, so replicas
  with mixed configuration charging in turn can no longer reset what a grant
  has used. To shorten a grant's window, give it a new grant id. Tests:
  `TestWindowChangeCannotResetTheCeiling` (`vaultsvc/revealstate`, against
  Postgres; `gateway/reveal`, no database).
- The same two changes are in Artio Keyring v1.6.3.
- `vaultsvc` requires core v1.6.3, whose generated schema carries
  `reveal_grant_span`, and artio-keyring core v1.6.3. The release tags
  `core/`, `gateway/`, `vaultsvc/` and `fileio/` at v1.6.3.

### Fixed
- `fileio`'s tools install with `go install …@version` (iteration-17 low "avro
  replace blocks `go install @version`"); they were checkout-only. `fileio`
  requires `github.com/xogtatech/avro/v2` v2.32.0, the XogtaTech hamba/avro
  fork with the GO-2026-5046/5047/5048 fixes under its own module path, and
  avroguard v0.2.1, in place of a `replace`. The release tags `fileio/`.

## v1.6.2

### Fixed
- A reveal or export whose client went away mid-request left its grant
  charged: the gateway's refund ran on the request's context, so a
  cancelled caller cancelled the refund call to vaultsvc too, and vaultsvc's
  own refund ran on its request's context in the same way. A refund now runs
  on its own context, detached from the caller's cancellation and bounded by
  `reveal.RefundTimeout` (10 s), in `gateway/reveal` and
  `vaultsvc/revealstate` (the same change is in Artio Keyring v1.6.2). The
  release tags `gateway/` and `vaultsvc/` at v1.6.2.

## v1.6.1

### Security
- `gateway`, `tokenizesvc` and `vaultsvc` require artio-obs v1.3.1: a customer telemetry endpoint (the
  Pushgateway, the OTLP collector) is named in an error or log line by its
  origin only, never its user info, path or query, any of which can carry a
  credential. The release tags `gateway/`, `tokenizesvc/` and `vaultsvc/` at v1.6.1.

## v1.6.0

- Proxies (security): an always-direct destination written in a form the
  URL parser does not read as an address was proxied. `2852039166`,
  `0xa9fea9fe`, `0251.0376.0251.0376` and `169.254.43518` (inet_aton's forms
  of 169.254.169.254) and `64:ff9b::a9fe:a9fe` (its NAT64 form) are an address
  to a resolver that reads the host as inet_aton does, so a metadata or
  loopback request in those forms could hand its token to the proxy. `core/netproxy`
  now reads a host of one to four numeric parts as inet_aton does and an
  address in `64:ff9b::/96` as the IPv4 address it embeds, for always-direct
  only (artio-ingest's docs/PROXY.md), and passes the 24 new cases of the
  shared vectors (153 in all).
- The README says what `ci/check.sh` needs from the network, and how to run
  it air-gapped.

### Security
- `core/netproxy` passes the estate's proxy test vectors
  (`core/netproxy/testdata/proxy-conformance.json`, a copy of artio-ingest's
  `docs/proxy-conformance.json`; `ci/check.sh` fails when the copy differs
  from artio-ingest's main). Fixed to the vectors: a `NO_PROXY` entry
  `IP:port` exempts that port only (the port was dropped, widening the
  exemption to every port); `fd00:ec2::23`, `kubernetes.default.svc.*`,
  IPv4-mapped loopback and link-local addresses and zoned `fe80::`
  addresses are always direct; a malformed `NO_PROXY` entry (a URL, a path,
  a bad or empty port, a CIDR with a port, a misplaced wildcard, `a..b`, a
  partial address) is refused at startup naming the variable; an
  upper-case and lower-case spelling of one variable set to different
  values is refused; a name entry no longer matches an IP-literal
  destination; a proxy without a port is recorded with the scheme's
  default port.
- Reveal grant ceilings hold in aggregate (gateway reveal policy, vaultsvc
  reveal state; the same change is in Artio Keyring):
  - `bulk_above` is the grant's per window as well as the run's: splitting
    a reveal across runs or tokens no longer takes more than `bulk_above`
    card numbers out of `/v1/reveal/detokenize` in the clear; the rest
    leave through the sealed export.
  - A grant without two approvers may export at most `bulk_above` tokens
    per window in all: exports at or under the threshold, repeated, are
    refused `approval` once they add up past it.
  - A reveal or export that reveals nothing (tokens the vault does not
    hold, a vaultsvc failure) is refunded atomically, so bogus tokens no
    longer spend a grant's volume; values that failed because of the
    request count toward a new `max_failed_rows` per window (default
    `max_rows_per_request`), past which the grant is refused `failures`.
  - The volume window slides (64 slots per window) instead of resetting,
    so a grant can no longer take twice its `max_rows` across a window
    boundary.
  - The counters are `reveal_grant_slot` (replacing
    `reveal_grant_window`), charged under a per-grant transaction lock;
    vaultsvc adds `POST /v1/reveal/state/refund`. A charge with a ceiling
    of zero is refused, never read as "no ceiling".
- vaultsvc export approvals are authenticated: an approver records an
  approval of one export (requester, recipient key, token-list digest,
  rows; at most 24 hours; single use) with their own credential and
  `vault:export:approve` at `POST /v1/export/approvals`, and the export
  names the records in `approval_ids`. Approver names typed into a request
  are refused, except from a principal holding
  `vault:export:grant-approvals` (Custody's gateway, which sends the
  reviewed reveal grant's `approved_by`). `fileexport` takes
  `-approval-ids` and prints an export's digest with `-print-digest`;
  `-approvals` is gone.
- An export's manifest and log name the recipient by its key's
  fingerprint (`sha256:...`); `recipient_name` is an optional label,
  logged as `recipient_label`, and decides nothing.
- vaultsvc refuses at startup a principal with a capability that moves
  rows and no `MaxRows`; zero is no longer "unlimited". A principal with no
  ceiling says `"UnlimitedRows": true`.
- Reveal caller strings are bounded: `column` up to 256 bytes, `query_id`
  and `recipient_name` up to 128, printable text only (400 `malformed`
  otherwise), and every string on a `reveal` audit line is capped.

### Changed
- Every module at its release: each service module requires
  `artio-custody/core` v1.6.0 (tagged at the proxy-conformance, B-07 and
  reveal-ceiling changes); `hmacsvc`, `rotatesvc` and `vaultsvc` require
  `artio-keyring/core` v1.6.0; `gateway`, `tokenizesvc` and `vaultsvc`
  require artio-obs v1.3.0 and artio-secrets v1.6.0; `fileio` requires
  avroguard v0.2.0 (empty Avro blocks bounded, D-08). The release tags
  every module at v1.6.0.

## v1.5.1

### Fixed
- Every service module (`fileio`, `gateway`, `hmacsvc`, `rotatesvc`,
  `tokenizesvc`, `vaultsvc`) now requires `artio-custody/core` v1.5.0, the
  version whose packages it imports; they required core v1.2.0 and built only
  inside the repository's `go.work`, so `fileio` and others failed with
  `GOWORK=off` or `go install`. Each service module is now tagged
  (`<module>/v1.5.1`) with the release, so its binaries install by version:
  `go install github.com/xogtatech/artio-custody/vaultsvc/cmd/vaultsvc@v1.5.1`.

## v1.5.0

### Security
- Outbound HTTP(S) honours `HTTPS_PROXY`/`NO_PROXY` everywhere, through one
  helper (`core/netproxy`). The Vault link (`keys.NewVaultProvider`) and the
  file tools when given `-cert`, `-key` or `-ca-cert` built their own
  transport with no proxy and always connected directly; the gateway and the
  tokenize service's vault client honoured the variables but had no host-local
  exemptions. Now every client tunnels https through the proxy with TLS
  verified against the destination, never the proxy; loopback, link-local and
  cloud metadata addresses and the in-cluster Kubernetes API are always
  direct; a malformed proxy variable is refused at startup naming the
  variable (its value, which may hold a password, is not echoed); and each
  binary logs its proxy configuration once at startup, credentials redacted,
  or `proxy=<nil>` when there is none. Tests run the Vault login and the file
  tools through a CONNECT proxy, check `NO_PROXY` and the always-direct
  hosts bypass it, a certificate for another name is refused inside the
  tunnel, and a malformed or credentialed proxy is refused or redacted.
- The own-link rule is enforced in the library constructors, not only in the
  commands. `gateway.New` and `vaultclient.New` now refuse plain http to any
  non-loopback host, loopback http without the new `AllowLoopbackHTTP` config
  field, credentials in the URL, and a TLS configuration with
  `InsecureSkipVerify` (`keys.NewVaultProvider` already applied the scheme
  check); `gateway.New` also refuses one plaintext and one TLS upstream. The
  commands pass the resolved `-allow-loopback-http` into those fields, and the
  `PLAINTEXT LINK` warning now comes from the constructor. Tests call the
  constructors directly with each refused case.
- Redirects on the Vault link follow only the same scheme, host and port.
  `tlsconf.NoDowngradeRedirect` let an https Vault redirect to another https
  host, which replays the `X-Vault-Token` header (Go strips `Authorization` on
  a cross-host redirect, not custom headers) and, on a 307 or 308, the AppRole
  login body with its `secret_id`. It is replaced by
  `tlsconf.SameOriginRedirect` (`ErrRedirectOffOrigin`); the gateway, the
  tokenize service's vault client and the file tools still follow no redirect
  at all. A test redirects the AppRole login to a second https server signed
  by the same CA and checks it is never reached.
- Artio's own links are https only. `-vault-addr`/`VAULT_ADDR` (hmacsvc,
  vaultsvc, rotate), the tokenize service's `-vault-endpoint`, the gateway's
  `-tokenize-upstream` and `-vault-upstream`, and the file tools' `-endpoint`
  are refused at startup when they are plain http, before any connection. The
  one exception is development: http to a loopback address (127.0.0.0/8,
  `::1`, `localhost`) is accepted under `-allow-loopback-http` or
  `ARTIO_ALLOW_LOOPBACK_HTTP=1`, with a `PLAINTEXT LINK` warning; http to any
  other host is refused either way. The Vault client follows no redirect from
  https to http. The upstream and endpoint flags no longer default to
  `http://127.0.0.1:...`; they are required. Tests cover remote http refused,
  loopback http refused without the flag and accepted and warned with it, and
  https accepted.
- Reveal grant counters are persisted and shared. The volume window, the rate
  bucket and each run's `bulk_above` count were kept in the gateway's memory,
  so a restart reset them and every replica granted the full ceiling again.
  They are now rows in vaultsvc's Postgres (`reveal_grant_window`,
  `reveal_grant_rate`, `reveal_run_count`, in the generated schema), reached
  through vaultsvc's new `POST /v1/reveal/state/charge` and `/used` with the
  gateway's vault credential and the new capability `vault:reveal-state`; the
  gateway still holds no database connection. Each increment checks its
  ceiling in the statement that makes it and one request's increments commit
  together, so racing replicas cannot both take the last of a ceiling and a
  refused request charges nothing. Counters that cannot be reached refuse the
  reveal with 503 `state`. vaultsvc refuses to start on a schema without the
  tables. Tests against Postgres: a restart keeps the counts, two instances
  share one ceiling under concurrency, the bulk boundary holds across
  instances, and three gateway replicas share one ceiling and one run count.
- A sealed export's recipient is bound to its grant. A grant names the keys
  its exports may be sealed to in `recipients` (a hex MLKEM768-X25519 key or
  `sha256:<hex>` of it); `POST /v1/reveal/export` to any other key is refused
  403 `recipient` before anything is charged or fetched, and a grant naming no
  recipients cannot export.
- Strict config: the gateway's principal and upstream-credential files and
  vaultsvc's principal table refuse unknown keys and unknown capabilities,
  naming them, instead of leaving a misspelt setting at its zero value. (The
  reveal policy was already strict.)
- `deploy/testenv` runs every service link over TLS: `core/cmd/testcerts`
  makes an estate CA and per-service certificates at `up.sh` time, into Docker
  volumes only; Vault listens with its certificate.
- The vault store refuses a DEK version outside 1..2147483647 (the range of
  the `dek_version` column) on write, rewrite and rotation scan, instead of
  letting it wrap into a different version and record ciphertext no key could
  open.
- Secret scanning uses `.gitleaks.toml` allowlists scoped to exact files and
  value shapes (published test vectors, the local test environment's fixed
  credentials) instead of line-number fingerprints; the test-environment
  scripts read those credentials from variables.
- `fileio` moves to `github.com/xogtatech/avro/v2` v2.31.0-artio.2. The fork's own
  manifest now requires klauspost/compress 1.20.2 and golang.org/x/mod 0.40.0
  (this module already resolved a fixed compress), and its date and
  time-millis encoders refuse values outside int32 instead of wrapping. The
  fork's zstd encoder is not reached from here; govulncheck is clean.
- Vault TLS is always verified: hmacsvc, vaultsvc and rotate check Vault's
  certificate chain and host name, with no way to skip either.
  `-vault-insecure` is removed, and `VAULT_SKIP_VERIFY=true` is refused at
  startup, before any connection, with an error naming `VAULT_CACERT`
  (false or unset is fine; a non-boolean is refused). Trust a private CA with
  `-vault-ca-cert` / `VAULT_CACERT`; a development Vault can use
  `vault server -dev-tls` and the CA it prints. The library field
  `keys.VaultConfig.InsecureSkipVerify` and `ProviderConfig.VaultInsecureSkipTLS`
  are gone. Tests do real handshakes: a trusted private CA connects, an
  untrusted CA and a host-name mismatch are refused, and
  `VAULT_SKIP_VERIFY=true` sends no request.
- `fileio` decodes Avro with `github.com/xogtatech/avro/v2` v2.31.0-artio.1, a
  XogtaTech fork of `github.com/hamba/avro/v2` v2.31.0 with backported fixes for
  GO-2026-5046 (CPU exhaustion), GO-2026-5047 (integer overflow) and
  GO-2026-5048 (unbounded map allocation), selected by a `replace` in
  `fileio/go.mod`. Upstream hamba is archived with no fixed release. govulncheck
  no longer reports the three. avroguard still checks every block first. The
  fork is dropped when hamba publishes a fixed release.
- The `govulncheck` CI job now fails on any reachable vulnerability; it no
  longer only warns about one without a fixed release. SECURITY.md and the
  `fileio` Avro comment describe the fork instead of "no fix".

### Changed
- Dependencies on tagged releases: artio-obs v1.2.1 (with artio-secrets
  v1.5.0; tokenize, vaultsvc and the gateway read an OTLP header that
  carries a credential from `OTEL_EXPORTER_OTLP_HEADERS_FILE` under the
  strict-secrets rule), artio-keyring core v1.5.0 (hmacsvc, rotate,
  vaultsvc) and avroguard v0.1.1 (fileio).

### Fixed
- A shard file whose header claims more records than the file holds is
  refused at open with `ErrCorrupt`. The data and sparse-index lengths were
  computed by multiplying counts read from the file, so a crafted count and
  stride could wrap the sum past the size check and panic slicing the data
  region. They are now checked by division against the file size.
- `tokenize -dual-write-key-version` outside 0..65535 is refused at startup.
  It is stored as 16 bits and used to wrap silently to another version.
- The `deploy/testenv` scripts stop if they cannot change to the repository
  root, instead of running from wherever they were started.
- Static-analysis findings that are not defects (gosec, Semgrep, Checkov,
  hadolint, ShellCheck, gitleaks) carry an inline suppression stating why,
  one per finding; gitleaks fingerprints of test vectors, test-environment
  tokens and documentation examples are listed in `.gitleaksignore`.

## v1.4.0

### Added
- `-version` on every service and tool (`tok-rotate -version` too), printing
  the version stamped into `main.version` at link time: in a platform drop,
  the full version such as `1.3.0.1.0.0.0-1`. An unstamped build says `dev`.
- Authorised reads: `POST /v1/reveal/detokenize` on the gateway, routed when
  `-reveal-policy` names a reveal policy. The caller presents a workload
  identity token (RS256, verified against the issuer's JWKS; audience
  `-reveal-audience`, default `artio-custody`) and a purpose, column and class;
  the gateway answers positionally only when a grant covers all of them,
  within its per-request ceiling, its volume per window, its rate and its
  lifetime. Grants must be CDE-attested, rate-limited and time-boxed, and a
  bulk grant needs two approvers other than its principal. Tokens are fetched
  from vaultsvc once per distinct token, in batches of
  `-reveal-upstream-batch` (default 1,000), `-reveal-upstream-concurrency` at
  a time (default 4). A missing token is 422 and an unreachable vaultsvc 502,
  with no values. Every request, allowed or refused, writes one
  `"msg":"reveal"` audit line with principal, purpose, column, class, grant,
  run and query ids and counts, never a token or a card number. The design is
  artio-ingest ADR 0004.
- `core/cmd/revealtoken`: a test issuer for reveal identity tokens (key,
  JWKS and signed tokens), beside `envtool`.
- `deploy/testenv/up.sh` starts the gateway with a reveal policy (grants
  `etl/reveal-demo` and `etl/reveal-capped`) and a test issuer, and adds a
  `source-loader` principal holding `api:batch-tokenize`.
- `POST /v1/reveal/check` on the gateway: under a workload identity token,
  `{"purpose","column","class"}` is answered with the matching grant's id,
  principal, `not_after`, `max_rows`, `max_rows_per_request`, `remaining`
  (volume left in the current window) and `approvers` (distinct, not the
  principal). It matches as a reveal does and charges nothing; a refusal is
  the same 401/403/400 with `reason` and the closest `grant`.
- `bulk_above` in the reveal policy (default 10,000): the most card numbers
  one run may reveal through `/v1/reveal/detokenize`, counted per identity
  token `run_id` (else `jti`, else `sub`) until the token expires. Above it
  the request is refused 403 `bulk` and nothing is fetched.
- `POST /v1/reveal/export` on the gateway: vaultsvc's sealed bulk export
  under a workload identity and a grant. The grant's volume is charged with
  the whole export (not its per-request ceiling, rate or `bulk_above`); above
  `bulk_above` the grant must name two approvers, and the gateway sends its
  `approved_by` to vaultsvc as the approvals, which the caller cannot supply.
  The HPKE-sealed artifact streams through unbuffered with `X-Rows` and
  `X-Missing-Count` trailers; vaultsvc's approval refusal is 403 `approval`,
  its 400 is 400 `malformed`, anything else 502 `upstream`.
- Reveal audit lines carry `op` (`detokenize`, `check`, `export`) and, for an
  export, `recipient`; refusal bodies carry the closest `grant`.

### Changed
- vaultsvc: a principal's `MaxRowsBulk`, when set, is its ceiling on
  `POST /v1/export` (`vault:fetch:bulk`); without it `MaxRows` applies as
  before. The test environment's gateway principal now holds
  `vault:fetch:bulk` with `MaxRowsBulk` 1,000,000 and keeps `MaxRows` 1,000,
  and the `etl/reveal-demo` grant names two approvers.
- `envtool` is the documented recipient tool for sealed exports: `-keygen`
  also prints `{"recipient_key": "<hex>"}`, and `-open` prints the manifest
  (`recipient`, `requester`, `request_id`, `created_at`, `expires_at`,
  `expired`, `rows`, `opened`) as one JSON object on stderr after the rows on
  stdout.

## v1.3.0

### Added
- DEK rotation as a command: `vaultsvc -rotate-dek` re-encrypts the vault
  under the current DEK online and resumably, opens a sample under it
  (`-rotate-verify`), records the operator (`-rotate-operator`) on the audit
  trail, and exits non-zero while rows remain under the old version. It holds
  the DEK only, never `k_index`. `vaultsvc.Vault.VerifyVersion` is the sample
  check. `deploy/testenv/rotate-dek.sh` rehearses the whole procedure,
  including retiring the old DEK, and `runall.sh` runs it.

### Changed
- `deploy/testenv/up.sh` runs the repository's Go tools (schemagen,
  shardinit) in the `golang` image, so the test environment needs Docker and
  nothing else on the machine. `down.sh` removes their module cache volume,
  `tok-gomod`.

### Fixed
- The test environment waited for Postgres over its local socket, which the
  official image's start-up server also answers; the next command could find
  no server. `up.sh` and `reseed.sh` now wait over TCP.


## v1.2.0

### Upgrade notes
- **Breaking default: credentials supplied inline are refused.** hmacsvc,
  vaultsvc, tokenize, rotate, filetokenize and fileexport now refuse a
  credential given as a plain environment variable or command-line flag
  (`VAULT_SECRET_ID`, `VAULT_TOKEN`, `VAULT_CREDENTIAL`,
  `TOKENIZE_BATCH_CREDENTIAL`, `VAULT_EXPORT_CREDENTIAL`, their flags, and
  `TOKENIZE_DSN` / `VAULT_DSN` / `ROTATE_DSN` / `-dsn` when the DSN carries a
  password). The startup error names the variable or flag and its `_FILE` /
  `-file` form. Move each to an owner-only file (mode 0400). One-line opt-out
  where a file truly cannot be used: `-allow-env-secrets` or
  `ARTIO_ALLOW_ENV_SECRETS=1` (inline is then accepted with one warning per
  credential, as before).
- `-require-secret-files` and `ARTIO_REQUIRE_SECRET_FILES` still parse, as
  no-op aliases of the new default; set together with the opt-in, they win.
  `ARTIO_REQUIRE_SECRET_FILES=0` does not opt out. An unrecognisable value of
  either variable is a startup error.
- Out of reach: variables a library reads by itself, such as libpq's
  `PGPASSWORD`, are never seen by the services and so are not refused; do not
  set them.

### Added
- `-allow-env-secrets` / `ARTIO_ALLOW_ENV_SECRETS` on every service and file
  command that reads a credential.
- core/keys: `SecretFilesRequired(require, allow)`, `AllowEnvSecretsEnv`,
  `AllowEnvSecretsFlag`, `AllowEnvSecretsUsage`; fileio mirrors them.

### Changed
- core/keys `RequireSecretFiles` and fileio `RequireSecretFiles` are
  deprecated wrappers of `SecretFilesRequired(flag, false)`, so they now return
  strict unless `ARTIO_ALLOW_ENV_SECRETS` opts in.
- deploy/testenv: the services no longer pass `-require-secret-files` (it is the
  default); the file-path rehearsal passes the export credential as a file.
- Dependencies pinned to tagged versions: artio-keyring core v1.3.0 (was
  v1.1.0), and every service requires this repository's core at v1.2.0
  (module tag `core/v1.2.0`) instead of a pseudo-version.

## v1.1.0

### Added
- Strict secret mode: `-require-secret-files` on hmacsvc, vaultsvc, tokenize,
  rotate, filetokenize and fileexport, or `ARTIO_REQUIRE_SECRET_FILES=1` in the
  environment (the name Artio Keyring uses). An inline credential (the plain
  variable, or the flag without `-file`) is then a startup error naming where
  it came from and asking for the `_FILE` form. An unrecognisable value of
  `ARTIO_REQUIRE_SECRET_FILES` is an error rather than "off". Default stays
  lenient.
- DSN files: `TOKENIZE_DSN_FILE`, `VAULT_DSN_FILE` and `ROTATE_DSN_FILE`, or
  `-dsn-file`, name an owner-only file holding the whole Postgres DSN for
  tokenize, vaultsvc and rotate. An inline DSN carrying a password (in the
  userinfo, a `password=` parameter or a `password` keyword; a URL that does
  not parse counts as carrying one) is warned about, and refused under strict
  mode. A DSN with no password (`passfile=`, `PGPASSFILE`, certificate auth)
  stays accepted inline in either mode, without a warning. Both forms set is an
  error; the variable is unset once read.
- filetokenize and fileexport: `-credential-file`
  (`TOKENIZE_BATCH_CREDENTIAL_FILE`, `VAULT_EXPORT_CREDENTIAL_FILE`).
- core/keys: `ResolveDSN`, `DSNHasPassword`, the three DSN sources, and
  `RequireSecretFiles` with its flag and environment names.

### Changed
- A credential supplied inline (`VAULT_TOKEN`, `VAULT_SECRET_ID`,
  `VAULT_CREDENTIAL`, their flags, or a DSN with a password) logs one warning
  per credential at startup, naming the variable or flag, never the value.
- deploy/testenv: every service reads its credentials and DSN from files on a
  per-service read-only volume and runs with strict mode; the gateway mounts
  none. Checked with `bash -n` and shellcheck, not yet run against a live
  environment.
- tokenizesvc, vaultsvc, gateway and go.work: Go floor `go 1.26.0` with
  `toolchain go1.26.12` (was `go 1.26.11`).
- Dependencies pinned to tagged versions: artio-obs v1.1.1, artio-keyring core
  v1.1.0, and every service requires this repository's core at v1.1.0
  (module tag `core/v1.1.0`) instead of a pseudo-version.

### Upgrade notes
- Nothing changes unless strict mode is turned on. Before turning it on, move
  every inline credential, and every DSN that carries a password, to an
  owner-only file named by its `_FILE` variable or `-*-file` flag.
- `PGPASSWORD` and other libpq variables are read by the driver, not the
  services; strict mode does not see them. Do not set them.
