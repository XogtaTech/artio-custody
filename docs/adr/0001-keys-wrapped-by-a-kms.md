# 1. k_index and the DEK can be wrapped by a KMS

Proposed, 2026-12-24. Needs the owner's security review before merge.

## Context

Two keys protect the cards. `k_index` turns a card number into the value the
index is searched by; the DEK encrypts the number in the vault. `hmacsvc` holds
the first, `vaultsvc` the second, and `rotate` both for as long as a rotation
of `k_index` takes.

Today each is a secret in HashiCorp Vault's KV v2, one version for each
generation, read at start with an AppRole that may read that one path. That
splits the two and logs each read. It also means:

- What Vault stores is the key itself. Whoever may read the path has the key,
  and so has whoever holds a snapshot of that Vault and its unseal key.
- There is no key above it that Custody can point to: nothing says what the DEK
  is encrypted under, or puts that in an HSM.
- An estate whose keys live in Ranger KMS or a cloud's KMS cannot use it.

## Decision

`-key-set <directory>` makes a process take its key from the vault's **key set**, a
directory in which `k_index` and the DEK are ciphertext, and have a KMS open it once, at
start. The default stays as it is.

It is Artio Keyring's design and Artio Keyring's code, module `artio-keyring/kms`: a key
wrapped by a KMS ([ADR 0003](https://github.com/xogtatech/artio-keyring/blob/main/docs/adr/0003-keks-are-wrapped-by-a-kms.md)),
and a set of them that moves from one KMS to another with the approval of the one it
leaves, and back without the new one ([ADR 0004](https://github.com/xogtatech/artio-keyring/blob/main/docs/adr/0004-a-vault-moves-between-kmss-with-approval.md)).
What those say of approval, of the place that is pinned in the seal, of prepared sets and
of the previous KMS holds here word for word. Module `keycustody` is what is Custody's own:
the flag, and `tok-keys`, which makes and changes the set.

| | `k_index` | DEK |
|---|---|---|
| File | `<set>/k_index.<version>` | `<set>/dek.<version>` |
| KMS key | `-kms-key k_index=…` | `-kms-key dek=…`, another one |
| Bound to | the vault, `k_index`, the version, the KMS and its approver | the same, with `dek` |
| Login | `identity/k_index` | `identity/dek` |
| Opened by | `hmacsvc`, `rotate` | `vaultsvc`, `rotate` |
| Checked at start against | the index, by `tokenize` | rows of each version, by `vaultsvc` |

**One set, two logins.** A service opens its own kind and the KMS refuses it the other. The
set in use is one link, so a move takes both keys or neither. `tok-keys set` holds both for
the seconds of a change, as `rotate` does for a rotation: same host, same user, memory
locked. `check` takes one kind at a time, so that nothing that runs on a timer has both.

**The binding** is the associated data of the AES-256-GCM seal: a file copied or relabelled
to another vault, key or version does not open. Which vault is `custody_vault.vault_id`, a
new table that a standby shares with its primary. `vaultsvc`, `rotate` and `tok-keys`
compare the set with it.

**A number names one key for ever.** Rows record the number of their DEK, and numbers come
from outside: from Vault's KV or a set, either of which can be an older copy that was put
back. So the database keeps `key_version`: each version there ever was, what its key makes
of an input that belongs to nothing, whether it was used, and whether it was retired.

- Every start compares its keys with it, under every custody, and refuses one that has
  another's number. A new version is written there before it has any use.
- A new key gets a number above every one in the set, in the set's history and in the
  table.
- `tokenize` asks `hmacsvc` for the version its index was built with, by number. `hmacsvc`
  refuses a request that names none when it has more than one. A key that a rotation adds
  changes nothing until it is asked for, whoever is started again in between. For the DEK,
  `vaultsvc` with a set loads every version, and seals under the newest **that was used
  before** until `-current-dek` or `-dek-versions` says otherwise.
- An old set together with an old database can still reuse a number: nothing is left that
  remembers it. The next service that comes with the newer key of that number is refused
  with "recorded with another key". Restore the set and the database of one time, or the
  newest set there is.

**A KMS says a key is intact, not that it is the right one.** So before anything
is served:

- `vaultsvc` tries each DEK on up to five rows recorded under its version, for at
  most two seconds, and refuses to start if it opens none. A version it could not
  sample is logged as `NOT CHECKED`, and one that opens only some of its rows as
  such. It also refuses when a row is recorded under a version above all it has:
  the newer DEK is missing, and new cards would be sealed under the one it
  superseded. There is no index by version, so on a table too large to read in
  two seconds that second check is logged as not ruled out. Both run under every
  custody.
- `tokenize` asks `hmacsvc` for the value of a number that is no card, twelve
  zeros, and compares it with the one the database keeps for that index
  (`index_key_check`). `hmacsvc` cannot do this itself: checking `k_index`
  against real rows takes card numbers, which it never holds. This check runs
  under every custody. With the wrong `k_index` every card looks new, so a
  mismatch refuses to start. The value is recorded by the first start for an **empty**
  index, and by `rotate build` for a new generation. An index that has cards and no value
  is refused: the key in use is as likely the wrong one, and would be certified for good.
  `rotate prove` asks the running `hmacsvc` for the values of cards from all over the
  index and the newest ones, with the DEK's custody and without `k_index`, and records its
  key when every one of them is where it belongs. An installed vault needs it once, before
  the first start of this release, and so does a database that was dumped and restored,
  because the check is kept by the table's oid. A key that passes is the one the index was
  built with. That no card is under another one it does not show: it compares a sample, half
  of `-sample` from all over the index, half the newest, and 512 evenly along `token_id`. A
  service that ran on the wrong key left a run of neighbouring ids, so a run that
  spans more than one 512th of all ids is always met, and a shorter one can be missed. `-all` compares every card.
  An index in which it meets a card under another key gets no check, under either. After that the services need
  only read the table, and their database role can be left with that; it belongs to the table and
  not to its name, so a swap and a rollback carry it.

`rotate smoke` is the full check of both keys against stored cards. Run it after
a move.

None of this is enough to destroy the other copy on: it says what a service held
when it started, and the files may have changed since. `tok-keys match` proves it
when asked. It opens every key in the set now, with the services' own logins, reads the
same versions from Vault's KV, and exits 0 only if both have the same versions, each number
is one key in both, and nothing in the database is under any other.

**No fallback.** A process with `-key-set` never reads Vault's KV or
`-key-file`, and says so if it is given both. A KMS that does not answer is tried
for up to 45 seconds and then the process exits, for its supervisor to start
again; one that refuses is not asked twice.

**An outage of the KMS stops nothing that runs.** It is asked at start only.
`vaultsvc` moves to another database on `SIGHUP`, once that one shows the same
vault id and is promoted, so a database failover needs no restart and no KMS.
`hmacsvc` has no database. `tokenize` holds no key and may restart.

| While the KMS is down | |
|---|---|
| Tokenize, look up, detokenize, export, reveal | work, on the primary and at a standby as before |
| DEK rotation that has both versions open | `-rotate-dek` is a process of its own, so it waits |
| The database fails over | `vaultsvc` follows on `SIGHUP`; `tokenize` restarts |
| Start or restart of `hmacsvc` or `vaultsvc` | waits for the KMS |

### Moving an installed vault

1. `tok-schemagen -key-custody` applied to the database: three small tables.
2. `rotate prove -hmac-socket …` under the present custody, with `hmacsvc` running, then
   `vaultsvc` and `tokenize` started once. The database then knows the keys there are.
3. Create the KMS keys, the logins, and an approver on a machine that is not the vault's
   (`tok-keys set approver-new`).
4. `tok-keys set init`, with `-from` once for each version there is. It reads Vault's KV,
   refuses unless the keys open the cards and cover every row and every index, wraps them,
   opens what it wrote, and prints a directory; `tok-keys set activate` puts it in use. No
   key is printed, and nothing changes in Vault.
5. Restart `hmacsvc` and `vaultsvc` with `-key-set <base>/active/current`. Same tokens, same
   rows.
6. Copy the key directory somewhere else as well. Without it the KMS opens nothing.
7. `tok-keys match`. Then delete the keys from Vault's KV with all their versions, and its
   snapshots that hold them, and record it with `tok-keys set forgotten`. Until then they
   still are the keys, and `request-switch` refuses: no approver is asked for that copy.

Before step 7, going back is the old flags.

### Rotation

The phases do not change. With a previous KMS that is kept, a new key is wrapped under both
or not made, and a move is possible at any step.

- **DEK:** `tok-keys set add -kind dek`; start `vaultsvc` again at every site, so that it
  holds the new one (it goes on sealing under the old one); `vaultsvc -rotate-dek
  -current-dek 2`; start it again; `tok-keys set remove -key dek.1` when no retained backup
  needs it.
- **k_index:** `tok-keys set add -kind k_index`, then the phases. After `drop-v1`, `tok-keys
  set remove -key k_index.1`. `rotate build` refuses a version that is not newer than the
  live one's. **`rotate abandon`** gives a rotation up before its swap, or after a rollback:
  it drops the next index and its check, and the new key can be removed although it is the
  newest. Its number is not used again.
- **The KMS's own key:** old versions still open. `tok-keys set rewrap` moves the set to the
  current one.

**A removal cannot miss a row.** `remove` marks the version retired. Every write of
`vaultsvc` has "not retired" in its own statement, so none that begins now is under it, from
a service that was never told either. It then waits for the writes under way, and only then
reads every row; for `k_index`, the checks of every index there is, live, next and retired.
If something is under it, the mark is taken back. `activate` does all of it again, and
`tidy` once more before the last directory with that key goes.

**The standby is asked first.** `rotate`, `-rotate-dek` and a removal refuse to start, and
to drop anything, unless a synchronous standby of this database's own history confirms
commits. Otherwise a failover could bring rows back under a key that is gone.

### Identities

| | index key | DEK's key | approver's key |
|---|---|---|---|
| custodian, runs `tok-keys set` | create | create | none |
| `hmacsvc` | open | none | none |
| `vaultsvc`, each site | none | open | none |
| `rotate`, for one rotation | open | open | none |
| approver, on another machine | none | none | create, open |

`rotate` and `tok-keys` use the two services' logins, which are in the set. What each right
is called in Vault Transit, Ranger KMS and the clouds is in Keyring's documentation.

## PCI DSS 4.0.1, requirements 3.6 and 3.7

What Custody does towards each, and what stays the entity's. An assessor decides
whether that meets a requirement.

| Requirement | With `-key-set` | The entity's |
|---|---|---|
| 3.6.1 protect keys against disclosure and misuse | Keys at rest are ciphertext; in use, in locked memory of one process, out of dumps and swap | The hosts, and who may use the KMS keys |
| 3.6.1.1 (service providers) a description of the cryptographic architecture | This ADR: algorithms, key lengths, what each key is for, where it is | Keeping an inventory, with custodians and crypto-periods |
| 3.6.1.2 keys stored encrypted under a key-encrypting key at least as strong and stored separately, or in an HSM, or as components | A 256-bit data key seals each; the KMS's key encrypts that data key and is only in the KMS | Choosing a KMS key of 256 bits, and one kept in an HSM if that is the form relied on |
| 3.6.1.3 fewest custodians | `tok-keys` needs an identity that no service has; no key is shown to whoever runs it | Naming them |
| 3.6.1.4 fewest locations | One file for each version at each site that uses it. The old copies in Vault are step 7 | Deleting them |
| 3.7.1 strong keys | `tok-keys set add`: 256 bits from the operating system's generator | |
| 3.7.2, 3.7.3 distribution and storage | Files travel wrapped; an owner-only mode is required | |
| 3.7.4 change at the end of a crypto-period | DEK online; `k_index` online with a short pause at the swap | Setting the period |
| 3.7.5 retire, replace, destroy | A version is retired when no row records it, which the services report | Destroying its file and the backups that need it |
| 3.7.6 split knowledge and dual control for manual operations on keys in the clear | There are none: `init` and `add` never show a key | Dual control over the KMS keys |
| 3.7.7 no substitution | The binding, the KMS and its approver pinned in the seal, and the check against stored rows. Each number is one key's in the database. A new version has no rows to be checked against, so whoever may create with the KMS key and write the directory could choose the next key | Keeping those two rights apart |
| 3.7.8 custodians acknowledge | | All of it |

## What it does not do

On an estate every service runs as one user, so the operating system does not keep the two
logins apart. The KMS's own log shows who opened what.

The keys are in memory while the services run; root on that host can read them.
A copied file with an identity the KMS accepts can still be opened, on the KMS's
record. A KMS key that is lost takes both keys with it, and so every card.

With Vault as the KMS, a snapshot of that Vault and its unseal key open Transit's
key as they opened the KV: the gain is that the keys are no longer stored in it,
and that one unsealed by an HSM protects them all. Ranger KMS keeps its master
key in its database unless it has an HSM. For card data, ask the KMS for one.

## Module graph and release order

| Choice | Effect |
|---|---|
| A module of its own in artio-keyring (chosen) | Custody already requires `artio-keyring/core`, so there is no new edge between repositories. Kerberos is in the graph of processes that hold a key and of nothing else. Order: `artio-keyring` tags `kms/v1.7.0`, then Custody releases |
| In `artio-ingest/artio-secrets` | Everything that reads a secret would carry Kerberos and the KMS code. artio-ingest would have to be released before either vault |
| A repository of its own | One more release, scan and version to keep, for a thousand lines two products use |

`hmacsvc` is meant to have no dependency beyond `core`. It already has
`artio-keyring/core`; this adds the KMS client, with Kerberos. That code runs
once, before the socket is open, and reads answers from a verified TLS peer, as
the Vault client in `core` does now. **This is the choice to look at in review.**
The other way is a separate opener that hands `hmacsvc` the key over a pipe: a
smaller `hmacsvc`, and a second process that has held `k_index`.
