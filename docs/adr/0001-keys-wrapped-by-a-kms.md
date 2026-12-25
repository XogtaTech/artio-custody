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

`-key-custody <KMS>` makes a process read its key wrapped, from a file, and have
the KMS open it once, at start. The default stays as it is.

It is Artio Keyring's design and Artio Keyring's code: module `artio-keyring/kms`
([its ADR 0003](https://github.com/xogtatech/artio-keyring/blob/main/docs/adr/0003-keks-are-wrapped-by-a-kms.md)).
A provider fetches a data key from the KMS and knows nothing else; the stored
form, the seal, its binding, the retries and the audit line are written once and
do not know which KMS it is. Module `keycustody` here is what is Custody's own:
files, flags and the tool.

| | `k_index` | DEK |
|---|---|---|
| File | `<dir>/k_index.<version>` | `<dir>/dek.<version>` |
| KMS key | `-kms-key-index` | `-kms-key-dek`, another one; the same is refused |
| Bound to | the vault, `k_index`, the version | the vault, `dek`, the version |
| Opened by | `hmacsvc`, `rotate` | `vaultsvc`, `rotate` |
| Checked at start against | the index, by `tokenize` | rows of each version, by `vaultsvc` |

**The binding** is the associated data of the AES-256-GCM seal: a file copied or
relabelled to another vault, key or version does not open. Which vault is
`custody_vault.vault_id`, a new table that a standby shares with its primary.
`vaultsvc` and `rotate` read it from the database. `hmacsvc` has no database, so
it is told with `-vault-id`; a wrong one opens nothing.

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
when asked. It opens a wrapped key now, with the service's own identity, reads the
same version from Vault's KV, and exits 0 only if they are one key.

**No fallback.** A process with `-key-custody` never reads Vault's KV or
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

1. `tok-schemagen -key-custody` applied to the database: two small tables.
2. `rotate prove -hmac-socket …` under the present custody, with `hmacsvc` running. It
   compares `k_index` with cards and records its check.
3. Create the two KMS keys and the identities below.
4. `tok-keys move -key k_index -version N`, and the same for `dek`, for every
   version in use. It reads Vault's KV, wraps, and writes the file. It prints no
   key and changes nothing in Vault.
5. Restart `hmacsvc` and `vaultsvc` with `-key-custody`. Same tokens, same rows.
6. `rotate smoke -k2-version N`.
7. Copy the wrapped files somewhere else as well. Without them the KMS opens
   nothing, and once the KV is empty they are the only form of the keys.
8. Run `tok-keys match` for every version of both keys in the KV. A soft-deleted
   version counts: undelete and move it, or destroy it knowingly. Every version
   that a row of `vault` records must be among those that match. Then delete the
   keys from Vault's KV with all their versions
   (`vault kv metadata delete secret/tokenization/dek`), and its snapshots that
   hold them. Until then they still are the keys.

Before step 8, going back is the old flags.

### Rotation

The commands do not change; a new version is a file instead of a KV version.

- **DEK:** `tok-keys new -key dek -version 2`, restart `vaultsvc` with
  `-dek-versions 1,2`, run `-rotate-dek`, restart with `2`, delete `dek.1` when
  no retained backup needs it.
- **k_index:** `tok-keys new -key k_index -version 2`, then the phases as they
  are. A `tokenize` started with the retired key after the swap is refused.
- **The KMS's own key:** old versions still open. `tok-keys rewrap` moves a file
  to the current one.

### Identities

| | index key | DEK's key |
|---|---|---|
| custodian, runs `tok-keys` | create | create |
| `hmacsvc` | open | none |
| `vaultsvc`, each site | none | open |
| `rotate`, for one rotation | open | open |

What each right is called in Vault Transit, Ranger KMS and AWS KMS, and where a
custodian can also open, is in Keyring's ADR.

## PCI DSS 4.0.1, requirements 3.6 and 3.7

What Custody does towards each, and what stays the entity's. An assessor decides
whether that meets a requirement.

| Requirement | With `-key-custody` | The entity's |
|---|---|---|
| 3.6.1 protect keys against disclosure and misuse | Keys at rest are ciphertext; in use, in locked memory of one process, out of dumps and swap | The hosts, and who may use the KMS keys |
| 3.6.1.1 (service providers) a description of the cryptographic architecture | This ADR: algorithms, key lengths, what each key is for, where it is | Keeping an inventory, with custodians and crypto-periods |
| 3.6.1.2 keys stored encrypted under a key-encrypting key at least as strong and stored separately, or in an HSM, or as components | A 256-bit data key seals each; the KMS's key encrypts that data key and is only in the KMS | Choosing a KMS key of 256 bits, and one kept in an HSM if that is the form relied on |
| 3.6.1.3 fewest custodians | `tok-keys` needs an identity that no service has; no key is shown to whoever runs it | Naming them |
| 3.6.1.4 fewest locations | One file for each version at each site that uses it. The old copies in Vault are step 8 | Deleting them |
| 3.7.1 strong keys | `tok-keys new`: 256 bits from the operating system's generator | |
| 3.7.2, 3.7.3 distribution and storage | Files travel wrapped; an owner-only mode is required | |
| 3.7.4 change at the end of a crypto-period | DEK online; `k_index` online with a short pause at the swap | Setting the period |
| 3.7.5 retire, replace, destroy | A version is retired when no row records it, which the services report | Destroying its file and the backups that need it |
| 3.7.6 split knowledge and dual control for manual operations on keys in the clear | There are none: `new` and `move` never show a key | Dual control over the KMS keys |
| 3.7.7 no substitution | The binding, the KMS key named by configuration, and the check against stored rows. A new version has no rows to be checked against, so whoever may create with the KMS key and write the directory could choose the next key | Keeping those two rights apart |
| 3.7.8 custodians acknowledge | | All of it |

## What it does not do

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
