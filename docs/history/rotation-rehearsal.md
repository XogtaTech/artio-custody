# `k_index` rotation: rehearsal and CLI walk

> Moved from README.md on 2026-12-12. This is a historical record: it is not
> maintained and may not describe the current code.

## The rotation rehearsal

`rotate.sh` runs section 10.1 end to end against the live stack. The
verification gate is the interesting line:

```
v1 pan_index:    count=150 sum=11325 distinct_tokens=150
v2 pan_index_v2: count=150 sum=11325 distinct_tokens=150
```

100 of those rows were rebuilt by the crypto pass from the vault. The other 50
were assigned *while the pass was running* and exist in v2 only because
dual-write caught them — which is exactly what step A2 is for. After the swap
the stack restarts under k2 alone and all 100 seeded cards resolve to their
original tokens.

## The CLI walk

From the README's invariant-coverage table, row "Rotation preserves every
mapping":

> `rotatesvc.TestRotationPreservesEveryMapping` and `TestUniqueViolationHaltsTheBuild`. Also walked end to end on the CLI: 300 cards through the live stack, full A1→B5 runbook, then the services restarted under k2 alone — 300/300 tokens identical

## Rotating k_index (README section as it stood)

Section 10.1's runbook, one subcommand per step. Phase A runs online with the
system live; only Phase B needs the window.

```sh
export ROTATE_DSN=...
W=$(rotate watermark -partitions 64)                       # A1
# A2: dual-write, so Phase A runs against a live system
#   hmacsvc  -dual-write-versions 2
#   tokenize -dual-write-table pan_index_v2 -dual-write-key-version 2
rotate build   -watermark $W -k2-version 2 -shard-dir ...  # A3-A5, online
rotate verify  -k2-version 2 -sample 1000                  # B3, the gate
rotate swap    -k2-version 2 -shard-dir ...                # B4
rotate smoke   -k2-version 2                               # B5
# soak, then:
rotate drop-v1 -k2-version 2                               # C4
```

`swap` re-runs the verification gate immediately before acting, promotes the
shard pointer first (an atomic swap of which files are mmap'd, no database
lock), and rolls the pointer back automatically if the rename cannot get its
lock. `rollback` reverses a completed swap for a failed smoke test.

**This is the one component that holds both `k_index` and the DEK.** Section 10
is explicit that the recompute needs them simultaneously — "exactly the
combination the capability split in section 4 exists to prevent". It is a
separate module and a separate short-lived binary so that the exception is
visible in the dependency graph rather than hidden in a service. Run it on the
crypto node, and do not leave it running.

Two details that only show up in production and are handled here:

- **The identity sequence.** The v2 table is loaded with explicit `token_id`s,
  so its sequence is still at 1. Left alone, the first assignment after the swap
  collides with an existing row and keeps colliding. The fixup is inside the
  swap transaction.
- **The rename lock.** `ACCESS EXCLUSIVE` queues ahead of new readers, so one
  long-running query stacks everything behind it. The swap retries with a short
  `lock_timeout` rather than waiting, and aborts after five minutes.
