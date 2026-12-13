# The DR drill

> Moved from README.md on 2026-12-12. This is a historical record: it is not
> maintained and may not describe the current code.

```sh
./deploy/testenv/up.sh && ./deploy/testenv/drdrill.sh
```

Two complete sites. Site B runs warm against the read-only standby — serving
detokenization but refusing to assign — then site A is stopped entirely, every
process and not just Postgres, and site B takes over.

Vault's own DR is out of scope: that is the Vault team's, and their contract is
that a DR-site service's endpoint resolves to the right keys. What this tests is
ours — that our processes at the DR site fetch their own keys, serve reads
throughout, and can **tokenize a NEW PAN and detokenize a token issued on the
lost site**.

Two things it surfaces, both in `docs/deviations.md` §17: the DR tokenize tier
needs a restart at promotion to rebuild its delta, and the promoted node has no
standby so the replication gate blocks writes until one exists.

## Everything, end to end

```sh
./deploy/testenv/runall.sh
```

Runs the Go suites, fault injection, then each container suite with a rebuild
between the destructive ones, finishing with failover to site B and failback to
site A. `failback.sh` uses `pg_rewind`, which needs `wal_log_hints` to have been
on before the failover — see `docs/deviations.md` §18, which is a cluster-build
decision rather than a DR-procedure one.
