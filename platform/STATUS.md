# Platform module status on import

Recorded 2026-08-12, when the five ingestion tools were brought into this
repository from `~/Desktop/xogtatech-platform` (which was not under version
control, so there is no history behind them).

This file exists so the state they arrived in is not mistaken for the state
this repository put them in.

## As imported

| Module | Builds | Tests | Note |
|---|---|---|---|
| copyparq | yes | **pass** | 5 packages |
| pullparq | yes | **pass** | 3 packages |
| pushparq | yes | **pass** | 3 packages |
| parq | yes | **pass** | 4 packages |
| cloudcopy | **no** → fixed | **failing** | had never been compiled |

Run `make platform-build`, `make platform-test`, `make licence-boundary`.

## cloudcopy

It had never been compiled. Its `go.sum` was not a checksum file at all — it was
a note reading *"Run the following on a machine with Go 1.22+ installed: go mod
tidy"*. The original README called this out as the "honest write-blind seam
list", so none of it is a surprise.

**Fixed on import**, to get the production code building:

- Generated the real `go.sum` (`go mod tidy`).
- `config.Config.AzCopyBin` → `BackendBin` at three call sites. The field was
  renamed when multi-backend support landed and these were missed.
- Two `fmt` format strings with three verbs and two arguments —
  `internal/transfer/manifest.go` (the manifest's `Destination`) and
  `internal/transfer/runner.go` (the dry-run line). Both are real bugs that
  would have produced `%!s(MISSING)` in a manifest and a log line. The missing
  argument was inferred as the destination path, matching how `BuildDestURL`
  composes provider/bucket/path elsewhere — **worth confirming against intent.**

Production code now builds and `go vet`s clean.

**Still failing, and deliberately left:**

- `internal/provider` — test references `provider.AuthS3CompatAccessKey`, which
  does not exist. Build failure in the test package only.
- `internal/integration` — unused import.
- `internal/backend/azcopy`, `internal/backend/rclone`, `internal/logging`,
  `internal/transfer` — assorted assertion failures.

These need someone who knows what the code was meant to do. Guessing at test
intent produces tests that pass without proving anything, which is worse than a
red build. Fixing them is its own task, not a side effect of moving files.

## A finding the co-location produced immediately

`pushparq` was pinned to `golang.org/x/text v0.36.0`. Security audit finding 1
raised every vault module to **v0.39.0** for **GO-2026-5970**, an infinite loop
on invalid input. The platform tools were never in that sweep, because they were
in a different repository that nobody scanned alongside the vault.

Raised to v0.39.0; builds and tests still pass. Every module in the repository
is now on the same version.

This is the argument for co-location in one line: the two products had different
security postures and nothing was positioned to notice. Worth running
`govulncheck` across `platform/` properly — it is not installed on this machine,
so the version was matched by inspection rather than by a reachability scan, and
inspection is the weaker check.

## What was not imported

- **raaga** (189 MB) and **etl-engine** (787 MB) — separate products, almost
  entirely `node_modules`, `.venv` and a Spark warehouse. They consume
  manifests and lineage over interfaces; they do not need to share commits.
- **gomainframe** — consumed as a published module,
  `github.com/XogtaTech/gomainframe v0.1.1`. It should stay external; vendoring
  a published dependency would fork it.
