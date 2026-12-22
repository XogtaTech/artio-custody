# Security policy

## Reporting a vulnerability

Email **security@xogtatech.com**. Please do not open a public issue.

Include what you found, how to reproduce it, and the commit or image you
tested. **Do not include real cardholder data** — use test card numbers such as
`4111111111111111`.

We aim to acknowledge a report within 3 business days. There is no bug bounty.

## Scope

In scope:

- this repository's code: `core`, `hmacsvc`, `tokenizesvc`, `vaultsvc`,
  `gateway`, `rotatesvc` and `fileio`;
- the scripts under `deploy/` and the container images built from them.

Out of scope:

- third-party services the platform depends on, such as HashiCorp Vault and
  PostgreSQL themselves;
- the deliberate shortcuts of the development and test environment — Vault in
  dev mode, the `-dev-*` flags, plaintext between test containers;
- a credential read from an environment variable or a flag by a service run
  without `-require-secret-files` (or `ARTIO_REQUIRE_SECRET_FILES=1`): that form
  is accepted only for compatibility, warned about at startup, and documented
  as exposed ([deviations §24](docs/deviations.md));
- findings that require root on a host holding key material. The design accepts
  this as residual risk 1 (section 12 of
  [`tokenization-design.md`](tokenization-design.md)).

## Avro decoding

`fileio` decodes Avro feeds with `github.com/xogtatech/avro/v2` v2.32.0, the
XogtaTech fork of `github.com/hamba/avro/v2` under its own module path,
required in `fileio/go.mod` (no `replace`). The fork carries fixes for the three advisories against
hamba v2.31.0: GO-2026-5046 (CPU exhaustion when an array or map block count
is huge), GO-2026-5047 (integer overflow: MinInt64 counts, overflowing
cumulative counts, negative block sizes) and GO-2026-5048 (unbounded map
allocation). `govulncheck` (the `govulncheck` CI job, over every module)
reports none of them, and the job fails on any reachable vulnerability.

`fileio` also does not hand the library raw bytes.
[`github.com/xogtatech/avroguard`](https://github.com/xogtatech/avroguard),
our shared pre-validator (its README says which check answers which
advisory), parses the container header and every block itself, refusing a block over 64 MiB stored
or decompressed, more than 4,194,304 records in a block, any value over
`MaxCellBytes` (1 MiB), more than 4,194,304 items in one array or map (summed
across its blocks), nesting deeper than 128 levels and schema text nested
deeper than 512. It then walks every datum against the schema, so each count
the library will loop over has been checked (MinInt64 refused, sums bounded,
items present in the block's bytes, zero-width items capped at 1,048,576 per
block) before the library decodes it under a dedicated `avro.Config`, behind
the `recover` fileio already had. Crafted inputs for each advisory are in the
library's own tests and fuzzer; `fileio/fileio_test.go` checks them against
fileio's limits.

## Audits

The audits so far are internal: [`docs/security-audit.md`](docs/security-audit.md)
and [`docs/pentest.md`](docs/pentest.md). Neither is a third-party assessment.

General enquiries: contact@xogtatech.com.
