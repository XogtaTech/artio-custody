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
- findings that require root on a host holding key material. The design accepts
  this as residual risk 1 (section 12 of
  [`tokenization-design.md`](tokenization-design.md)).

## Audits

The audits so far are internal: [`docs/security-audit.md`](docs/security-audit.md)
and [`docs/pentest.md`](docs/pentest.md). Neither is a third-party assessment.

General enquiries: contact@xogtatech.com.
