# Changelog

Earlier releases are described on the GitHub releases page.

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
