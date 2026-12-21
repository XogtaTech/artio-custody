# shellcheck shell=bash disable=SC2034
# Sourced by the testenv scripts after .testenv/approle.env; not run on its own.
#
# Credentials reach the services as files, never as flags or variables: each
# service has its own credential volume, mounted read-only at /run/secrets, so
# no container holds another service's secret_id and the edge gateway, which
# mounts none of them, holds none at all. The services refuse an inline
# credential, or an inline DSN carrying a password, by default (only
# -allow-env-secrets would accept one, and nothing here passes it), so a
# credential that slipped back into a flag or a variable is a startup error.
#
#   volume                 files                 mounted by
#   tok-cred-hmac          secret-id             tok-hmac, tok-b-hmac
#   tok-cred-vaultsvc      secret-id dsn         tok-vaultsvc
#   tok-cred-tokenize      credential dsn        tok-tokenize
#   tok-cred-rotate        secret-id dsn         the rotate runs
#   tok-b-cred-vaultsvc    secret-id dsn         tok-b-vaultsvc (DSN: the standby)
#   tok-b-cred-tokenize    credential dsn        tok-b-tokenize (DSN: the standby)
#   tok-cred-export        credential            the fileexport run (filepath.sh)

CRED_VOLUMES="tok-cred-hmac tok-cred-vaultsvc tok-cred-tokenize tok-cred-rotate tok-b-cred-vaultsvc tok-b-cred-tokenize tok-cred-export"

# The tokenize service's credential towards the vault service; it must match
# the principal in vault-principals.json.
TOKENIZE_STORE_CRED='tokenize-service-store-credential-01'

DSN_PRIMARY="postgres://postgres:${PG_PASS}@tok-pg:5432/tokenization"
DSN_STANDBY="postgres://postgres:${PG_PASS}@tok-pg-standby:5432/tokenization"

# The export credential the file-path rehearsal presents to the vault service;
# it must match the principal in vault-principals.json.
EXPORT_CRED='vault-export-credential-00000001'

# put_secret VOLUME NAME — write stdin to NAME in VOLUME, mode 0400, owned by
# the non-root uid the scratch images run as. The value travels on stdin, so it
# is never on a command line (printf is a shell builtin).
put_secret() {
  docker volume create "$1" >/dev/null
  docker run --rm -i -v "$1":/s alpine sh -c \
    'umask 077 && cat > "/s/$1" && chown 65532:65532 /s "/s/$1" && chmod 0700 /s && chmod 0400 "/s/$1"' \
    put_secret "$2" >/dev/null
}

# site_secrets — (re)write the primary site's credential volumes.
site_secrets() {
  printf '%s' "$HMAC_SID"            | put_secret tok-cred-hmac     secret-id
  printf '%s' "$VAULT_SID"           | put_secret tok-cred-vaultsvc secret-id
  printf '%s' "$DSN_PRIMARY"         | put_secret tok-cred-vaultsvc dsn
  printf '%s' "$TOKENIZE_STORE_CRED" | put_secret tok-cred-tokenize credential
  printf '%s' "$DSN_PRIMARY"         | put_secret tok-cred-tokenize dsn
  printf '%s' "$ROTATE_SID"          | put_secret tok-cred-rotate   secret-id
  printf '%s' "$DSN_PRIMARY"         | put_secret tok-cred-rotate   dsn
}

# site_b_secrets — the DR site's volumes, pointing at the standby.
site_b_secrets() {
  printf '%s' "$VAULT_SID"           | put_secret tok-b-cred-vaultsvc secret-id
  printf '%s' "$DSN_STANDBY"         | put_secret tok-b-cred-vaultsvc dsn
  printf '%s' "$TOKENIZE_STORE_CRED" | put_secret tok-b-cred-tokenize credential
  printf '%s' "$DSN_STANDBY"         | put_secret tok-b-cred-tokenize dsn
}

# The flags each service is started with; the files are in its own volume.
HMAC_SECRETS=(-vault-secret-id-file /run/secrets/secret-id)
VAULTSVC_SECRETS=(-vault-secret-id-file /run/secrets/secret-id -dsn-file /run/secrets/dsn)
TOKENIZE_SECRETS=(-vault-credential-file /run/secrets/credential -dsn-file /run/secrets/dsn)
# rotate takes them from the environment, so every phase gets them whatever
# its other flags.
ROTATE_SECRETS=(-e VAULT_SECRET_ID_FILE=/run/secrets/secret-id -e ROTATE_DSN_FILE=/run/secrets/dsn)

# The TLS layout every script that starts a service needs (tls.sh).
# shellcheck source=deploy/testenv/tls.sh
. ./deploy/testenv/tls.sh
