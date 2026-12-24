# shellcheck shell=bash disable=SC2034
# Sourced by the testenv scripts; not run on its own.
#
# Every link between the services is https with the chain and the host name
# verified, as in a deployment: Artio refuses plain http on its own links
# (Vault, the vault service, the tokenize service, the gateway's upstreams)
# except to a loopback address under -allow-loopback-http, and these links
# cross container networks. up.sh makes an estate CA and one certificate per
# service host name with core/cmd/testcerts. The listeners (Vault, vaultsvc,
# tokenize) mount the tok-tls volume, certificates and keys, read-only at
# /etc/tok-tls; every container that only calls one (hmacsvc, the gateway,
# rotate, the file parsers) mounts tok-ca, which holds the CA certificate and
# nothing else, at /etc/tok-ca. The material is made fresh by every up.sh,
# exists only in those volumes, and down.sh removes them.
#
# The tokenize service listens beyond loopback, so it requires a client
# certificate (-client-ca). Each kind of caller mounts its own, client.pem and
# client.key, read-only at /etc/tok-client: the gateways tok-client-gateway,
# and whatever calls the batch endpoint (filetokenize, or a forwarder in front
# of it) tok-client-batch.
#
# Vault listens with its tok-vault certificate on :8200 (vault.hcl), and in
# dev mode on 127.0.0.1:8210 inside its own container, which is where the
# scripts' `vault` CLI calls go: a loopback link inside one container, never
# one an Artio service makes.

TLS_HOSTS="tok-vault tok-vaultsvc tok-tokenize tok-b-vaultsvc tok-b-tokenize"
TLS_DIR=/etc/tok-tls
TLS_MOUNT=(-v tok-tls:/etc/tok-tls:ro -v tok-ca:/etc/tok-ca:ro)
CA_MOUNT=(-v tok-ca:/etc/tok-ca:ro)
TLS_CA=/etc/tok-ca/ca.pem
CLIENT_NAMES="tok-client-gateway tok-client-batch"
GATEWAY_CLIENT_MOUNT=(-v tok-client-gateway:/etc/tok-client:ro)
GATEWAY_CLIENT_CERT=(-upstream-client-cert /etc/tok-client/client.pem -upstream-client-key /etc/tok-client/client.key)
BATCH_CLIENT_MOUNT=(-v tok-client-batch:/etc/tok-client:ro)
BATCH_CLIENT_CERT=(-client-cert /etc/tok-client/client.pem -client-key /etc/tok-client/client.key)

# The Vault link, for hmacsvc, vaultsvc and rotate.
VAULT_LINK=(-vault-addr https://tok-vault:8200 -vault-ca-cert "$TLS_CA")

# The address the vault CLI uses inside the tok-vault container.
VAULT_CLI_ADDR=http://127.0.0.1:8210

# A service listens with -tls-cert "$TLS_DIR/<host>.pem" -tls-key "$TLS_DIR/<host>.key",
# spelt out at each call so every path stays one quoted word.

# tls_init makes the tok-tls volume: the CA, a certificate per host and
# Vault's listener configuration. Readable by every service's uid: it is
# throwaway material for this environment only.
tls_init() {
  docker volume create tok-tls >/dev/null
  docker volume create tok-ca >/dev/null
  docker volume create tok-gomod >/dev/null
  docker run --rm -v "$PWD":/src -w /src/core -v tok-gomod:/go/pkg/mod -v tok-tls:/tls -v tok-ca:/ca \
    golang:1.26-alpine sh -c "go run ./cmd/testcerts -dir /tls $TLS_HOSTS $CLIENT_NAMES && cat > /tls/vault.hcl <<'HCL'
listener \"tcp\" {
  address         = \"0.0.0.0:8200\"
  cluster_address = \"127.0.0.1:8211\"
  tls_cert_file   = \"/etc/tok-tls/tok-vault.pem\"
  tls_key_file    = \"/etc/tok-tls/tok-vault.key\"
  tls_min_version = \"tls13\"
}
HCL
chmod 755 /tls && chmod 644 /tls/* && cp /tls/ca.pem /ca/ca.pem && chmod 755 /ca && chmod 644 /ca/ca.pem"
  # Moved, not copied: the listeners mount tok-tls and need no caller's key.
  local c
  for c in $CLIENT_NAMES; do
    docker volume create "$c" >/dev/null
    docker run --rm -v tok-tls:/tls -v "$c":/c alpine sh -c \
      "mv /tls/$c.pem /c/client.pem && mv /tls/$c.key /c/client.key && chmod 755 /c && chmod 644 /c/*"
  done
}
