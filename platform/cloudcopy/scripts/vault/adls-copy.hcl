# adls-copy.hcl — Vault policy for adls-copy AppRole
#
# Apply with:
#   vault policy write adls-copy scripts/vault/adls-copy.hcl
#
# Then create the AppRole:
#   vault auth enable approle
#   vault write auth/approle/role/adls-copy \
#     token_policies="adls-copy" \
#     token_ttl=1h \
#     token_max_ttl=4h \
#     secret_id_ttl=0          # non-expiring secret_id
#
# Fetch credentials:
#   vault read  auth/approle/role/adls-copy/role-id
#   vault write auth/approle/role/adls-copy/secret-id

# ── KV v2: read ADLS credentials ─────────────────────────────────────────────
# Adjust the path prefix to match your secret structure.
# Pattern: secret/data/adls/<storage-account>
path "secret/data/adls/*" {
  capabilities = ["read"]
}

# ── KV v2: list available secrets (optional — for auditing) ──────────────────
path "secret/metadata/adls/*" {
  capabilities = ["list"]
}

# ── Token self-revocation — required for RevokeToken() ───────────────────────
path "auth/token/revoke-self" {
  capabilities = ["update"]
}

# ── Token lookup — required for token renewal (optional) ─────────────────────
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
