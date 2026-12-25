#!/usr/bin/env bash
# Tear down the test environment. Safe to run when nothing is up.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

docker rm -fv tok-vault tok-pg tok-pg-standby tok-hmac tok-vaultsvc tok-tokenize tok-gateway tok-b-hmac tok-b-vaultsvc tok-b-tokenize tok-b-gateway >/dev/null 2>&1
for n in tok-edge tok-app tok-data tok-secrets; do docker network rm "$n" >/dev/null 2>&1; done
for v in tok-standby tok-run tok-shards tok-conf tok-b-run tok-b-shards \
         tok-cred-hmac tok-cred-vaultsvc tok-cred-tokenize tok-cred-rotate \
         tok-b-cred-vaultsvc tok-b-cred-tokenize tok-cred-export tok-gomod tok-tls tok-ca tok-client-gateway tok-client-batch; do docker volume rm "$v" >/dev/null 2>&1; done
rm -rf .testenv
echo "test environment removed"
