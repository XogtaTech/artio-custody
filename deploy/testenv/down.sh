#!/usr/bin/env bash
# Tear down the test environment. Safe to run when nothing is up.
set -uo pipefail
cd "$(dirname "$0")/../.."

docker rm -f tok-vault tok-pg tok-pg-standby tok-hmac tok-vaultsvc tok-tokenize tok-gateway >/dev/null 2>&1
for n in tok-edge tok-app tok-data tok-secrets; do docker network rm "$n" >/dev/null 2>&1; done
for v in tok-standby tok-run tok-shards tok-conf; do docker volume rm "$v" >/dev/null 2>&1; done
rm -rf .testenv
echo "test environment removed"
