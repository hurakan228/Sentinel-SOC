#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
project="sentinel-ci-it-$(python -c 'import secrets;print(secrets.token_hex(6))')"
export SOC_IT_PASSWORD="$(python -c 'import secrets;print(secrets.token_hex(32))')"
export SOC_IT_MFA_KEY="$(python -c 'import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())')"
trap 'docker compose -p "$project" -f compose.integration.yml down -v --remove-orphans' EXIT
docker compose -p "$project" -f compose.integration.yml up --build --abort-on-container-exit --exit-code-from integration 2>&1 | tee integration-tests.log
