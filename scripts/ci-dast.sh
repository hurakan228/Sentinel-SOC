#!/usr/bin/env bash
set -euo pipefail
# Linux GitHub-hosted runner only, never the operational Compose project.
if [[ "${GITHUB_ACTIONS:-}" != true || "$(uname -s)" != Linux ]]; then
  echo 'This script is intended for the disposable Linux GitHub Actions runner.' >&2
  exit 1
fi
cd "$(dirname "$0")/.."
project="sentinel-ci-dast-$(python -c 'import secrets;print(secrets.token_hex(6))')"
export SOC_DAST_PASSWORD="$(python -c 'import secrets;print(secrets.token_hex(32))')"
export SOC_DAST_MFA_KEY="$(python -c 'import secrets,base64;print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())')"
compose=(docker compose -p "$project" -f compose.dast.yml)
work="$(mktemp -d)"
trap '"${compose[@]}" down -v --remove-orphans; rm -rf "$work"' EXIT
mkdir -p zap-reports
# Only synthetic scan reports in this directory; ZAP runs with a different UID.
chmod 777 zap-reports
"${compose[@]}" up -d --build
ready=0
for i in {1..60}; do
  if "${compose[@]}" cp gateway:/data/caddy/pki/authorities/local/root.crt "$work/root.crt" >/dev/null 2>&1 && 
     curl --silent --fail --max-time 5 --cacert "$work/root.crt" https://localhost:8443/api/health > "$work/health.json" &&
     python -c 'import json,sys; x=json.load(open(sys.argv[1])); assert x=={"api":"healthy","database":"connected"}' "$work/health.json"; then
    ready=1; break
  fi
  sleep 2
done
[[ "$ready" == 1 ]] || { echo 'HTTPS readiness failed'; exit 1; }
# Ensure frontend and OpenAPI exist before scanning. No curl -k.
curl --silent --fail --cacert "$work/root.crt" https://localhost:8443/ > "$work/index.html"
curl --silent --fail --cacert "$work/root.crt" https://localhost:8443/openapi.json > "$work/openapi.json"
python -c 'import json,sys; assert json.load(open(sys.argv[1]))["paths"]' "$work/openapi.json"
image=ghcr.io/zaproxy/zaproxy:stable
docker pull "$image"
run_scan() {
  local name="$1"; shift
  local rc=0
  docker run --rm --network host -v "$PWD/zap-reports:/zap/wrk:rw" "$image" "$@" -r "$name.html" -J "$name.json" > "zap-reports/$name.log" 2>&1 || rc=$?
  echo "$name exit code: $rc"
  # 1/2 are finding statuses; fail on tool errors and evaluate severity from JSON.
  [[ "$rc" == 0 || "$rc" == 1 || "$rc" == 2 ]] && [[ -s "zap-reports/$name.json" ]]
}
failed=0
run_scan frontend zap-baseline.py -t https://localhost:8443/ -m 1 -T 5 -j || failed=1
run_scan api zap-api-scan.py -t https://localhost:8443/openapi.json -f openapi -S -T 5 || failed=1
python scripts/zap-gate.py zap-reports/frontend.json zap-reports/api.json || failed=1
exit "$failed"
