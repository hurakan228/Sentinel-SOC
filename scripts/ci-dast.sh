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
work="$(mktemp -d)"
export SOC_DAST_CADDYFILE="$work/Caddyfile"
compose=(docker compose -p "$project" -f compose.dast.yml)
cleanup() {
  local rc=$?
  trap - EXIT
  "${compose[@]}" logs --no-color --tail 200 gateway waf origin > zap-reports/gateway.log 2>&1 || true
  "${compose[@]}" down -v --remove-orphans || true
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT
mkdir -p zap-reports
chmod 777 zap-reports
# Retain the real gateway security configuration, changing only its CI hostname.
python - <<'PYTHON'
from pathlib import Path
import os
source = Path("frontend/EdgeCaddyfile").read_text()
old = "https://localhost:8443 {"
if source.count(old) != 1 or source.count("    admin off\n") != 1:
    raise SystemExit("Unexpected gateway site address; review CI configuration")
Path(os.environ["SOC_DAST_CADDYFILE"]).write_text(
    source.replace(old, "https://gateway.sentinel.test:8443 {").replace(
        "    admin off\n", "    admin off\n    default_sni gateway.sentinel.test\n    debug\n", 1
    ), encoding="utf-8"
)
PYTHON
chmod 644 "$SOC_DAST_CADDYFILE"
image=ghcr.io/zaproxy/zaproxy:stable
docker pull "$image"
"${compose[@]}" up -d --build
network="${project}_edge"
target="https://gateway.sentinel.test:8443"
ready=0
for i in {1..60}; do
  if "${compose[@]}" cp gateway:/data/caddy/pki/authorities/local/root.crt "$work/root.crt" >/dev/null 2>&1 && [[ -s "$work/root.crt" ]]; then
    ready=1; break
  fi
  sleep 2
done
if [[ "$ready" != 1 ]]; then
  "${compose[@]}" logs --tail 50 gateway backend > zap-reports/readiness.log 2>&1
  cat zap-reports/readiness.log
  echo 'Local CA unavailable' >&2; exit 1
fi
chmod 644 "$work/root.crt"
# Use the very same scanner image and network for preflight. Validate the CA
# and hostname with Python TLS, without disabling certificate checks.
if ! docker run --rm -i --network "$network" \
  -v "$work/root.crt:/tmp/sentinel-ci-root.crt:ro" \
  --entrypoint python3 "$image" - > zap-reports/preflight.log 2>&1 <<'PYTHON'
import json, socket, ssl, time, urllib.request, urllib.error, urllib.parse
ctx = ssl.create_default_context(cafile="/tmp/sentinel-ci-root.crt")
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
)
base = "https://gateway.sentinel.test:8443"
def get(path):
    with opener.open(base + path, timeout=5) as response:
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        return response.read()
for attempt in range(60):
    try:
        if json.loads(get("/api/health")) != {"api": "healthy", "database": "connected"}:
            raise RuntimeError("API or database not ready")
        if b"<html" not in get("/").lower():
            raise RuntimeError("Frontend HTML missing")
        if not json.loads(get("/openapi.json"))["paths"]:
            raise RuntimeError("OpenAPI paths missing")
        # A known SQL injection test string must be rejected by the real WAF.
        probe = "/api/health?" + urllib.parse.urlencode({"q": "1' OR '1'='1"})
        try:
            get(probe)
        except urllib.error.HTTPError as exc:
            if exc.code != 403:
                raise RuntimeError(f"Expected WAF 403, got {exc.code}") from exc
        else:
            raise RuntimeError("WAF did not block the test request")
        print("PASS: WAF rejected SQL injection probe (403)")
        # Verify fallback certificate selection for a client that omits SNI.
        # Chain verification remains required; verify expected DNS SAN manually.
        fallback = ssl.create_default_context(cafile="/tmp/sentinel-ci-root.crt")
        fallback.check_hostname = False
        with socket.create_connection(("gateway.sentinel.test", 8443), timeout=5) as tcp:
            with fallback.wrap_socket(tcp, server_hostname=None) as tls:
                if ("DNS", "gateway.sentinel.test") not in tls.getpeercert().get("subjectAltName", ()):
                    raise RuntimeError("Unexpected certificate SAN without SNI")
        print("PASS: TLS with and without SNI, API health, frontend and OpenAPI")
        break
    except Exception as exc:
        print(f"Preflight attempt {attempt + 1}: {exc}", flush=True)
        time.sleep(2)
else:
    raise SystemExit("Scanner-network HTTPS preflight failed")
PYTHON
then
  cat zap-reports/preflight.log
  "${compose[@]}" logs --tail 50 gateway backend > zap-reports/readiness.log 2>&1
  exit 1
fi
cat zap-reports/preflight.log
run_scan() {
  local name="$1"; shift
  local rc=0
  docker run --rm --network "$network" -v "$PWD/zap-reports:/zap/wrk:rw" "$image" "$@" -r "$name.html" -J "$name.json" > "zap-reports/$name.log" 2>&1 || rc=$?
  echo "$name exit code: $rc"
  # 1/2 are finding statuses; fail on tool errors and evaluate severity from JSON.
  if [[ "$rc" != 0 && "$rc" != 1 && "$rc" != 2 ]] || [[ ! -s "zap-reports/$name.json" ]]; then
    tail -n 80 "zap-reports/$name.log"
    return 1
  fi
}
failed=0
run_scan frontend zap-baseline.py -t "$target/" -m 1 -T 5 -j || failed=1
run_scan api zap-api-scan.py -t "$target/openapi.json" -f openapi -S -T 5 || failed=1
python scripts/zap-gate.py zap-reports/frontend.json zap-reports/api.json || failed=1
exit "$failed"
