#!/usr/bin/env bash
# Smoke test for a deployed nectere server: it wakes and answers, serves its pages with their
# security headers, answers the hosted web app's CORS preflight, and (with a token) signs in and
# writes and reads back through its database.
#
#   tools/smoke.sh https://nectere-playground.fly.dev [https://nectere-web.web.app]
#   SMOKE_TOKEN=<an API key of a test account> tools/smoke.sh ...
set -euo pipefail
base=${1:?server URL}
web=${2:-}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# A stopped machine starts on the first request: allow it a minute.
for i in $(seq 1 30); do curl -fsS "$base/readyz" >/dev/null 2>&1 && break; sleep 2; done
[ "$(curl -fsS "$base/readyz")" = '{"status":"ready"}' ] || fail "/readyz"
ok "wakes and answers /readyz"

headers=$(curl -fsS -D - -o /dev/null "$base/")
grep -qi "^content-security-policy: .*script-src 'self' 'wasm-unsafe-eval'" <<<"$headers" || fail "web app CSP"
grep -qi "^x-frame-options: DENY" <<<"$headers" || fail "web app X-Frame-Options"
ok "web app is served with its CSP"

curl -fsS -o /dev/null "$base/crypto/nectere_crypto_wasm_bg.wasm" || fail "crypto wasm"
curl -fsS -o /dev/null "$base/device.js" || fail "/device.js"
headers=$(curl -fsS -D - -o /dev/null "$base/device?code=ABCDEFGH")
grep -qi "^content-security-policy: default-src 'none'; script-src 'self'" <<<"$headers" || fail "/device CSP"
ok "/device page and its script"

if [ -n "$web" ]; then
  headers=$(curl -fsS -D - -o /dev/null -X OPTIONS "$base/v1/auth/whoami" \
    -H "Origin: $web" -H "Access-Control-Request-Method: GET" -H "Access-Control-Request-Headers: authorization")
  grep -qi "^access-control-allow-origin: $web" <<<"$headers" || fail "CORS for $web"
  ok "CORS preflight for $web"
fi

if [ -n "${SMOKE_TOKEN:-}" ]; then
  auth=(-H "Authorization: Bearer $SMOKE_TOKEN")
  curl -fsS "${auth[@]}" "$base/v1/auth/whoami" | grep -q '"userId"' || fail "whoami"
  stamp=$(date +%s)
  curl -fsS "${auth[@]}" -X PUT -H 'content-type: application/json' \
    -d "{\"nectereSmoke\": $stamp}" "$base/v1/orgs/settings" >/dev/null || fail "settings write"
  curl -fsS "${auth[@]}" "$base/v1/orgs/settings" | grep -q "\"nectereSmoke\":$stamp" || fail "settings read back"
  ok "signed in; a write was saved and read back"
else
  echo "skip: SMOKE_TOKEN not set (no signed-in checks)"
fi
