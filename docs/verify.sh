#!/usr/bin/env bash
# Smoke test for the central-api, run locally after `dotnet run` on
# central-api (see README "Building and running"). Does not exercise the
# agent itself (that requires actually triggering process/config/network
# events on a real host) - this just proves the API + DB + dashboard wiring
# works, using curl to simulate what the agent would send.

set -euo pipefail

API=http://localhost:8082
SECRET="${AGENT_SHARED_SECRET:-dev-agent-shared-secret-change-me}"

pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; exit 1; }

echo "== 1. Health check =="
code=$(curl -s -o /dev/null -w "%{http_code}" "$API/healthz")
[ "$code" = "200" ] && pass "GET /healthz -> 200" || fail "GET /healthz -> $code"

echo "== 2. Alert submission without the shared secret should be rejected =="
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API/api/alerts" \
  -H "Content-Type: application/json" \
  -d '{"hostId":"test-host","occurredAt":"2026-01-01T00:00:00Z","alertType":"PROCESS_START","severity":"High","details":"no secret test"}')
[ "$code" = "403" ] && pass "POST without X-Agent-Secret -> 403" || fail "POST without secret -> $code"

echo "== 3. Alert submission with the shared secret should succeed =="
code=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$API/api/alerts" \
  -H "Content-Type: application/json" -H "X-Agent-Secret: $SECRET" \
  -d '{"hostId":"verify-smoke-host","occurredAt":"2026-01-01T00:00:00Z","alertType":"PROCESS_START","severity":"High","details":"verify.sh smoke test alert","processName":"nc.exe"}')
[ "$code" = "201" ] && pass "POST with valid secret -> 201" || fail "POST with secret -> $code"

echo "== 4. The alert should show up via GET =="
found=$(curl -s "$API/api/alerts?hostId=verify-smoke-host" | grep -c "verify.sh smoke test alert" || true)
[ "$found" -ge "1" ] && pass "Submitted alert appears in GET /api/alerts" || fail "Alert not found in listing"

echo "== 5. Dashboard static file is served =="
code=$(curl -s -o /dev/null -w "%{http_code}" "$API/index.html")
[ "$code" = "200" ] && pass "GET /index.html -> 200" || fail "GET /index.html -> $code"

echo
echo "All checks passed. Open $API/ in a browser to see the dashboard."
