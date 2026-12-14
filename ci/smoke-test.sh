#!/usr/bin/env bash
# End-to-end smoke test for the MCP server (headless mode):
#   OAuth discovery -> dynamic client registration -> authorize (auto-approve,
#   PKCE S256) -> token exchange -> initialize -> tools/call (write_file) ->
#   verify the file landed inside the shared folder.
set -euo pipefail

BASE="http://127.0.0.1:18765"
WORKDIR="$(mktemp -d)"
mkdir -p "$WORKDIR/shared"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

./target/release/gemini-windows-bridge --headless "$WORKDIR/shared" 18765 &
SERVER_PID=$!

echo "== waiting for server =="
for _ in $(seq 1 30); do
  if curl -sf "$BASE/.well-known/oauth-authorization-server" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -sf "$BASE/.well-known/oauth-authorization-server" | tee "$WORKDIR/discovery.json"
echo

echo "== unauthenticated /mcp must be 401 =="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/mcp" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
test "$CODE" = "401"

echo "== dynamic client registration =="
REG=$(curl -sf -X POST "$BASE/oauth/register" \
  -H 'Content-Type: application/json' \
  -d '{"redirect_uris":["http://127.0.0.1:45999/callback"],"client_name":"ci-smoke"}')
CLIENT_ID=$(echo "$REG" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')
CLIENT_SECRET=$(echo "$REG" | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_secret"])')

echo "== PKCE + authorize =="
VERIFIER="ci-verifier-0123456789abcdef0123456789abcdef"
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
LOCATION=$(curl -s -o /dev/null -w '%{redirect_url}' \
  "$BASE/oauth/authorize?response_type=code&client_id=$CLIENT_ID&redirect_uri=http%3A%2F%2F127.0.0.1%3A45999%2Fcallback&state=xyz&code_challenge=$CHALLENGE&code_challenge_method=S256")
CODE=$(echo "$LOCATION" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
test -n "$CODE"

echo "== token exchange =="
TOK=$(curl -sf -X POST "$BASE/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=$CODE" \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode "client_secret=$CLIENT_SECRET" \
  --data-urlencode "redirect_uri=http://127.0.0.1:45999/callback" \
  --data-urlencode "code_verifier=$VERIFIER")
ACCESS=$(echo "$TOK" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "== initialize =="
curl -sf -X POST "$BASE/mcp" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}' \
  | tee /dev/stderr | grep -q 'gemini-windows-bridge'
echo

echo "== tools/call write_file =="
curl -sf -X POST "$BASE/mcp" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"hello.txt","content":"hi from ci"}}}' \
  | tee /dev/stderr | grep -q 'isError": *false\|"isError":false'
echo
test "$(cat "$WORKDIR/shared/hello.txt")" = "hi from ci"

echo "== path escape must be rejected =="
curl -sf -X POST "$BASE/mcp" \
  -H "Authorization: Bearer $ACCESS" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"../escape.txt","content":"nope"}}}' \
  | grep -q '"isError":true'
test ! -e "$WORKDIR/escape.txt"

echo "SMOKE TEST PASSED"
