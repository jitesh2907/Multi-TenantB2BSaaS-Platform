#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:3001}"
TS="$(date +%s)"

echo "1. Register Tenant 1 & Tenant 2..."
R1=$(curl -sS -X POST "$BASE_URL/auth/register" -H "Content-Type: application/json" \
  -d "{\"email\":\"t1-$TS@p3.test\",\"password\":\"Password#2026\",\"full_name\":\"T1\",\"tenant_name\":\"T1 Org\",\"tenant_slug\":\"t1-$TS\"}")
TOK1=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$R1")

R2=$(curl -sS -X POST "$BASE_URL/auth/register" -H "Content-Type: application/json" \
  -d "{\"email\":\"t2-$TS@p3.test\",\"password\":\"Password#2026\",\"full_name\":\"T2\",\"tenant_name\":\"T2 Org\",\"tenant_slug\":\"t2-$TS\"}")
TOK2=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$R2")

echo "2. Create read-only API key (projects:read)..."
KEY_RES=$(curl -sS -X POST "$BASE_URL/api-keys" -H "Content-Type: application/json" -H "Authorization: Bearer $TOK1" \
  -d '{"name":"RO Key","scopes":["projects:read"]}')
KEY_ID=$(node -e "console.log(JSON.parse(process.argv[1]).api_key.id)" "$KEY_RES")
KEY_SECRET=$(node -e "console.log(JSON.parse(process.argv[1]).plaintext_key)" "$KEY_RES")

echo "3. Verify GET /projects=200 and POST /projects=403 with read-only key..."
S_GET=$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $KEY_SECRET" "$BASE_URL/projects")
S_POST=$(curl -sS -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -H "Authorization: Bearer $KEY_SECRET" -d '{"name":"Nope"}' "$BASE_URL/projects")
echo "   GET=$S_GET POST=$S_POST"
test "$S_GET" = "200" && test "$S_POST" = "403"

echo "4. Revoke key and replay GET /projects (expect 401)..."
curl -sS -X DELETE -H "Authorization: Bearer $TOK1" "$BASE_URL/api-keys/$KEY_ID" > /dev/null
S_REVOKED=$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $KEY_SECRET" "$BASE_URL/projects")
echo "   After revoke GET=$S_REVOKED"
test "$S_REVOKED" = "401"

echo "5. Fire 70-request burst on Tenant 1 (Free=60 req/min); requests 61..70 must return 429..."
OK_COUNT=0
THROTTLED_COUNT=0
for i in $(seq 1 68); do
  CODE=$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOK1" "$BASE_URL/projects")
  if [ "$CODE" = "200" ]; then OK_COUNT=$((OK_COUNT+1)); fi
  if [ "$CODE" = "429" ]; then THROTTLED_COUNT=$((THROTTLED_COUNT+1)); fi
done
echo "   Tenant 1 burst -> 200s=$OK_COUNT, 429s=$THROTTLED_COUNT"
test "$THROTTLED_COUNT" -ge 1

echo "6. Verify Tenant 2 remains unaffected (200) and check GET /usage..."
S_T2=$(curl -sS -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOK2" "$BASE_URL/projects")
echo "   Tenant 2 GET /projects=$S_T2"
test "$S_T2" = "200"

USAGE_T2=$(curl -sS -H "Authorization: Bearer $TOK2" "$BASE_URL/usage?range=24h")
echo "   Tenant 2 usage: $USAGE_T2"

echo "PASS: Phase 3 curl verification complete."
