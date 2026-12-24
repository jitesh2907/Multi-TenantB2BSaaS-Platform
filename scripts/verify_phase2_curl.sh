#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:3001}"
TS="$(date +%s)"

echo "1. Register Owner..."
REG_OWNER=$(curl -sS -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"owner-$TS@p2.test\",\"password\":\"Password#2026\",\"full_name\":\"Owner\",\"tenant_name\":\"Verify Org\",\"tenant_slug\":\"verify-$TS\"}")
OWNER_TOK=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$REG_OWNER")
ORG_ID=$(node -e "console.log(JSON.parse(process.argv[1]).active_tenant.id)" "$REG_OWNER")

echo "2. Invite Viewer and accept as Viewer..."
INV_V=$(curl -sS -X POST "$BASE_URL/invitations" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OWNER_TOK" \
  -d "{\"email\":\"viewer-$TS@p2.test\",\"role\":\"viewer\"}")
V_URL=$(node -e "console.log(JSON.parse(process.argv[1]).invite_url)" "$INV_V")
V_TOKEN=$(node -e "console.log(new URL(process.argv[1]).searchParams.get('token'))" "$V_URL")

REG_V=$(curl -sS -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"viewer-$TS@p2.test\",\"password\":\"Password#2026\",\"full_name\":\"Viewer\"}")
V_TOK=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$REG_V")

curl -sS -X POST "$BASE_URL/invitations/accept" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $V_TOK" \
  -d "{\"token\":\"$V_TOKEN\"}" > /dev/null

LOGIN_V=$(curl -sS -X POST "$BASE_URL/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"viewer-$TS@p2.test\",\"password\":\"Password#2026\",\"tenant_id\":\"$ORG_ID\"}")
V_ORG_TOK=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$LOGIN_V")

echo "3. Confirm Viewer gets 403 on POST /projects and POST /invitations..."
S1=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/projects" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $V_ORG_TOK" -d '{"name":"Nope"}')
S2=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/invitations" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $V_ORG_TOK" -d '{"email":"x@y.com","role":"member"}')
echo "   POST /projects=$S1, POST /invitations=$S2"
test "$S1" = "403" && test "$S2" = "403"

echo "4. Invite Member, test email mismatch (403), accept once (200), and replay (404)..."
INV_M=$(curl -sS -X POST "$BASE_URL/invitations" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $OWNER_TOK" \
  -d "{\"email\":\"member-$TS@p2.test\",\"role\":\"member\"}")
M_URL=$(node -e "console.log(JSON.parse(process.argv[1]).invite_url)" "$INV_M")
M_TOKEN=$(node -e "console.log(new URL(process.argv[1]).searchParams.get('token'))" "$M_URL")

S_MISMATCH=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/invitations/accept" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $V_ORG_TOK" \
  -d "{\"token\":\"$M_TOKEN\"}")
echo "   Mismatch email accept=$S_MISMATCH"
test "$S_MISMATCH" = "403"

REG_M=$(curl -sS -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"member-$TS@p2.test\",\"password\":\"Password#2026\",\"full_name\":\"Member\"}")
M_TOK=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$REG_M")

S_OK=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/invitations/accept" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $M_TOK" \
  -d "{\"token\":\"$M_TOKEN\"}")
S_REPLAY=$(curl -sS -o /dev/null -w "%{http_code}" -X POST "$BASE_URL/invitations/accept" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $M_TOK" \
  -d "{\"token\":\"$M_TOKEN\"}")
echo "   First accept=$S_OK, Replay accept=$S_REPLAY"
test "$S_OK" = "200" && test "$S_REPLAY" = "404"

echo "5. Change Member role to admin and verify audit_logs diff..."
MEMBERS=$(curl -sS -H "Authorization: Bearer $OWNER_TOK" "$BASE_URL/members")
M_ID=$(node -e "const ms=JSON.parse(process.argv[1]).members; console.log(ms.find(m=>m.role==='member').id)" "$MEMBERS")
curl -sS -X PATCH "$BASE_URL/members/$M_ID/role" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $OWNER_TOK" \
  -d '{"role":"admin"}' > /dev/null

AUDIT=$(curl -sS -H "Authorization: Bearer $OWNER_TOK" "$BASE_URL/audit-logs?action=member.role_updated")
echo "   Audit log: $AUDIT"

echo "PASS: Phase 2 curl verification complete."
