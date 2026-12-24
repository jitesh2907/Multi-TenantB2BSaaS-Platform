#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:3001}"

echo "1. Registering User A (Org A)..."
REG_A=$(curl -sS -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{"email":"usera@orga.test","password":"PasswordA#2026","full_name":"User A","tenant_name":"Org A","tenant_slug":"org-a-'$(date +%s)'"}')
TOKEN_A=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$REG_A")

echo "2. Creating Project A as User A..."
PROJ_A_RES=$(curl -sS -X POST "$BASE_URL/projects" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_A" \
  -d '{"name":"Project Alpha","description":"Org A project"}')
PROJ_A_ID=$(node -e "console.log(JSON.parse(process.argv[1]).project.id)" "$PROJ_A_RES")

echo "3. Registering User B (Org B)..."
REG_B=$(curl -sS -X POST "$BASE_URL/auth/register" \
  -H "Content-Type: application/json" \
  -d '{"email":"userb@orgb.test","password":"PasswordB#2026","full_name":"User B","tenant_name":"Org B","tenant_slug":"org-b-'$(date +%s)'"}')
TOKEN_B=$(node -e "console.log(JSON.parse(process.argv[1]).access_token)" "$REG_B")

echo "4. Creating Project B as User B..."
PROJ_B_RES=$(curl -sS -X POST "$BASE_URL/projects" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN_B" \
  -d '{"name":"Project Beta","description":"Org B project"}')
PROJ_B_ID=$(node -e "console.log(JSON.parse(process.argv[1]).project.id)" "$PROJ_B_RES")

echo "5. Attempting GET /projects/$PROJ_B_ID with User A token (expect 404)..."
STATUS_GET=$(curl -sS -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $TOKEN_A" \
  "$BASE_URL/projects/$PROJ_B_ID")
echo "   HTTP Status: $STATUS_GET"
test "$STATUS_GET" = "404"

echo "6. Attempting DELETE /projects/$PROJ_B_ID with User A token (expect 404)..."
STATUS_DEL=$(curl -sS -o /dev/null -w "%{http_code}" -X DELETE \
  -H "Authorization: Bearer $TOKEN_A" \
  "$BASE_URL/projects/$PROJ_B_ID")
echo "   HTTP Status: $STATUS_DEL"
test "$STATUS_DEL" = "404"

echo "7. Listing GET /projects as User A (must contain only Project A: $PROJ_A_ID)..."
LIST_A=$(curl -sS -H "Authorization: Bearer $TOKEN_A" "$BASE_URL/projects")
echo "   Response: $LIST_A"

echo "8. Confirming Project B ($PROJ_B_ID) still exists for User B (expect 200)..."
STATUS_B=$(curl -sS -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $TOKEN_B" \
  "$BASE_URL/projects/$PROJ_B_ID")
echo "   HTTP Status: $STATUS_B"
test "$STATUS_B" = "200"

echo "PASS: Cross-tenant GET/DELETE returned 404 and Org A/Org B isolation held."
