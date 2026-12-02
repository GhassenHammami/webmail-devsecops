#!/usr/bin/env bash
# Broken Object Level Authorization (IDOR) probe: logged in as bob, try to open
# message ids that belong to other users. Expected: every attempt returns 404 and
# is logged as an "access_denied" security event (AccessControlViolations alert).
set -euo pipefail
URL="${1:-http://localhost:8080}"
# shellcheck disable=SC1091
source /opt/webmail/credentials.env
jar=$(mktemp)
token=$(curl -s -c "$jar" "$URL/login" | grep -o 'name="csrf_token" value="[^"]*"' | cut -d'"' -f4)
curl -s -o /dev/null -b "$jar" -c "$jar" --data-urlencode "username=bob" \
  --data-urlencode "password=$BOB_PASSWORD" --data-urlencode "csrf_token=$token" "$URL/login"
for id in $(seq 1 15); do
  printf 'GET /message/%-3s -> HTTP %s\n' "$id" "$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" "$URL/message/$id")"
done
rm -f "$jar"
echo "200 = bob's own messages, 404 = someone else's (blocked). Check Loki: event=\"access_denied\""
