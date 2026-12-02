#!/usr/bin/env bash
# Simulated password-guessing attack on PROD to trigger detection:
#   - rate limiting (HTTP 429 + Retry-After)
#   - BruteForceSuspected / LoginRateLimitTriggered alerts
#   - login_failure events in Loki
set -euo pipefail
URL="${1:-http://localhost:8080}"
ATTEMPTS="${2:-60}"
jar=$(mktemp)
for i in $(seq 1 "$ATTEMPTS"); do
  token=$(curl -s -c "$jar" -b "$jar" "$URL/login" | grep -o 'name="csrf_token" value="[^"]*"' | cut -d'"' -f4)
  code=$(curl -s -o /dev/null -w '%{http_code}' -c "$jar" -b "$jar" \
    --data-urlencode "username=alice" --data-urlencode "password=guess-$i" \
    --data-urlencode "csrf_token=$token" "$URL/login")
  printf 'attempt %2d -> HTTP %s\n' "$i" "$code"
  sleep 0.5
done
rm -f "$jar"
echo "Check Grafana > SecureMail · Security, and Mailpit for the alert email (~1-2 min)."
