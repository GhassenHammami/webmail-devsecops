#!/usr/bin/env bash
# Authenticated DAST scan of the TEST deployment with OWASP ZAP.
#
# ZAP cannot easily log in through a form protected by a CSRF token, so we log in
# once with curl (dedicated "scanner" account) and give ZAP the session cookie.
# ZAP adds it to every request it sends (replacer rule), so the spider and the
# active scanner reach the authenticated pages: inbox, message, compose, search.
set -euo pipefail
OUT="${1:-reports/dast/zap}"
IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
CREDS="${CREDS_FILE:-/opt/webmail/credentials.env}"
HOST_URL="http://localhost:8081"            # TEST, as seen from the VM
TARGET_URL="http://webmail-test:8000"       # TEST, as seen from the ZAP container
MAX_MINUTES="${ZAP_MAX_MINUTES:-10}"

# shellcheck disable=SC1090
source "$CREDS"
mkdir -p "$OUT" && chmod 777 "$OUT"

jar=$(mktemp)
token=$(curl -sf -c "$jar" "$HOST_URL/login" | grep -o 'name="csrf_token" value="[^"]*"' | head -1 | cut -d'"' -f4)
code=$(curl -s -o /dev/null -w '%{http_code}' -b "$jar" -c "$jar" \
  --data-urlencode "username=scanner" --data-urlencode "password=$SCANNER_PASSWORD" \
  --data-urlencode "csrf_token=$token" "$HOST_URL/login")
session=$(awk '$6 == "securemail_session" {print $7}' "$jar")
rm -f "$jar"
if [[ "$code" != "302" || -z "$session" ]]; then
  echo "::error::Scanner account could not log in to TEST (HTTP $code)"; exit 1
fi
echo "Logged in as scanner, starting ZAP (max ${MAX_MINUTES} min of active scan)"

docker run --rm --network webmail-lab -v "$PWD/$OUT:/zap/wrk:rw" "$IMAGE" \
  zap-full-scan.py -t "$TARGET_URL/search?q=report" -m 2 -I \
    -J zap.json -r zap.html -w zap.md \
    -z "-config replacer.full_list(0).description=session \
        -config replacer.full_list(0).enabled=true \
        -config replacer.full_list(0).matchtype=REQ_HEADER \
        -config replacer.full_list(0).matchstr=Cookie \
        -config replacer.full_list(0).regex=false \
        -config replacer.full_list(0).replacement=securemail_session=$session \
        -config scanner.maxScanDurationInMins=$MAX_MINUTES \
        -config scanner.threadPerHost=4" \
  || echo "ZAP exited with $? (findings are evaluated by the security gate)"

test -s "$OUT/zap.json" || { echo "::error::ZAP produced no report"; exit 1; }
echo "ZAP report: $OUT/zap.html"
