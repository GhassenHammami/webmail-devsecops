#!/usr/bin/env bash
# Runs the k6 load test against PROD and streams results to Prometheus/Grafana.
#   loadtest/run.sh            # full profile (~5 min, up to 80 virtual users)
#   DURATION_SCALE=quick ...   # not used: edit stages in webmail-load.js
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck disable=SC1091
source /opt/webmail/credentials.env
docker run --rm -i --network webmail-lab \
  -e BASE_URL=http://webmail-prod:8000 \
  -e LOADTEST_PASSWORD="$LOADTEST_PASSWORD" \
  -e K6_PROMETHEUS_RW_SERVER_URL=http://prometheus:9090/api/v1/write \
  -e K6_PROMETHEUS_RW_TREND_STATS="p(95),p(99),avg,max" \
  -e K6_PROMETHEUS_RW_PUSH_INTERVAL=5s \
  -v "$PWD:/scripts:ro" grafana/k6:latest \
  run -o experimental-prometheus-rw --tag testid="load-$(date +%H%M)" /scripts/webmail-load.js
