#!/usr/bin/env bash
# Starts (or updates) the shared platform: Mailpit + monitoring stack + synthetic checker.
set -euo pipefail
cd "$(dirname "$0")/../platform"
docker compose --env-file /opt/webmail/credentials.env up -d --build "$@"
IP=$(hostname -I | awk '{print $1}')
cat <<EOT

Platform is up:
  Grafana       http://$IP:3000   (admin / see /opt/webmail/credentials.env)
  Prometheus    http://$IP:9090
  Alertmanager  http://$IP:9093
  Mailpit       http://$IP:8025   (relayed mail + alert emails)
  Webmail prod  http://$IP:8080   (deployed by the pipeline)
  Webmail test  http://$IP:8081
EOT
