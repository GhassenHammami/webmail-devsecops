#!/usr/bin/env bash
# Deploy an image to an environment on the lab VM.
#   deploy/deploy.sh test webmail:<sha>   -> http://<vm>:8081  (fresh database each time)
#   deploy/deploy.sh prod webmail:<sha>   -> http://<vm>:8080  (data kept between deploys)
set -euo pipefail
ENV_NAME="${1:?usage: deploy.sh test|prod IMAGE}"
IMAGE="${2:?usage: deploy.sh test|prod IMAGE}"
cd "$(dirname "$0")"

case "$ENV_NAME" in
  test) HOST_PORT=8081 ;;
  prod) HOST_PORT=8080 ;;
  *) echo "unknown environment: $ENV_NAME" >&2; exit 1 ;;
esac
[[ -f "/opt/webmail/$ENV_NAME.env" ]] || { echo "Missing /opt/webmail/$ENV_NAME.env - run scripts/setup-vm.sh" >&2; exit 1; }

export APP_ENV="$ENV_NAME" IMAGE HOST_PORT
compose() { docker compose -f docker-compose.app.yml "$@"; }

if [[ "$ENV_NAME" == "test" ]]; then
  compose down -v --remove-orphans || true      # TEST starts from a clean database
fi
compose up -d --remove-orphans

echo "Waiting for webmail-$ENV_NAME to become healthy..."
for _ in $(seq 1 30); do
  if curl -sf "http://localhost:$HOST_PORT/healthz" >/dev/null; then
    curl -s "http://localhost:$HOST_PORT/healthz"; echo
    echo "Deployed $IMAGE to $ENV_NAME on port $HOST_PORT"
    # Housekeeping: drop dangling layers and webmail images older than 2 days.
    docker image prune -f >/dev/null || true
    docker image prune -af --filter "until=48h" --filter "label=org.opencontainers.image.revision" >/dev/null || true
    exit 0
  fi
  sleep 2
done
echo "::error::webmail-$ENV_NAME did not become healthy"
docker logs --tail 50 "webmail-$ENV_NAME" || true
exit 1
