#!/usr/bin/env bash
# Secret scanning with Gitleaks.
#  * pull request : scans every commit of the PR (base..HEAD)
#  * push to main : scans the commits that were just pushed (before..after)
#  * otherwise    : scans the current files
# Findings never fail this step: the security gate decides (policy.yml).
set -euo pipefail
OUT="${1:-reports/build/gitleaks.json}"
mkdir -p "$(dirname "$OUT")"
IMAGE="${GITLEAKS_IMAGE:-zricethezav/gitleaks:latest}"
ZERO=0000000000000000000000000000000000000000

run() {
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/repo" -w /repo "$IMAGE" "$@" \
    --config /repo/.gitleaks.toml --report-format json --report-path "/repo/$OUT" \
    --exit-code 0 --redact --no-banner
}

if [[ -n "${BASE_REF:-}" ]]; then
  git fetch --no-tags origin "$BASE_REF" >/dev/null 2>&1 || true
  echo "Scanning pull request commits: origin/$BASE_REF..HEAD"
  run git /repo --log-opts="origin/$BASE_REF..HEAD"
elif [[ -n "${BEFORE:-}" && "$BEFORE" != "$ZERO" ]] && git cat-file -e "$BEFORE" 2>/dev/null; then
  echo "Scanning pushed commits: $BEFORE..HEAD"
  run git /repo --log-opts="$BEFORE..HEAD"
else
  echo "Scanning current files"
  run dir /repo
fi
echo "Gitleaks findings: $(jq length "$OUT")"
