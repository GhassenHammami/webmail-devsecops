#!/usr/bin/env bash
# Optional demo: commit a (fake) GitHub token on a branch. Gitleaks flags it as
# CRITICAL and the gate blocks the PR. The token is randomly generated, not real.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git switch main && git pull --ff-only
git switch -c demo/secret-leak
FAKE="ghp_$(head -c 200 /dev/urandom | tr -dc 'A-Za-z0-9' | head -c 36)"
printf '# Integration settings\nGITHUB_TOKEN = "%s"\n' "$FAKE" > app/webmail/integrations.py
git add app/webmail/integrations.py
git commit -m "Add GitHub integration settings"
git push -u origin demo/secret-leak
echo "Open a PR from demo/secret-leak: the secrets job will report a critical finding."
echo "Lesson: removing the file is not enough, the secret stays in history -> revoke it."
