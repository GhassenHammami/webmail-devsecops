#!/usr/bin/env bash
# Installs the GitHub Actions self-hosted runner as a service on the VM.
# Get URL and TOKEN from: GitHub repo -> Settings -> Actions -> Runners -> New self-hosted runner.
#   scripts/install-runner.sh https://github.com/<you>/webmail-devsecops <TOKEN>
set -euo pipefail
URL="${1:?repo URL}"; TOKEN="${2:?registration token}"
VERSION="${RUNNER_VERSION:-$(curl -s https://api.github.com/repos/actions/runner/releases/latest | jq -r .tag_name | tr -d v)}"
mkdir -p "$HOME/actions-runner" && cd "$HOME/actions-runner"
if [[ ! -f ./config.sh ]]; then
  curl -sL -o runner.tgz "https://github.com/actions/runner/releases/download/v${VERSION}/actions-runner-linux-x64-${VERSION}.tar.gz"
  tar xzf runner.tgz && rm runner.tgz
fi
./config.sh --unattended --url "$URL" --token "$TOKEN" --name devsecops-project \
  --labels webmail-lab --work _work --replace
sudo ./svc.sh install "$USER"
sudo ./svc.sh start
sudo ./svc.sh status | head -5
