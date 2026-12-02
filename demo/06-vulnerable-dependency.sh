#!/usr/bin/env bash
# Optional demo: add a dependency with a known critical CVE (PyYAML 5.3.1,
# CVE-2020-14343, arbitrary code execution). Trivy (SCA) finds it, the gate blocks.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git switch main && git pull --ff-only
git switch -c demo/vulnerable-dependency
echo "PyYAML==5.3.1" >> app/requirements.txt
git commit -am "Add YAML support for mail filters"
git push -u origin demo/vulnerable-dependency
echo "Open a PR from demo/vulnerable-dependency: the SCA job reports CVE-2020-14343."
