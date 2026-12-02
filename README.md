# SecureMail: integrated AppSec + observability platform

One platform that **secures** a webmail application during development (DevSecOps
CI/CD) and **watches** it in operation (metrics, logs, traces, user experience,
alerting). Security results and operational telemetry end up on the same Grafana
dashboards and go through the same alerting, so the two halves form one system
rather than two separate projects.

```
 git push / pull request
        │
        ▼
 GitHub Actions (self-hosted runner on the VM)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ tests ─ SAST (Semgrep) ─ secrets (Gitleaks) ─ SCA+SBOM (Trivy) ─ image  │
 │            └────────────── security gate (policy.yml) ──────────┐       │
 │ deploy TEST ─ DAST (OWASP ZAP, authenticated) ─ security gate ──┤       │
 │                                    all gates green on main? ────┴─► PROD │
 └───────────────┬──────────────────────────────────────────────────────────┘
                 │ findings, gate decisions, deployments (Pushgateway)
                 ▼
 Observability: node-exporter · cAdvisor · blackbox · Playwright synthetic · RUM
                Alloy (logs + traces) → Prometheus · Loki · Tempo
                → Grafana dashboards + Alertmanager → e-mail (Mailpit)
```

| Brief requirement | Where |
|---|---|
| Git integration, automatic triggers | `.github/workflows/devsecops.yml` (push to `main`, PRs, manual) |
| SAST | Semgrep: community packs + custom rules `security/semgrep/` |
| SCA + SBOM | Trivy `fs` (dependencies) + `image` (container), CycloneDX SBOM |
| Secret scanning | Gitleaks (`.gitleaks.toml`, commit-range scan) |
| DAST | OWASP ZAP full scan, authenticated, against TEST (`security/scripts/run-zap.sh`) |
| Vulnerability & risk management, decision rules | `security/gate/gate.py` + `security/policy.yml` (blocking policy, accepted risks with expiry, GitHub issues) |
| Infrastructure monitoring | node-exporter, cAdvisor, blackbox (HTTP + SMTP probes) |
| Application monitoring | Prometheus metrics in the app, OpenTelemetry traces → Tempo |
| Log centralisation | Structured JSON logs → Alloy → Loki |
| User experience | Synthetic browser journeys (Playwright) + Real User Monitoring (Core Web Vitals) |
| Dashboards | Grafana: Overview, Security, Performance, User experience (`platform/grafana/`) |
| Alerting and incidents | Prometheus rules → Alertmanager → e-mail (`platform/prometheus/rules/`) |
| Load test | k6 (`loadtest/`), results streamed to Prometheus |

## Repository layout

```
app/                 the webmail (Flask), its tests and Dockerfile
security/            Semgrep rules, blocking policy, security gate, scanner scripts
.github/workflows/   the CI/CD pipeline
deploy/              deployment of TEST (:8081) and PROD (:8080)
platform/            Mailpit + monitoring stack (docker compose) and all its configuration
synthetic/           synthetic monitoring robot (Playwright)
loadtest/            k6 load test
demo/                scripts for the validation scenario (vulnerable commit, attacks...)
scripts/             VM preparation, platform start, runner installation
tools/               dashboard generator
docs/                architecture, setup, demo runbook, queries, screenshot checklist
```

## Quick start

See **[docs/SETUP.md](docs/SETUP.md)** for the full procedure. In short, on the VM:

```bash
scripts/setup-vm.sh                       # network + generated credentials
scripts/start-platform.sh                 # Mailpit + monitoring stack
scripts/install-runner.sh <repo-url> <token>
git push                                  # the pipeline builds, scans and deploys
```

Then follow **[docs/DEMO.md](docs/DEMO.md)** for the validation scenario.

## Documentation

- [Architecture and design choices](docs/ARCHITECTURE.md)
- [Setup guide](docs/SETUP.md)
- [Demo runbook (validation scenario)](docs/DEMO.md)
- [PromQL and LogQL queries](docs/QUERIES.md)
- [Screenshot checklist for the report](docs/SCREENSHOTS.md)
