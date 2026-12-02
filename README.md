<div align="center">

# 🛡️ SecureMail: DevSecOps & Observability Platform

**A webmail that is secured while it is built and watched while it runs.**
Every pull request goes through SAST, secret scanning, SCA and DAST behind an automatic security gate.
Production is monitored end to end: metrics, logs, traces, real-user experience and alerting.

[![DevSecOps pipeline](https://github.com/GhassenHammami/webmail-devsecops/actions/workflows/devsecops.yml/badge.svg)](https://github.com/GhassenHammami/webmail-devsecops/actions/workflows/devsecops.yml)
[![Last Commit](https://img.shields.io/github/last-commit/GhassenHammami/webmail-devsecops)](https://github.com/GhassenHammami/webmail-devsecops/commits/main)
[![Top Language](https://img.shields.io/github/languages/top/GhassenHammami/webmail-devsecops)](https://www.python.org/)
[![Languages](https://img.shields.io/github/languages/count/GhassenHammami/webmail-devsecops)](https://github.com/GhassenHammami/webmail-devsecops)

### Built with the tools and technologies

[![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-self--hosted-2088FF?logo=githubactions&logoColor=white)](https://docs.github.com/actions)
[![Ubuntu](https://img.shields.io/badge/Ubuntu_Server-26.04-E95420?logo=ubuntu&logoColor=white)](https://ubuntu.com/server)
<br/>
[![Semgrep](https://img.shields.io/badge/SAST-Semgrep-25A6A6?logo=semgrep&logoColor=white)](https://semgrep.dev/)
[![Gitleaks](https://img.shields.io/badge/Secrets-Gitleaks-D63E3E)](https://github.com/gitleaks/gitleaks)
[![Trivy](https://img.shields.io/badge/SCA-Trivy-1904DA?logo=trivy&logoColor=white)](https://trivy.dev/)
[![OWASP ZAP](https://img.shields.io/badge/DAST-OWASP_ZAP_2.17-00549E?logo=owasp&logoColor=white)](https://www.zaproxy.org/)
<br/>
[![Prometheus](https://img.shields.io/badge/Prometheus-2.55-E6522C?logo=prometheus&logoColor=white)](https://prometheus.io/)
[![Grafana](https://img.shields.io/badge/Grafana-11.4-F46800?logo=grafana&logoColor=white)](https://grafana.com/)
[![Loki](https://img.shields.io/badge/Loki-3.3-F2CC0C?logo=grafana&logoColor=black)](https://grafana.com/oss/loki/)
[![Tempo](https://img.shields.io/badge/Tempo-2.6-F46800?logo=grafana&logoColor=white)](https://grafana.com/oss/tempo/)
[![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-traces-425CC7?logo=opentelemetry&logoColor=white)](https://opentelemetry.io/)
[![Playwright](https://img.shields.io/badge/Playwright-1.49-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![k6](https://img.shields.io/badge/k6-load_test-7D64FF?logo=k6&logoColor=white)](https://k6.io/)

<br/>

<img src="docs/screenshots/13-webmail-message.png" alt="SecureMail webmail" width="80%"/>

</div>

## Table of Contents

- [About the Project](#about-the-project)
- [Results at a Glance](#results-at-a-glance)
- [Architecture](#architecture)
- [Features](#features)
- [See It in Action](#see-it-in-action)
  - [1. The pipeline stops a vulnerable pull request](#1-the-pipeline-stops-a-vulnerable-pull-request)
  - [2. Secrets and vulnerable dependencies are caught too](#2-secrets-and-vulnerable-dependencies-are-caught-too)
  - [3. Performance and user experience under load](#3-performance-and-user-experience-under-load)
  - [4. From a log line to a trace](#4-from-a-log-line-to-a-trace)
  - [5. Attacks in production are detected and alerted](#5-attacks-in-production-are-detected-and-alerted)
- [Tech Stack](#tech-stack)
- [Getting Started](#getting-started)
- [Project Structure](#project-structure)
- [Documentation](#documentation)
- [Academic Context](#academic-context)

## About the Project

Security and monitoring are usually two separate projects, owned by two separate teams.
**SecureMail puts them in a single platform.** Security results and operational telemetry go to
the same Grafana dashboards and through the same alerting, so a blocked deployment and
a latency spike show up in the same place.

The target application is **SecureMail**, a small webmail written in Flask (login, inbox,
compose, search, SMTP relay). It is deliberately small, so every line can be read, instrumented
and attacked. Around it:

- 🔐 **A DevSecOps CI/CD pipeline** on GitHub Actions scans every change with **Semgrep, Gitleaks,
  Trivy and OWASP ZAP**. A **security gate** applies a written blocking policy, opens tickets
  for medium findings, and only promotes clean builds to production.
- 📈 **An observability platform** collects **metrics, logs and traces** from the infrastructure and
  the app, runs a **synthetic browser robot**, measures **real-user Core Web Vitals**, and sends
  **alerts by e-mail**.

Everything runs on a single Ubuntu Server VM, as Docker containers.

## Results at a Glance

| What was tested | Result |
|---|---|
| A pull request introducing **SQL injection + XSS** | Blocked by SAST *and* DAST, merge disabled, PROD never touched |
| A commit containing a **GitHub token** | Gitleaks: critical finding, pipeline blocked |
| A dependency with **CVE-2020-14343** (PyYAML 5.3.1) | Trivy caught it twice: in `requirements.txt` and inside the built image |
| **k6 load test**, 80 virtual users, 5 min | 16,203 requests · **p95 187 ms** · p99 390 ms · **0 % errors** |
| **Brute-force** attack on the login | 401 → **429 rate limiting** after 5 attempts, alert e-mail about 1 min later |
| **IDOR** probing of other users' messages | Every attempt returns **404**, logged as `access_denied`, alert fired |
| Full pipeline duration | About **6 minutes**, from push to production |

## Architecture

```mermaid
flowchart LR
  dev([Developer]) -->|push / pull request| gh[(GitHub)]
  gh --> runner[Self-hosted runner]

  subgraph CI["CI/CD pipeline"]
    direction TB
    scans[Tests · Semgrep · Gitleaks · Trivy] --> g1{{Security gate}}
    g1 --> test[Deploy TEST] --> zap[OWASP ZAP] --> g2{{Security gate}}
    g2 -->|main only| prod[Deploy PROD]
  end
  runner --> CI

  subgraph OBS["Observability"]
    direction TB
    prom[(Prometheus)] --> am[Alertmanager]
    loki[(Loki)]
    tempo[(Tempo)]
    prom & loki & tempo --> graf[Grafana]
  end

  prod -->|metrics| prom
  prod -->|logs + traces| loki & tempo
  g1 & g2 -->|findings, gate status| prom
  users([Users]) -->|pages + RUM| prod
  robot([Synthetic robot]) --> prod
  am -->|alert e-mails| mail[Mailpit]
```

A detailed diagram, the reasons behind each tool choice, the STRIDE threat model and the OWASP Top 10
mapping are in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

## Features

### 🔐 Application security (shift-left)

- 🧪 **Security regression tests**: CSRF, IDOR, SQL injection, XSS escaping, rate limiting and session fixation are covered by unit tests
- 🔎 **SAST**: Semgrep community packs plus **custom rules** written for this code base
- 🔑 **Secret scanning**: Gitleaks scans **every commit** of a PR, not just the final files
- 📦 **SCA + SBOM**: Trivy scans dependencies and the container image, and produces a CycloneDX SBOM
- 🕷️ **DAST**: an authenticated OWASP ZAP full scan against a fresh TEST environment
- 🚦 **Security gate**: one severity scale for all scanners. **Critical/high block**, medium opens a **GitHub issue**, low is reported. Accepted risks need an owner, a reason and an **expiry date**
- 🔒 **Branch protection**: the gates are required checks, so a red pipeline means no merge

### 📈 Observability

- 🖥️ **Infrastructure**: node-exporter (host), cAdvisor (containers), blackbox HTTP and SMTP probes
- ⏱️ **Application metrics**: request rate, errors and latency histograms, Apdex, login and security counters
- 📜 **Centralized logs**: structured JSON logs → Grafana Alloy → **Loki**
- 🧵 **Distributed traces**: OpenTelemetry → **Tempo**, linked to logs through `trace_id`
- 🤖 **Synthetic monitoring**: a Playwright robot runs a full user journey every minute
- 👤 **Real User Monitoring**: LCP, INP, CLS and Navigation Timing from real browsers, with robots excluded
- 📊 **4 Grafana dashboards**: Overview, Security, Performance & infrastructure, User experience
- 🚨 **20 alert rules**: availability, latency, error rate, anomalies (z-score), resources, security. Sent by e-mail through Alertmanager

### 📬 The webmail itself

- Parameterized SQL, CSRF tokens, session regeneration at login, HttpOnly/SameSite cookies
- Login rate limiting (**429 + Retry-After**), object-level authorization (returns **404**, not 403)
- Strict Content-Security-Policy, non-root read-only container
- Clean light UI with self-hosted fonts and no third-party scripts

## See It in Action

### 1. The pipeline stops a vulnerable pull request

A developer "simplifies" the search feature and introduces a **SQL injection** and a **reflected XSS**.
SAST finds both in the code, and DAST confirms the XSS on the running TEST app:

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/19-sast-gate-blocked.png" alt="SAST gate blocked"/><br/><sub><b>Build gate:</b> Semgrep finds the SQL injection and the XSS → <b>BLOCKED</b></sub></td>
    <td width="50%"><img src="docs/screenshots/20-dast-gate-blocked.png" alt="DAST gate blocked"/><br/><sub><b>DAST gate:</b> OWASP ZAP confirms the reflected XSS on TEST → <b>BLOCKED</b></sub></td>
  </tr>
</table>

The flaw is real. On TEST, `x') OR 1=1 --` returns every user's mailbox. PROD never received the code:

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/24-sqli-union-exploit-test.png" alt="SQL injection on TEST"/><br/><sub>TEST: a UNION injection dumps the users' password hashes</sub></td>
    <td width="50%"><img src="docs/screenshots/27-sqli-prod-safe.png" alt="Same payload on PROD"/><br/><sub>PROD: the same payload is just a search with no results</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/28-security-dashboard-blocked.png" alt="Security dashboard"/><br/><sub>The Security dashboard turns red</sub></td>
    <td width="50%"><img src="docs/screenshots/29-security-gate-alert-email.png" alt="Alert e-mail"/><br/><sub>…and the security team gets an e-mail</sub></td>
  </tr>
</table>

Medium findings do not block the pipeline. They become tracked GitHub issues instead:

<p align="center"><img src="docs/screenshots/23-medium-finding-ticket.png" alt="Auto-created issue" width="80%"/></p>

### 2. Secrets and vulnerable dependencies are caught too

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/33-secret-leak-blocked.png" alt="Gitleaks blocks a token"/><br/><sub>A (fake) GitHub token in a commit → Gitleaks, <b>critical</b></sub></td>
    <td width="50%"><img src="docs/screenshots/35-vulnerable-dependency-blocked.png" alt="Trivy blocks a CVE"/><br/><sub>PyYAML 5.3.1 → Trivy finds CVE-2020-14343 in the lock file <i>and</i> in the image</sub></td>
  </tr>
</table>

After the fix, every check is green and the change goes to production automatically:

<p align="center"><img src="docs/screenshots/10-pipeline-green.png" alt="Green pipeline" width="85%"/></p>

### 3. Performance and user experience under load

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/38-performance-dashboard.png" alt="Performance dashboard"/><br/><sub>CPU, memory, latency and throughput during the k6 test</sub></td>
    <td width="50%"><img src="docs/screenshots/39-user-experience-dashboard.png" alt="User experience dashboard"/><br/><sub>Synthetic journeys, Core Web Vitals and Apdex</sub></td>
  </tr>
</table>

<p align="center"><img src="docs/screenshots/36-k6-thresholds.png" alt="k6 thresholds" width="60%"/><br/><sub>All k6 thresholds passed: p95 < 800 ms, p99 < 1.5 s, error rate < 1 %</sub></p>

### 4. From a log line to a trace

Every JSON log line carries a `trace_id`. Clicking it opens the request's trace in Tempo, showing where the time went:

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/41-loki-log-fields.png" alt="Loki log fields"/><br/><sub>Parsed log fields in Loki, with the <b>Tempo</b> link</sub></td>
    <td width="50%"><img src="docs/screenshots/44-tempo-trace-compose.png" alt="Trace in Tempo"/><br/><sub><code>POST /compose</code>: most of the request time is spent in the SMTP relay</sub></td>
  </tr>
</table>

### 5. Attacks in production are detected and alerted

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/45-bruteforce-rate-limited.png" alt="Brute force rate limited"/><br/><sub>Brute force: 5 × 401, then <b>429</b> from the rate limiter</sub></td>
    <td width="50%"><img src="docs/screenshots/47-bruteforce-alert-firing.png" alt="Alert firing"/><br/><sub><code>BruteForceSuspected</code> firing at about 30 failed logins/min</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/49-idor-probe.png" alt="IDOR probe"/><br/><sub>IDOR: Bob tries other users' message ids. Every one returns <b>404</b></sub></td>
    <td width="50%"><img src="docs/screenshots/12-webmail-inbox.png" alt="Webmail inbox"/><br/><sub>Meanwhile, real users keep using the webmail normally</sub></td>
  </tr>
</table>

## Tech Stack

| Layer | Tools | Role |
|---|---|---|
| **Application** | Python 3.13, Flask, Gunicorn, SQLite | The SecureMail webmail |
| **Mail** | Mailpit | SMTP server + web UI for outgoing mail and alert e-mails |
| **CI/CD** | GitHub Actions (self-hosted runner), Docker | Build, scan, deploy TEST and PROD |
| **SAST** | Semgrep (community packs + custom rules) | Insecure code patterns |
| **Secrets** | Gitleaks | Credentials in Git history |
| **SCA / SBOM** | Trivy (fs + image), CycloneDX | Vulnerable dependencies and OS packages |
| **DAST** | OWASP ZAP (authenticated full scan) | Attacks the running app |
| **Risk management** | Custom gate (`gate.py`) + `policy.yml`, GitHub Issues | Block / ticket / report / accepted risks |
| **Metrics** | Prometheus, node-exporter, cAdvisor, blackbox, Pushgateway | Infrastructure, app and pipeline metrics |
| **Logs** | Grafana Alloy → Loki | Centralized structured logs |
| **Traces** | OpenTelemetry → Alloy → Tempo | Per-request spans linked to logs |
| **User experience** | Playwright robot, in-app RUM beacon | Synthetic journeys and Core Web Vitals |
| **Dashboards & alerts** | Grafana, Alertmanager | 4 dashboards, 20 rules, e-mail notifications |
| **Load testing** | k6 | User journeys with thresholds, streamed to Prometheus |

## Getting Started

### Prerequisites

- A VM (or Linux host) with **Ubuntu Server**, **4+ vCPU, 8–12 GB RAM, 40+ GB disk**
- **Docker Engine** with the Compose plugin
- A **GitHub repository** (fork or copy of this one) for the pipeline

### Quick start

```bash
git clone https://github.com/GhassenHammami/webmail-devsecops.git
cd webmail-devsecops

scripts/setup-vm.sh                          # Docker network + generated credentials
scripts/start-platform.sh                    # Mailpit + the whole monitoring stack
scripts/install-runner.sh <repo-url> <token> # registers the self-hosted runner
git push                                     # the pipeline builds, scans and deploys
```

| Service | URL |
|---|---|
| Webmail PROD / TEST | `http://<vm-ip>:8080` / `:8081` |
| Grafana | `http://<vm-ip>:3000` |
| Prometheus / Alertmanager | `:9090` / `:9093` |
| Mailpit | `:8025` |

The full procedure is in **[docs/SETUP.md](docs/SETUP.md)**, and the validation scenario
(vulnerable PR, load test, attacks) is in **[docs/DEMO.md](docs/DEMO.md)**.

## Project Structure

```
webmail-devsecops/
├── app/                  # SecureMail (Flask), tests, Dockerfile
├── security/             # Semgrep rules, blocking policy, security gate, scanner scripts
├── .github/workflows/    # the DevSecOps pipeline
├── deploy/               # TEST (:8081) and PROD (:8080) deployment
├── platform/             # Mailpit + monitoring stack (Compose) and all its configuration
├── synthetic/            # Playwright synthetic monitoring robot
├── loadtest/             # k6 load test
├── demo/                 # scripts for the validation scenario and attacks
├── scripts/              # VM preparation, platform start, runner installation
├── tools/                # Grafana dashboard generator, dependency lock
└── docs/                 # architecture, setup, demo runbook, queries, screenshots
```

## Documentation

- 🏗️ [Architecture and design choices](docs/ARCHITECTURE.md): tool comparison, STRIDE, OWASP Top 10, SLOs, alerts
- ⚙️ [Setup guide](docs/SETUP.md)
- 🎬 [Demo runbook](docs/DEMO.md): the validation scenario step by step
- 🔍 [PromQL and LogQL queries](docs/QUERIES.md)
- 📸 [Screenshots](docs/SCREENSHOTS.md): all 51 screenshots of the project, in order

## Academic Context

This project was built at **École Polytechnique de Sousse** (5th year, Computer Engineering,
Cybersecurity specialty, 2026/2027) as the evaluation for two courses taught by
**Mr. Abderrahmen Abdeljalil**:

- **Sécurité des Applications & email**
- **Monitoring de l'Expérience & Supervision des Performances**

The brief asked for one integrated architecture covering both, not two separate projects.
That requirement is why the security results feed the same dashboards and alerting as the
performance data.

> ⚠️ This is a lab project. The vulnerable code in `demo/` is intentionally insecure and the token used
> in the secret-leak demo is randomly generated. Do not deploy the demo branches anywhere public.
