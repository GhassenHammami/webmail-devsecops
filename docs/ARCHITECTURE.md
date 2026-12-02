# Architecture and design choices

## 1. Goal

Build **one** automated chain that:

1. checks the security of every code change before it reaches users (DevSecOps, *shift left*), and
2. watches the running application continuously (health, performance, user experience),
   detects anomalies and raises alerts (observability, *shift right*).

The two halves share infrastructure, data and alerting. The pipeline publishes its
security results into the monitoring stack, and the monitoring stack watches for
attacks at runtime. That shared design is what makes this one integrated platform
rather than two projects side by side.

## 2. Overall architecture

```mermaid
flowchart LR
  dev([Developer]) -->|push / pull request| gh[(GitHub repo)]
  gh -->|job| runner[Self-hosted runner<br/>on the VM]

  subgraph CI["CI/CD pipeline (GitHub Actions)"]
    direction TB
    t[Unit + security<br/>regression tests]
    sast[SAST<br/>Semgrep]
    sec[Secrets<br/>Gitleaks]
    sca[SCA + SBOM<br/>Trivy fs]
    img[Build image<br/>+ Trivy image]
    g1{{Security gate<br/>policy.yml}}
    dt[Deploy TEST :8081]
    dast[DAST<br/>OWASP ZAP]
    g2{{Security gate<br/>DAST}}
    dp[Deploy PROD :8080]
    sast & sec & sca & img --> g1
    img --> dt --> dast --> g2
    t & g1 & g2 -->|all green, main only| dp
  end
  runner --> CI

  subgraph VM["Lab VM: Ubuntu Server 26.04, Docker"]
    direction TB
    test[webmail-test]
    prod[webmail-prod]
    mail[Mailpit<br/>SMTP + UI]
    subgraph OBS["Observability"]
      ne[node-exporter] --> prom
      ca[cAdvisor] --> prom
      bb[blackbox<br/>HTTP + SMTP probes] --> prom
      syn[Synthetic robot<br/>Playwright] --> prom
      pg[Pushgateway] --> prom
      alloy[Grafana Alloy] -->|logs| loki[(Loki)]
      alloy -->|traces| tempo[(Tempo)]
      prom[(Prometheus)] --> am[Alertmanager]
      prom & loki & tempo --> graf[Grafana]
    end
  end
  dt --> test
  dp --> prod
  g1 & g2 & dp -->|results| pg
  prod -->|/metrics| prom
  prod -->|OTLP traces, JSON logs| alloy
  prod -->|SMTP relay| mail
  am -->|alert e-mails| mail
  browser([Real users]) -->|pages + RUM beacon| prod
```

Everything runs on **one VM** (Ubuntu Server 26.04 LTS, 6 vCPU, 12 GB RAM, 60 GB) in
VMware Workstation, as Docker containers on a shared network `webmail-lab`.

| Component | Choice | Why this one |
|---|---|---|
| Target app | Custom Flask webmail "SecureMail" | The brief allows a simplified webmail. Full control over instrumentation (metrics, traces, RUM) and over the demo vulnerability. Small enough to read entirely. |
| Mail server | Mailpit | SMTP server with a web UI, used in the course (L6). Receives the webmail's outgoing mail *and* the alert e-mails. |
| Source control + CI | GitHub + GitHub Actions | Required by the brief (commits, PRs, main). Hosted, free, native PR checks. |
| Runner | Self-hosted, on the VM | GitHub's cloud runners cannot reach a VM on a laptop. The runner connects *outbound* to GitHub: no port to open. |
| SAST | Semgrep | Fast, readable YAML rules, low false-positive rate (course L5 comparison). Custom rules for this code base. SonarQube needs a server and is slow; CodeQL needs QL for custom rules. |
| SCA + SBOM | Trivy | Scans dependencies *and* the container image (OS packages), produces a CycloneDX SBOM. One tool, no server. |
| Secrets | Gitleaks | Scans Git history, not just files (course L5). |
| DAST | OWASP ZAP | Required by the brief. Spider + passive + active scan; authenticated via session cookie. |
| Vulnerability management | Own gate (`gate.py`) | Normalises all scanners into one severity scale, applies a written policy with time-limited exceptions, opens tickets, exports metrics. DefectDojo would do more but is heavy for one VM. |
| Metrics | Prometheus + exporters | Course reference stack (node-exporter → Prometheus → Grafana). Pull model, PromQL. |
| Logs | Loki (via Alloy) | Indexes only labels, cheap; LogQL. Course L4. Promtail is end-of-life, so Alloy collects. |
| Traces | OpenTelemetry → Alloy → Tempo | Vendor-neutral instrumentation; spans linked to logs by `trace_id`. |
| Synthetic | Playwright robot | Real browser, user-facing locators, auto-waiting (course L6). |
| RUM | Own beacon (Navigation/Resource Timing, Web Vitals) | Self-hosted, no third-party script, allowed by our strict CSP. |
| Load | k6 | Scriptable user journeys, thresholds, Prometheus remote-write output. |
| Alerting | Alertmanager → e-mail (Mailpit) | Grouping, deduplication, inhibition; e-mails visible in the demo with no external account. |

## 3. The CI/CD pipeline

File: `.github/workflows/devsecops.yml`. Triggers: push to `main`, any pull request
towards `main`, manual run.

| Stage | Tool | Output | Blocks? |
|---|---|---|---|
| Unit + security regression tests | pytest (in the `test` stage of the Dockerfile) | pass/fail | yes (prod) |
| SAST | Semgrep (`p/python`, `p/flask`, `p/owasp-top-ten` + `security/semgrep/`) | `semgrep.json`, SARIF | via gate |
| Secret scanning | Gitleaks on the pushed / PR commit range | `gitleaks.json` | via gate |
| SCA | Trivy `fs` on `app/requirements.txt` | `trivy-fs.json`, `sbom.cdx.json` | via gate |
| Build + image scan | Docker multi-stage build, Trivy `image --ignore-unfixed` | `trivy-image.json` | via gate |
| Gate 1 | `gate.py --stage build` | report, metrics, issues | **yes** |
| Deploy TEST | `deploy/deploy.sh test` (fresh DB each time) | :8081 | – |
| DAST | ZAP full scan, authenticated | `zap.json`, `zap.html` | via gate |
| Gate 2 | `gate.py --stage dast` | report, metrics, issues | **yes** |
| Deploy PROD | `deploy/deploy.sh prod` (main only, everything green) | :8080 | – |

**Why a blocked commit still goes to TEST.** The brief's scenario runs SAST first,
applies the blocking policy, *then* deploys to a test environment for DAST. A
commit that fails SAST is therefore still deployed to the isolated TEST environment,
so ZAP can produce runtime evidence (for example, confirm that the injection is
exploitable). The policy decides **promotion**: nothing reaches PROD unless both
gates and the tests pass. On a pull request, the failed gate check prevents merging
(protect `main` with "require status checks").

### 3.1 Blocking policy and risk management (`security/policy.yml`)

All findings are normalised to `critical / high / medium / low / info`:

| Source | Mapping |
|---|---|
| Semgrep | `ERROR → high`, `WARNING → medium`, `INFO → low`; a rule may force it with `metadata.gate-severity` |
| Gitleaks | every secret → **critical** (it must be revoked; it stays in Git history) |
| Trivy | CVSS-based severity from the advisory |
| ZAP | risk High/Medium/Low/Info; "false positive" confidence is dropped |

| Severity | Action |
|---|---|
| critical, high | **block**: gate fails, merge blocked, no PROD deployment |
| medium | **ticket**: pipeline passes, a GitHub issue is opened (deduplicated by fingerprint) |
| low | reported |
| info | ignored |

This follows the course rule: "block CRITICAL (and HIGH depending on the sector),
let LOW/MEDIUM pass but create follow-up tickets".

**Exceptions** (course: false positives vs accepted risks):
- *False positive in code*: `# nosemgrep: <rule-id>` plus a justification comment.
- *Accepted risk*: an entry in `policy.yml` with `reason`, `approved_by` and `expires`.
  Once expired, the exception stops applying and the finding blocks again.
  Tool-native lists `.trivyignore` and `.gitleaksignore` are supported too.

Each gate run produces a register of normalised findings (`findings.json`), a Markdown
report shown on the GitHub run page, and metrics (`devsecops_findings`,
`devsecops_gate_status`, …) pushed to the monitoring stack.

### 3.2 Custom Semgrep rules (`security/semgrep/webmail-rules.yml`)

| Rule | Detects | CWE / OWASP 2025 |
|---|---|---|
| `webmail-sqli-formatted-query` | SQL built with f-strings / `%` / `+` / `.format` passed to `execute()` | CWE-89, A05 Injection |
| `webmail-jinja-safe-filter` | `\|safe` in templates (disables auto-escaping) | CWE-79, A05 |
| `webmail-markup-unescaped` | `Markup()` on non-literal data | CWE-79, A05 |
| `webmail-command-injection` | `shell=True`, `os.system`, `os.popen` | CWE-78, A05 |
| `webmail-exception-details-to-user` | exception text returned to the user | CWE-209, A10 |
| `webmail-hardcoded-secret-key` | hard-coded Flask `SECRET_KEY` | CWE-798, A04 |
| `webmail-flask-debug` | `app.run(debug=True)` | CWE-489, A02 |
| `webmail-weak-hash` | MD5 / SHA-1 | CWE-328, A04 |

## 4. The application and its security controls

SecureMail is a small Flask webmail: sign in, inbox, sent, read, delete, compose
(stored locally and relayed over SMTP to Mailpit), search. It runs with gunicorn in a
non-root, read-only container with all Linux capabilities dropped.

### 4.1 Attack surface (course: Introduction)

| Category | Elements in SecureMail |
|---|---|
| External interfaces | Web pages, `/rum` beacon endpoint, `/metrics`, `/healthz` |
| Input channels | Form fields (login, compose, delete), query parameter `q`, path parameter `message_id`, cookies, headers (`User-Agent`, `Synthetic-Monitoring`), JSON body of `/rum` |
| Third parties | Python dependencies (Flask, Werkzeug, Jinja2, gunicorn, OpenTelemetry, prometheus-client), base image, Mailpit |
| Functionality | Login, search, read/delete message, send mail |
| Infrastructure | gunicorn, SQLite, Docker, Mailpit SMTP, monitoring stack |

### 4.2 Threat model (STRIDE)

| Element | Threat (STRIDE) | Mitigation in place | Verified by |
|---|---|---|---|
| `/login` | **S**poofing: password guessing, credential stuffing | Rate limit 5 failures / 5 min / IP → 429 + `Retry-After`; slow password hash (scrypt); unknown users are hashed too (no user enumeration by timing) | unit test, `demo/03-brute-force.sh`, `BruteForceSuspected` alert |
| Session cookie | **S**poofing / **T**ampering: forged or stolen session | Signed cookie, `HttpOnly`, `SameSite=Lax`, session cleared at login (anti-fixation), 8 h lifetime | unit test (fixation), ZAP passive |
| State-changing forms | **T**ampering: CSRF | Synchronizer token on every POST | unit tests, `CsrfFailures` alert |
| `/search?q=` | **T**ampering / **I**nformation disclosure: SQL injection, XSS | Parameterised queries, LIKE wildcards escaped, Jinja auto-escaping, CSP `script-src 'self'` | Semgrep rules, unit tests, ZAP active scan |
| `/message/<id>` | **I**nformation disclosure / **E**levation: IDOR / BOLA | Ownership check on every read/delete; 404 (not 403) to prevent enumeration | unit test (DAST cannot see this), `AccessControlViolations` alert |
| Error pages | **I**nformation disclosure | Generic messages; details only in logs | Semgrep `exception-details-to-user`, ZAP |
| Whole app | **D**enial of service | Request size limit (64 KB), input length limits, container CPU/memory limits | load test, resource alerts |
| Actions | **R**epudiation | Structured security events (login, logout, delete, access_denied) with IP and trace id, centralised in Loki | Loki queries |
| Dependencies / image | **E**levation via known CVEs | Pinned versions, Trivy SCA + image scan, SBOM | gate |
| Secrets | **I**nformation disclosure | No secret in Git (generated in `/opt/webmail`), Gitleaks on every push | gate |

### 4.3 OWASP Top 10 (2025) coverage

| OWASP 2025 | Prevention in the app | Detection in the platform |
|---|---|---|
| A01 Broken access control | ownership checks, CSRF tokens | unit tests, access_denied / csrf alerts |
| A02 Security misconfiguration | security headers, non-root read-only container, no debug | Semgrep, ZAP passive |
| A03 Software supply chain failures | pinned dependencies, SBOM | Trivy fs + image |
| A04 Cryptographic failures | scrypt hashing, random keys outside Git | Semgrep, Gitleaks |
| A05 Injection | parameterised SQL, auto-escaping, CSP | Semgrep, ZAP active scan |
| A07 Authentication failures | rate limiting, anti-fixation | brute-force alert |
| A09 Logging & alerting failures | structured security logs | Loki + Alertmanager (this platform) |
| A10 Mishandling of exceptional conditions | generic error pages | Semgrep rule, ZAP |

## 5. Observability

### 5.1 Three signals

| Signal | Produced by | Collected by | Stored in |
|---|---|---|---|
| Metrics | app (`/metrics`), node-exporter, cAdvisor, blackbox, synthetic, Pushgateway, k6 | Prometheus (pull, 15 s) | Prometheus TSDB (15 days) |
| Logs | every container's stdout; the app writes one JSON object per line | Alloy (Docker discovery) | Loki |
| Traces | OpenTelemetry SDK in the app (Flask + SQLite spans, `deliver_email` span) | Alloy (OTLP) | Tempo |

Logs carry the `trace_id` of the request. In Grafana you can jump from a log line to
its trace and from a span to its logs.

**Label hygiene (course L4).** Loki labels are limited to `container`, `service`, `env`,
`project` and `level`. User names, IPs and message ids stay in the log body and are
extracted at query time with `| json`. Metric labels follow the same rule: routes are
templates (`/message/<int:message_id>`), never raw URLs.

### 5.2 Four levels of availability (course L6)

| Level | Question | Implementation |
|---|---|---|
| 1. Component | Is the server/container alive? | node-exporter, cAdvisor |
| 2. Endpoint | Does the URL answer? | blackbox HTTP probe (`/healthz`, `/login`), TCP probe of SMTP |
| 3. Functional | Can a user do the task? | Playwright journey: login → search → send → read → delete → logout |
| 4. Experience | Is it fast and pleasant? | step time budgets, RUM (LCP, INP, CLS, TTFB), Apdex |

**Synthetic monitoring rules applied:** runs every 60 s; each step fails if the
function breaks *or* exceeds its time budget; one retry before declaring failure;
dedicated `synthetic` account; traffic tagged with header `Synthetic-Monitoring: true`
and its own User-Agent (excluded from RUM); the test e-mail is deleted at the end;
credentials come from environment variables. It exports exactly the course metrics:
`synthetic_check_runs_total`, `synthetic_check_failures_total`, `synthetic_check_success`,
`synthetic_check_duration_seconds`, `synthetic_step_duration_seconds`,
`synthetic_check_last_success_timestamp_seconds`.

**RUM:** `static/rum.js` reads the Navigation Timing (DNS, TCP, TTFB, DOM, load),
Resource Timing (3 slowest resources, sent to logs, not metric labels) and Core Web
Vitals (LCP, CLS, INP) in the visitor's browser and sends them once with
`navigator.sendBeacon`. The server validates every value before recording it.

### 5.3 Service levels

| SLI | Definition | SLO |
|---|---|---|
| Availability | share of successful black-box probes | ≥ 99.5 % |
| Latency | p95 of server response time (excluding `/metrics`, `/healthz`) | < 500 ms |
| Errors | share of 5xx responses | < 1 % (alert at 5 %) |
| Journey success | share of successful synthetic runs | ≥ 99 % |
| Apdex | T = 0.3 s (satisfied ≤ 0.3 s, tolerating ≤ 1.2 s) | ≥ 0.85 |
| Core Web Vitals | p75 LCP / INP / CLS | < 2.5 s / 200 ms / 0.1 |

### 5.4 Thresholds, baselines and anomalies

Static thresholds catch known limits (p95 > 500 ms, CPU > 85 %). For anomalies,
`recording.yml` builds a **baseline** (1 h average) and its standard deviation; the
`LatencyAnomaly` alert fires when p95 is more than **3 σ** above the baseline (z-score),
and `TrafficAnomaly` when traffic exceeds baseline + 4 σ. This is the course's
baseline / trend / anomaly model.

### 5.5 Alerts

| Category | Alerts |
|---|---|
| Availability | `WebmailDown`, `SmtpDown`, `SyntheticJourneyFailing`, `SyntheticCheckStale` |
| Performance | `HighLatencyP95`, `HighErrorRate`, `LatencyAnomaly`, `TrafficAnomaly` |
| Experience | `ApdexLow`, `PoorLargestContentfulPaint` |
| Infrastructure | `HostHighCpu`, `HostHighMemory`, `HostDiskFilling`, `ContainerNearMemoryLimit` |
| Security | `SecurityGateBlocked`, `CriticalVulnerabilityDetected`, `BruteForceSuspected`, `LoginRateLimitTriggered`, `AccessControlViolations`, `CsrfFailures` |

Alertmanager groups alerts by name and environment, sends security alerts to
`security@` and everything else to `oncall@` (both mailboxes are in Mailpit), and
suppresses performance alerts while the application is down (inhibition).

### 5.6 Dashboards (generated by `tools/gen_dashboards.py`)

| Dashboard | Audience | Content |
|---|---|---|
| Overview | everyone | SLO tiles, security gate status, latency vs baseline, traffic vs failed logins, firing alerts, security log |
| Security | security team | gate results by scanner and severity, findings over time, accepted risks, login attempts, security events, top attacking IPs |
| Performance & infrastructure | ops | VM and container CPU/RAM/disk, latency percentiles, per-route traffic, errors, k6 load test |
| User experience | product/ops | synthetic journey and step durations, availability SLO, Core Web Vitals, navigation timing, Apdex |

Deployments (blue) and blocked security gates (red) are drawn as annotations on every
time series. A latency spike can be read against the deployment that preceded it.

## 6. How security and monitoring are integrated

1. **Pipeline → monitoring**: every gate pushes its findings and decision to the
   Pushgateway; every PROD deployment pushes a timestamp. Grafana shows them next to
   runtime metrics, and `SecurityGateBlocked` / `CriticalVulnerabilityDetected` alerts go
   through the same Alertmanager.
2. **Monitoring → security**: runtime detections (brute force, IDOR probing, CSRF
   failures, scanner traffic) come from the application's own security events.
3. **One environment model**: TEST is where DAST attacks; PROD is what monitoring and
   load testing watch; promotion between them is decided by the security policy.
4. **Correlation**: deployments and gate results annotate performance graphs, logs
   carry trace ids, and the overview dashboard plots traffic against attack signals.

## 7. Known limitations

- Single VM, single runner: no high availability; jobs run one after another.
- Plain HTTP on a private NAT network; the `Secure` cookie flag is an accepted risk
  until TLS is added (documented in `policy.yml`).
- Rate limiting is in-memory (one gunicorn process). Several replicas would need a
  shared store or an API gateway / WAF in front.
- Scanner images use `latest` tags for convenience; in production, pin them by digest.
- DAST covers what ZAP can reach; authorization flaws between users are covered by
  unit tests instead (course L5: DAST does not detect IDOR).
