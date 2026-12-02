# Demo runbook: validation scenario

This follows the ten steps of the brief, plus optional extras. Before the demo, the
platform is running, PROD has been deployed by a green pipeline, and these tabs are open:

| Tab | URL |
|---|---|
| GitHub | repository → Actions |
| Grafana | `http://192.168.160.129:3000` → SecureMail · Overview |
| Webmail TEST | `http://192.168.160.129:8081` |
| Mailpit | `http://192.168.160.129:8025` |

📸 marks the screenshots for the report.

---

## Part A: a vulnerable change is caught (brief steps 1-8)

### 1. Introduce a vulnerability in the source code
```bash
cd ~/webmail-devsecops
demo/01-introduce-vulnerability.sh
```
The patch "simplifies" the search feature. In doing so it:
- builds the SQL query with an f-string (**SQL injection**, CWE-89),
- renders the search term with `|safe` (**reflected XSS**, CWE-79),
- shows the database error to the user (**information exposure**, CWE-209).

### 2-3. Commit and pull request trigger the pipeline
The script commits and pushes branch `feature/faster-search`. On GitHub, open a pull
request to `main`. The pipeline starts automatically.
📸 `16-sqli-xss-vulnerable-diff` (PR → Files changed)

### 4-5. SAST detects and classifies
In the run, the **SAST (Semgrep)** job reports:

| Rule | Severity | Location |
|---|---|---|
| `webmail-sqli-formatted-query` | high | `app/webmail/db.py` |
| `webmail-jinja-safe-filter` | high | `app/webmail/templates/search.html` |
| `webmail-exception-details-to-user` | medium | `app/webmail/routes.py` |

The **unit & security regression tests** fail too (`test_search_is_not_injectable`,
`test_search_output_is_escaped`).

### 6. Report and blocking policy
**Security gate (code, deps, secrets, image)** fails with ❌ BLOCKED. Open the run's
**Summary**: the gate table lists each finding, its severity and the action
(**block** for high, **ticket** for medium). A GitHub issue is opened for the medium finding.
📸 `17-pr-checks-failing`, `18-pr-merge-blocked`, `19-sast-gate-blocked`, `20-dast-gate-blocked`, `23-medium-finding-ticket`

### 7. Deploy to the test environment
Even though the gate blocked, **Deploy to TEST** runs: TEST is isolated and is where
DAST collects runtime evidence. **Deploy to PROD is skipped**: the vulnerable code never
reaches users.

### 8. DAST with OWASP ZAP
**DAST (OWASP ZAP, authenticated)** logs in with the scanner account and attacks TEST.
Expected alerts include *Cross Site Scripting (Reflected)* (High) and *SQL Injection*
(High), plus header findings. The **Security gate (running application)** blocks as well.
Download the artifact `report-dast` and open `zap.html`.
📸 `21-zap-report`, `22-zap-alerts`

**Show the exploit by hand** on TEST (`:8081`, signed in as alice), in the search box:

| Input | Effect |
|---|---|
| `x') OR 1=1 --` | lists messages from **every** mailbox (Bob's welcome mail appears) |
| `zz') UNION SELECT id,'users',username,'-',password_hash,'',0,1 FROM users --` | shows every user's **password hash** in the subject column |
| `x'` | shows `sqlite3.OperationalError` (error-based injection) |
| `<img src=x onerror=alert(1)>` | injected into the page; the CSP blocks execution (defence in depth) |

📸 `24`–`27` (UNION, OR 1=1, error leak on TEST; PROD safe)

**In Grafana / Mailpit**: Security dashboard shows the gate BLOCKED and the HIGH
findings; a `SecurityGateBlocked` e-mail arrives in Mailpit (`security@securemail.lab`).
📸 `28-security-dashboard-blocked`, `29-security-gate-alert-email`

### Remediation
```bash
demo/02-fix-vulnerability.sh
```
The same PR re-runs: all green. Merge the PR → pipeline on `main` → PROD deployed
(blue annotation on the dashboards).
📸 `30-fix-pr-green`, `31-fix-merged-deployed`

---

## Part B: load and observation (brief steps 9-10)

### 9. Generate artificial load with k6
```bash
loadtest/run.sh
```
About 5 minutes: ramp to 40 virtual users, hold, stress at 80, ramp down. k6 prints a
summary with the thresholds (p95 < 800 ms, errors < 1 %).
📸 `36-k6-thresholds`, `37-k6-results`

### 10. Observe CPU, RAM and response time in Grafana
- **Performance & infrastructure**: VM CPU and memory rise, webmail container CPU,
  p50/p95/p99 response time, requests per route, k6 virtual users.
- **User experience**: the synthetic journey keeps running during the load; step
  durations grow; Apdex may dip.
- **Overview**: latency vs baseline; under stress the p95 may cross the anomaly band
  (`LatencyAnomaly`, `HighLatencyP95` → e-mail in Mailpit).
📸 `38-performance-dashboard`, `39-user-experience-dashboard`

**Drill down** (Grafana → Explore):
- Loki: `{service="webmail", env="prod"} | json | event="email_sent"`, then click a
  log line's `TraceID` to open the trace in Tempo (Flask request → SQLite queries →
  `deliver_email`).
📸 `40-loki-logs` … `44-tempo-trace-compose`

---

## Part C: optional attacks detected at runtime

| Script | Shows | Where to look |
|---|---|---|
| `demo/03-brute-force.sh` | 60 wrong passwords: first 401s, then **429 + Retry-After** | Security dashboard, `BruteForceSuspected` e-mail 📸 `45`–`48` |
| `demo/04-idor-probe.sh` | Bob tries other users' message ids → **404** | Loki `event="access_denied"`, `AccessControlViolations` 📸 `49`–`51` |
| `demo/05-leak-a-secret.sh` | A (fake) GitHub token committed → Gitleaks **critical** | PR pipeline blocked 📸 `32`–`33` |
| `demo/06-vulnerable-dependency.sh` | PyYAML 5.3.1 (CVE-2020-14343) → Trivy **critical** | PR pipeline blocked 📸 `34`–`35` |

Clean up the demo branches afterwards (close the PRs, delete the branches).
