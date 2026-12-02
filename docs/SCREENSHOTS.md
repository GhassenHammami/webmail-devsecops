# Screenshots

All 51 screenshots of the project, in the order of the report. The images are in
[`docs/screenshots/`](screenshots/).


## Environment (VM + tooling)

| # | File | What it shows |
|---|---|---|
| 01 | [`01-vm-hardware.png`](screenshots/01-vm-hardware.png) | VMware VM settings (12 GB RAM, 6 vCPU, 60 GB disk) |
| 02 | [`02-vm-os.png`](screenshots/02-vm-os.png) | Ubuntu Server 26.04 LTS, disk and IP address |
| 03 | [`03-docker-installed.png`](screenshots/03-docker-installed.png) | Docker Engine + Compose installed and working |
| 04 | [`04-vm-snapshot.png`](screenshots/04-vm-snapshot.png) | VM snapshot taken after base setup |

## Source control and CI/CD runner

| # | File | What it shows |
|---|---|---|
| 05 | [`05-github-repo.png`](screenshots/05-github-repo.png) | GitHub repository (education account) |
| 06 | [`06-fork-pr-approval.png`](screenshots/06-fork-pr-approval.png) | Fork PR workflows require approval (self-hosted runner protection) |
| 07 | [`07-runner-registered.png`](screenshots/07-runner-registered.png) | Self-hosted runner registered and active |
| 08 | [`08-runner-service.png`](screenshots/08-runner-service.png) | Runner running as a systemd service on the VM |

## Platform up and first green pipeline

| # | File | What it shows |
|---|---|---|
| 09 | [`09-platform-containers.png`](screenshots/09-platform-containers.png) | Monitoring platform containers running |
| 10 | [`10-pipeline-green.png`](screenshots/10-pipeline-green.png) | First full pipeline run: all stages green |
| 11 | [`11-security-gate-pass.png`](screenshots/11-security-gate-pass.png) | DAST security gate: passed with tickets |
| 12 | [`12-webmail-inbox.png`](screenshots/12-webmail-inbox.png) | SecureMail webmail deployed to PROD (inbox) |
| 13 | [`13-webmail-message.png`](screenshots/13-webmail-message.png) | Reading an email in SecureMail |
| 14 | [`14-mailpit-smtp-relay.png`](screenshots/14-mailpit-smtp-relay.png) | The same email relayed through SMTP to Mailpit |
| 15 | [`15-prometheus-targets.png`](screenshots/15-prometheus-targets.png) | All Prometheus scrape targets UP |

## Main scenario: vulnerable pull request (brief steps 1-8)

| # | File | What it shows |
|---|---|---|
| 16 | [`16-sqli-xss-vulnerable-diff.png`](screenshots/16-sqli-xss-vulnerable-diff.png) | Scenario: PR introducing SQL injection + XSS |
| 17 | [`17-pr-checks-failing.png`](screenshots/17-pr-checks-failing.png) | PR checks failing |
| 18 | [`18-pr-merge-blocked.png`](screenshots/18-pr-merge-blocked.png) | Branch protection blocks the merge |
| 19 | [`19-sast-gate-blocked.png`](screenshots/19-sast-gate-blocked.png) | Build gate BLOCKED by Semgrep (SQLi, XSS) |
| 20 | [`20-dast-gate-blocked.png`](screenshots/20-dast-gate-blocked.png) | DAST gate BLOCKED by ZAP (reflected XSS) |
| 21 | [`21-zap-report.png`](screenshots/21-zap-report.png) | OWASP ZAP HTML report |
| 22 | [`22-zap-alerts.png`](screenshots/22-zap-alerts.png) | ZAP alert list and details |
| 23 | [`23-medium-finding-ticket.png`](screenshots/23-medium-finding-ticket.png) | Medium finding turned into a GitHub issue ticket |
| 24 | [`24-sqli-union-exploit-test.png`](screenshots/24-sqli-union-exploit-test.png) | Exploit on TEST: UNION dumps password hashes |
| 25 | [`25-sqli-or-exploit-test.png`](screenshots/25-sqli-or-exploit-test.png) | Exploit on TEST: OR 1=1 returns every mailbox |
| 26 | [`26-sqli-error-leak-test.png`](screenshots/26-sqli-error-leak-test.png) | Exploit on TEST: SQL error leaked to the user |
| 27 | [`27-sqli-prod-safe.png`](screenshots/27-sqli-prod-safe.png) | Same payload on PROD: no effect |
| 28 | [`28-security-dashboard-blocked.png`](screenshots/28-security-dashboard-blocked.png) | Grafana Security dashboard: gates BLOCKED |
| 29 | [`29-security-gate-alert-email.png`](screenshots/29-security-gate-alert-email.png) | SecurityGateBlocked alert email |
| 30 | [`30-fix-pr-green.png`](screenshots/30-fix-pr-green.png) | Fix pushed: all checks green, ready to merge |
| 31 | [`31-fix-merged-deployed.png`](screenshots/31-fix-merged-deployed.png) | Fix merged and deployed to PROD |

## More shift-left scanners: secrets and dependencies

| # | File | What it shows |
|---|---|---|
| 32 | [`32-secret-leak-diff.png`](screenshots/32-secret-leak-diff.png) | PR committing a (fake) GitHub token |
| 33 | [`33-secret-leak-blocked.png`](screenshots/33-secret-leak-blocked.png) | Gitleaks: critical finding, gate BLOCKED |
| 34 | [`34-vulnerable-dependency-diff.png`](screenshots/34-vulnerable-dependency-diff.png) | PR adding PyYAML 5.3.1 |
| 35 | [`35-vulnerable-dependency-blocked.png`](screenshots/35-vulnerable-dependency-blocked.png) | Trivy: CVE-2020-14343 critical, gate BLOCKED |

## Load test and performance / experience monitoring (brief steps 9-10)

| # | File | What it shows |
|---|---|---|
| 36 | [`36-k6-thresholds.png`](screenshots/36-k6-thresholds.png) | k6 load test: all thresholds passed |
| 37 | [`37-k6-results.png`](screenshots/37-k6-results.png) | k6 load test: detailed results |
| 38 | [`38-performance-dashboard.png`](screenshots/38-performance-dashboard.png) | Grafana Performance & infrastructure dashboard under load |
| 39 | [`39-user-experience-dashboard.png`](screenshots/39-user-experience-dashboard.png) | Grafana User experience dashboard (synthetic + RUM) |

## Logs and traces

| # | File | What it shows |
|---|---|---|
| 40 | [`40-loki-logs.png`](screenshots/40-loki-logs.png) | Centralized JSON logs in Loki |
| 41 | [`41-loki-log-fields.png`](screenshots/41-loki-log-fields.png) | Parsed log fields with trace_id link |
| 42 | [`42-tempo-trace-login.png`](screenshots/42-tempo-trace-login.png) | Log to trace: POST /login in Tempo |
| 43 | [`43-tempo-trace-search.png`](screenshots/43-tempo-trace-search.png) | TraceQL search for deliver_email spans |
| 44 | [`44-tempo-trace-compose.png`](screenshots/44-tempo-trace-compose.png) | POST /compose trace with deliver_email span |

## Runtime attacks: detection and alerting

| # | File | What it shows |
|---|---|---|
| 45 | [`45-bruteforce-rate-limited.png`](screenshots/45-bruteforce-rate-limited.png) | Brute force: 401 then 429 rate limiting |
| 46 | [`46-security-dashboard-attack.png`](screenshots/46-security-dashboard-attack.png) | Security dashboard during the attack |
| 47 | [`47-bruteforce-alert-firing.png`](screenshots/47-bruteforce-alert-firing.png) | BruteForceSuspected alert FIRING in Prometheus |
| 48 | [`48-bruteforce-alert-email.png`](screenshots/48-bruteforce-alert-email.png) | BruteForceSuspected alert email |
| 49 | [`49-idor-probe.png`](screenshots/49-idor-probe.png) | IDOR probe: other users messages return 404 |
| 50 | [`50-idor-access-denied-logs.png`](screenshots/50-idor-access-denied-logs.png) | access_denied events in Loki |
| 51 | [`51-idor-alert-email.png`](screenshots/51-idor-alert-email.png) | AccessControlViolations alert email |

## Notes for the report

- **SAST and DAST complement each other (16-22):** Semgrep found the SQL injection and the XSS in the code; ZAP confirmed the XSS on the running app but did not find the SQL injection.
- **Medium finding ticket (23):** ZAP rule 20012 "Anti-CSRF Tokens Check". It was triaged as a false positive (the read-only GET search form) and recorded as an accepted risk in `security/policy.yml`.
- **Scanners report, the gate decides (33):** the Gitleaks job is green while the gate is red: blocking rules live in one place, `policy.yml`.
- **Defence in depth (35):** Trivy found CVE-2020-14343 twice, in `requirements.txt` before the build and inside the built image.
- **Fake secret (32):** the GitHub token is randomly generated and was never valid.
- **UX dashboard (39):** the 24 h availability SLO is low because it includes the time before PROD was first deployed.
- **401 then 429 (45):** after 5 failures the rate limiter rejects attempts before the password is even checked; they count as `blocked`, not `failure`.
- **IDOR returns 404, not 403 (49-50):** an attacker cannot tell "not yours" from "does not exist".
- **Missing first increment (51):** the first IDOR run did not count because its counter series did not exist yet. Fixed afterwards by initialising every security counter at 0 at startup.
