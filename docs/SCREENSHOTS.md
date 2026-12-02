# Screenshot checklist for the report and presentation

Take each screenshot when the step happens. Most of them are hard to reproduce later
(a blocked pipeline run, an alert firing). Save them as `screens/NN-name.png` so they
sort in report order. ✅ = must have, ➕ = nice to have.

## 1. Environment (VM + tooling)
- [ ] ✅ `01-vm-hardware.png`: VMware, VM selected, "Devices" summary (6 cores, 12 GB, 60 GB, NAT)
- [ ] ✅ `02-vm-os.png`: SSH session: `hostnamectl` + `df -h /` + `ip a | grep 192.168`
- [ ] ✅ `03-docker.png`: `docker --version`, `docker compose version`, `docker run --rm hello-world`
- [ ] ➕ `04-vm-snapshot.png`: VMware snapshot manager with the "clean + docker" snapshot

## 2. Source control and CI/CD
- [ ] ✅ `05-repo.png`: GitHub repository home (folder structure visible)
- [ ] ✅ `06-runner.png`: Settings → Actions → Runners: runner "Idle" (green)
- [ ] ✅ `07-runner-service.png`: VM: `sudo systemctl status actions.runner.*`
- [ ] ✅ `08-pipeline-green.png`: Actions: a fully green run on `main` (the job graph view)
- [ ] ✅ `09-gate-pass.png`: that run's Summary page: security gate table (passed)

## 3. Platform up
- [ ] ✅ `10-containers.png`: VM: `docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"`
- [ ] ✅ `11-webmail-inbox.png`: browser: webmail inbox (prod, http://192.168.160.129:8080)
- [ ] ➕ `12-webmail-message.png`: browser: a message open (reading view)
- [ ] ✅ `13-prometheus-targets.png`: Prometheus → Status → Targets, all UP
- [ ] ✅ `14-mailpit.png`: Mailpit inbox with a mail relayed over SMTP (open the "Headers" tab)

## 4. Demo scenario: vulnerable commit (brief steps 1-8)
- [ ] ✅ `15-vuln-diff.png`: the pull request "Files changed" tab showing the injected flaw
- [ ] ✅ `16-pipeline-blocked.png`: Actions run for the PR: SAST/gate red, deploy-prod skipped
- [ ] ✅ `17-gate-blocked.png`: run Summary: gate table with HIGH findings → **block**
- [ ] ✅ `18-semgrep-finding.png`: the SQL injection finding (file + line) in the gate table or logs
- [ ] ✅ `19-zap-report.png`: ZAP HTML report (download artifact `report-dast`, open zap.html)
- [ ] ✅ `20-issue-ticket.png`: GitHub Issues: a ticket auto-created for a MEDIUM finding
- [ ] ✅ `21-sqli-exploit.png`: browser on TEST (port 8081): search `x') OR 1=1 --` shows other users' mail
- [ ] ✅ `22-security-dashboard.png`: Grafana "Security" dashboard showing the blocked gate
- [ ] ✅ `23-alert-email.png`: Mailpit: the "SecurityGateBlocked" alert email
- [ ] ✅ `24-fix-green.png`: after the fix: pipeline green again, prod deployed

## 5. Monitoring and load (brief steps 9-10)
- [ ] ✅ `25-k6-run.png`: terminal: k6 summary (requests, p95, checks)
- [ ] ✅ `26-perf-dashboard.png`: Grafana "Performance" during the load test (CPU, RAM, latency)
- [ ] ✅ `27-ux-dashboard.png`: Grafana "User experience" (synthetic journey + RUM + Apdex)
- [ ] ✅ `28-logs.png`: Grafana Explore → Loki: `{service="webmail"} | json | event="login_failure"`
- [ ] ✅ `29-trace.png`: Grafana Explore → Tempo: one request trace (Flask → SQLite spans)
- [ ] ✅ `30-alert-firing.png`: Alertmanager UI or Mailpit: a performance alert (e.g. HighLatency)
- [ ] ➕ `31-bruteforce.png`: brute-force demo: 429 responses + BruteForceSuspected alert
- [ ] ➕ `32-idor.png`: IDOR attempt returns 404 + `access_denied` event in logs
