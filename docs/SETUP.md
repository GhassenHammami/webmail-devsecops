# Setup guide

📸 = take a screenshot for the report (see [SCREENSHOTS.md](SCREENSHOTS.md)).

## 0. What you need

| Where | What |
|---|---|
| Laptop (Windows) | VMware Workstation, Git, VS Code (+ Remote-SSH), a browser, a GitHub account |
| VM | Ubuntu Server 26.04 LTS, 6 vCPU, 12 GB RAM, 60 GB disk, NAT, OpenSSH server |

Everything else (scanners, monitoring stack, k6, Playwright) runs in Docker containers.

## 1. VM preparation (done)

```bash
# disk: give / the whole virtual disk
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
# base packages
sudo apt update && sudo apt -y upgrade
sudo apt -y install ca-certificates curl git jq python3-yaml openssh-server
# Docker Engine from Docker's official repository (not the snap)
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update
sudo apt -y install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker $USER      # then log out and back in
```
📸 `01-vm-hardware`, `02-vm-os`, `03-docker-installed`, `04-vm-snapshot`

## 2. Put the code on GitHub

1. On github.com create a **private** repository `webmail-devsecops` (no README).
   It must stay private: the self-hosted runner executes the repository's code on your
   VM, so a public repo would let anyone's pull request run code on your machine.
2. Publish the project folder to that repository. Easiest from Windows with **GitHub
   Desktop**: File → Add local repository → choose the extracted `webmail-devsecops`
   folder → "create a repository" → commit "Initial commit" → Publish (keep it private).
   Or from a terminal inside the folder:
   ```bash
   git init -b main && git add -A && git commit -m "Initial commit"
   git remote add origin https://github.com/<you>/webmail-devsecops.git
   git push -u origin main
   ```
3. Clone it on the VM (the demo scripts run there):
   ```bash
   git config --global user.name  "Your Name"
   git config --global user.email "you@example.com"
   cd ~ && git clone https://github.com/<you>/webmail-devsecops.git && cd webmail-devsecops
   ```
   For a private repo, GitHub asks for a username and a **personal access token**
   (Settings → Developer settings → Fine-grained tokens, with "Contents: read and write")
   instead of your password.

📸 `05-github-repo`

## 3. Prepare the VM for the project

```bash
cd ~/webmail-devsecops
scripts/setup-vm.sh          # Docker network + random credentials in /opt/webmail
scripts/start-platform.sh    # Mailpit + monitoring stack + synthetic robot
docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
```
The first start downloads around 3 GB of images. `setup-vm.sh` prints the webmail and
Grafana passwords (also stored in `/opt/webmail/credentials.env`).

The synthetic robot keeps failing until the pipeline has deployed PROD once. That's expected.

## 4. Install the GitHub runner

1. GitHub → repository → **Settings → Actions → Runners → New self-hosted runner** →
   Linux x64. Copy the **token** shown in the `./config.sh` line.
2. On the VM:
   ```bash
   scripts/install-runner.sh https://github.com/<you>/webmail-devsecops <TOKEN>
   ```
3. The runner appears as **Idle** in GitHub. It runs as a service, so it survives reboots.

📸 `06-fork-pr-approval`, `07-runner-registered`, `08-runner-service`

## 5. Protect `main` (blocking policy on pull requests)

GitHub → Settings → **Branches** (or Rules → Rulesets) → add a rule for `main`:
- Require a pull request before merging
- Require status checks to pass: `Security gate (code, deps, secrets, image)`,
  `Security gate (running application)`, `Unit & security regression tests`

Branch protection on private repositories requires GitHub Pro (free with the GitHub
Student Developer Pack). Without it, the pipeline still blocks the PROD deployment;
only the merge button is not locked.

## 6. First pipeline run

Push any commit to `main` (or Actions → DevSecOps pipeline → **Run workflow**). The first
run takes longer because it downloads the scanner images and the vulnerability
databases. At the end:

- PROD: `http://192.168.160.129:8080` (sign in as `alice`, password in `/opt/webmail/credentials.env`)
- TEST: `http://192.168.160.129:8081`
- Grafana: `http://192.168.160.129:3000` (admin / `GRAFANA_ADMIN_PASSWORD`)
- Prometheus: `http://192.168.160.129:9090` · Alertmanager: `:9093` · Mailpit: `:8025`

📸 `09-platform-containers` … `15-prometheus-targets`

## 7. Optional: Discord notifications

Create a webhook in a Discord channel (Channel settings → Integrations → Webhooks),
then add to `platform/alertmanager/alertmanager.yml` a receiver:

```yaml
  - name: discord
    discord_configs:
      - webhook_url: https://discord.com/api/webhooks/...   # keep it out of Git: use webhook_url_file
```
and reference it in a route. Reload with `docker restart alertmanager`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `permission denied ... docker.sock` | `sudo usermod -aG docker $USER`, then log out and back in |
| Can't SSH/ping the VM from Windows | Disconnect the VPN (or allow LAN), check the "VMware Network Adapter VMnet8" in `ncpa.cpl`, check the IP with `ip a` |
| A target is DOWN in Prometheus | `docker ps -a`; `docker logs <name>`; for `webmail-test` that's normal between pipeline runs |
| Grafana panels "No data" | wait 1-2 min after start; check the data source in Grafana → Connections |
| Runner offline | `cd ~/actions-runner && sudo ./svc.sh status`; restart with `sudo ./svc.sh start` |
| Reset everything | `docker compose -f platform/docker-compose.yml down -v`, then `scripts/start-platform.sh` |
