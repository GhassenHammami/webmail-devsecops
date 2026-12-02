#!/usr/bin/env python3
"""Security gate: turns scanner reports into one decision.

Reads the JSON reports of Semgrep (SAST), Gitleaks (secrets), Trivy (SCA + image)
and OWASP ZAP (DAST), normalises every finding to one severity scale, applies the
blocking policy and the accepted-risk exceptions, then:

  * writes   reports/<stage>/gate-report.md   (+ GitHub job summary)
  * writes   reports/<stage>/findings.json    (normalised findings: vulnerability register)
  * pushes   metrics to the Prometheus Pushgateway (security dashboard + alerts)
  * opens    GitHub issues for "ticket" findings (optional)
  * exits 1  if anything must block

Usage:
  gate.py --stage build --reports reports/ --policy security/policy.yml \
          [--pushgateway http://localhost:9091] [--open-issues]
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: sudo apt install python3-yaml")

SEVERITIES = ["critical", "high", "medium", "low", "info"]
ICONS = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


# ----------------------------------------------------------------- findings
def finding(tool, rule, title, severity, location, detail=""):
    severity = severity if severity in SEVERITIES else "medium"
    fp = hashlib.sha256(f"{tool}|{rule}|{location}".encode()).hexdigest()[:16]
    return {
        "tool": tool, "rule": str(rule), "title": title, "severity": severity,
        "location": location, "detail": detail[:500], "fingerprint": fp,
    }


def load_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None
    except json.JSONDecodeError as exc:
        print(f"::warning::{path} is not valid JSON ({exc})")
        return None


def parse_semgrep(data):
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        sev = meta.get("gate-severity") or {
            "ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(extra.get("severity"), "medium")
        rule = r.get("check_id", "?").split(".")[-1]
        loc = f"{r.get('path')}:{r.get('start', {}).get('line')}"
        title = extra.get("message", "").strip().split("\n")[0][:160]
        cwe = meta.get("cwe")
        cwe = cwe[0] if isinstance(cwe, list) else cwe
        out.append(finding("semgrep", rule, title, sev, loc, detail=str(cwe or "")))
    return out


def parse_gitleaks(data, secrets_severity):
    out = []
    for r in data or []:
        loc = f"{r.get('File')}:{r.get('StartLine')}"
        if r.get("Commit"):
            loc += f" (commit {r['Commit'][:8]})"
        out.append(finding("gitleaks", r.get("RuleID", "secret"),
                           f"Secret detected: {r.get('Description', r.get('RuleID'))}",
                           secrets_severity, loc))
    return out


def parse_trivy(data, tool):
    out = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", "?")
        for v in res.get("Vulnerabilities", []) or []:
            title = f"{v.get('PkgName')} {v.get('InstalledVersion')}: {v.get('Title') or v.get('VulnerabilityID')}"
            fixed = v.get("FixedVersion")
            detail = f"fixed in {fixed}" if fixed else "no fix available"
            out.append(finding(tool, v.get("VulnerabilityID"), title[:160],
                               (v.get("Severity") or "UNKNOWN").lower().replace("unknown", "medium"),
                               f"{target} ({v.get('PkgName')})", detail))
        for m in res.get("Misconfigurations", []) or []:
            out.append(finding(tool, m.get("ID"), m.get("Title", ""),
                               (m.get("Severity") or "MEDIUM").lower(), target))
        for s in res.get("Secrets", []) or []:
            out.append(finding(tool, s.get("RuleID"), f"Secret: {s.get('Title')}",
                               "critical", f"{target}:{s.get('StartLine')}"))
    return out


def parse_zap(data):
    risk = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    out = []
    for site in data.get("site", []) or []:
        for a in site.get("alerts", []) or []:
            if str(a.get("confidence")) == "0":  # ZAP "false positive" confidence
                continue
            instances = a.get("instances", []) or []
            uri = instances[0].get("uri", site.get("@name")) if instances else site.get("@name")
            # strip host: fingerprints must stay stable between test deployments
            path = "/" + uri.split("/", 3)[3] if uri and uri.count("/") >= 3 else uri
            out.append(finding("zap", a.get("pluginid"), a.get("alert", a.get("name", "")),
                               risk.get(str(a.get("riskcode")), "medium"),
                               f"{path} (+{max(len(instances) - 1, 0)} more)",
                               detail=f"CWE-{a.get('cweid')}" if a.get("cweid") else ""))
    return out


# -------------------------------------------------------------------- policy
def active_exceptions(policy, today):
    active, expired = [], []
    for e in policy.get("exceptions") or []:
        exp = dt.date.fromisoformat(str(e.get("expires", "1970-01-01")))
        (active if exp >= today else expired).append(e)
    return active, expired


def exception_for(f, exceptions):
    keys = {f["fingerprint"], f"{f['tool']}:{f['rule']}", f["rule"]}
    for e in exceptions:
        if str(e.get("id")) in keys:
            return e
    return None


def evaluate(findings, policy, today):
    actions = policy.get("actions", {})
    active, expired = active_exceptions(policy, today)
    for f in findings:
        exc = exception_for(f, active)
        if exc:
            f["action"] = "accepted"
            f["exception"] = {k: exc.get(k) for k in ("reason", "approved_by", "expires")}
        else:
            f["action"] = actions.get(f["severity"], "report")
    return expired


# ------------------------------------------------------------------- outputs
def report_md(stage, findings, decision, expired, counts, ctx):
    lines = [f"## Security gate · `{stage}` · {'❌ BLOCKED' if decision == 'block' else ('⚠️ PASSED WITH TICKETS' if decision == 'warn' else '✅ PASSED')}", ""]
    lines.append(f"Commit `{ctx['sha'][:8]}` on `{ctx['ref']}` · run {ctx['run']}")
    lines.append("")
    lines.append("| Severity | Count | Policy action |")
    lines.append("|---|---:|---|")
    for s in SEVERITIES:
        lines.append(f"| {ICONS[s]} {s} | {counts[s]} | {ctx['actions'].get(s, 'report')} |")
    accepted = [f for f in findings if f["action"] == "accepted"]
    lines.append(f"| ✔ accepted risks | {len(accepted)} | exception in policy.yml |")
    lines.append("")
    shown = [f for f in findings if f["action"] in ("block", "ticket", "report")]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    shown.sort(key=lambda f: (order[f["severity"]], f["tool"]))
    if shown:
        lines += ["| | Tool | Rule | Finding | Location | Action |", "|---|---|---|---|---|---|"]
        for f in shown[:60]:
            title = f["title"].replace("|", "\\|")
            lines.append(f"| {ICONS[f['severity']]} | {f['tool']} | `{f['rule']}` | {title} | `{f['location']}` | **{f['action']}** |")
        if len(shown) > 60:
            lines.append(f"\n…and {len(shown) - 60} more in findings.json")
    if accepted:
        lines += ["", "<details><summary>Accepted risks</summary>", ""]
        for f in accepted:
            e = f["exception"]
            lines.append(f"- `{f['tool']}:{f['rule']}` {f['title']} — {e['reason']} (by {e['approved_by']}, until {e['expires']})")
        lines += ["", "</details>"]
    if expired:
        lines += ["", "⚠️ Expired exceptions (no longer applied): " + ", ".join(str(e.get("id")) for e in expired)]
    return "\n".join(lines) + "\n"


def push_metrics(url, stage, findings, decision, ctx):
    status = {"pass": 0, "warn": 1, "block": 2}[decision]
    out = [
        "# TYPE devsecops_findings gauge",
        "# HELP devsecops_findings Findings per tool and severity in the last pipeline run",
    ]
    tools = sorted({f["tool"] for f in findings} | set(ctx["tools"]))
    for t in tools:
        for s in SEVERITIES:
            n = sum(1 for f in findings if f["tool"] == t and f["severity"] == s and f["action"] != "accepted")
            out.append(f'devsecops_findings{{tool="{t}",severity="{s}"}} {n}')
    out += [
        "# TYPE devsecops_findings_blocking gauge",
        f"devsecops_findings_blocking {sum(1 for f in findings if f['action'] == 'block')}",
        "# TYPE devsecops_findings_accepted gauge",
        f"devsecops_findings_accepted {sum(1 for f in findings if f['action'] == 'accepted')}",
        "# TYPE devsecops_gate_status gauge",
        "# HELP devsecops_gate_status 0 = pass, 1 = pass with tickets, 2 = blocked",
        f"devsecops_gate_status {status}",
        "# TYPE devsecops_gate_last_run_timestamp_seconds gauge",
        f"devsecops_gate_last_run_timestamp_seconds {int(dt.datetime.now().timestamp())}",
        "# TYPE devsecops_pipeline_info gauge",
        f'devsecops_pipeline_info{{sha="{ctx["sha"][:8]}",ref="{ctx["ref"]}",run="{ctx["run"]}"}} 1',
    ]
    body = ("\n".join(out) + "\n").encode()
    target = f"{url.rstrip('/')}/metrics/job/devsecops/stage/{stage}"
    req = urllib.request.Request(target, data=body, method="PUT",
                                 headers={"Content-Type": "text/plain; version=0.0.4"})
    try:
        urllib.request.urlopen(req, timeout=5)
        print(f"Metrics pushed to {target}")
    except (urllib.error.URLError, OSError) as exc:
        print(f"::warning::Could not push metrics to {target}: {exc}")


def open_issues(findings, policy, ctx):
    token, repo = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_REPOSITORY")
    if not token or not repo:
        print("::notice::GITHUB_TOKEN / GITHUB_REPOSITORY not set, skipping tickets")
        return
    api = f"https://api.github.com/repos/{repo}/issues"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}

    def call(url, data=None, method="GET"):
        req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None,
                                     method=method, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    try:
        existing = call(f"{api}?state=open&labels=security-finding&per_page=100")
    except (urllib.error.URLError, OSError) as exc:
        print(f"::warning::Cannot list issues: {exc}")
        return
    known = " ".join(i.get("title", "") for i in existing)
    created = 0
    for f in findings:
        if f["action"] != "ticket" or f["fingerprint"] in known:
            continue
        if created >= policy.get("max_tickets_per_run", 10):
            break
        body = (f"**{f['severity'].upper()}** finding reported by `{f['tool']}` "
                f"(rule `{f['rule']}`).\n\n- **What**: {f['title']}\n- **Where**: `{f['location']}`\n"
                f"- **Detail**: {f['detail'] or '-'}\n- **Found in**: commit `{ctx['sha'][:8]}`, "
                f"run {ctx['run']}\n\nPolicy: medium findings do not block the pipeline but must "
                "be triaged. Fix it, or record an accepted risk in `security/policy.yml`.")
        try:
            call(api, {"title": f"[{f['severity']}] {f['tool']}: {f['title'][:80]} ({f['fingerprint']})",
                       "body": body, "labels": ["security-finding", f"severity:{f['severity']}"]},
                 method="POST")
            created += 1
        except (urllib.error.URLError, OSError) as exc:
            print(f"::warning::Cannot create issue: {exc}")
            break
    print(f"Tickets opened: {created}")


# ---------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, help="build | dast")
    ap.add_argument("--reports", required=True, type=Path)
    ap.add_argument("--policy", required=True, type=Path)
    ap.add_argument("--pushgateway")
    ap.add_argument("--open-issues", action="store_true")
    args = ap.parse_args()

    policy = yaml.safe_load(args.policy.read_text()) or {}
    r = args.reports
    findings, tools = [], []
    sources = [
        ("semgrep", r / "semgrep.json", parse_semgrep),
        ("gitleaks", r / "gitleaks.json",
         lambda d: parse_gitleaks(d, policy.get("secrets_severity", "critical"))),
        ("trivy-fs", r / "trivy-fs.json", lambda d: parse_trivy(d, "trivy-fs")),
        ("trivy-image", r / "trivy-image.json", lambda d: parse_trivy(d, "trivy-image")),
        ("zap", r / "zap" / "zap.json", parse_zap),
    ]
    for name, path, parser in sources:
        data = load_json(path)
        if data is None:
            continue
        tools.append(name)
        got = parser(data)
        print(f"{name:12s} {len(got):3d} findings  ({path})")
        findings += got

    if not tools:
        print("::error::No scanner report found - refusing to pass the gate without evidence")
        sys.exit(2)

    today = dt.date.today()
    expired = evaluate(findings, policy, today)
    counts = {s: sum(1 for f in findings if f["severity"] == s and f["action"] != "accepted")
              for s in SEVERITIES}
    if any(f["action"] == "block" for f in findings):
        decision = "block"
    elif any(f["action"] == "ticket" for f in findings):
        decision = "warn"
    else:
        decision = "pass"

    ctx = {
        "sha": os.environ.get("GITHUB_SHA", "local"),
        "ref": os.environ.get("GITHUB_REF_NAME", "local"),
        "run": os.environ.get("GITHUB_RUN_ID", "0"),
        "actions": policy.get("actions", {}),
        "tools": tools,
    }
    out_dir = r / stage_dir(args.stage)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(json.dumps(
        {"stage": args.stage, "decision": decision, "commit": ctx["sha"], "findings": findings},
        indent=2))
    md = report_md(args.stage, findings, decision, expired, counts, ctx)
    (out_dir / "gate-report.md").write_text(md)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md)
    print(md)

    if args.pushgateway:
        push_metrics(args.pushgateway, args.stage, findings, decision, ctx)
    if args.open_issues:
        open_issues(findings, policy, ctx)

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"decision={decision}\n")
    sys.exit(1 if decision == "block" else 0)


def stage_dir(stage):
    return f"gate-{stage}"


if __name__ == "__main__":
    main()
