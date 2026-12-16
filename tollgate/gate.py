"""SupplyChain-Sentinel release gate.

Every scanner in the pipeline runs in report-only mode and hands its output
here. The gate applies one written policy (policy/gate.yaml) to all of them
and makes a single decision: PASS or BLOCK.

Why one gate instead of letting each scanner fail the build on its own:
  * one place to read and change the rules
  * exceptions are explicit, owned, justified and *expire*, so "temporary"
    risk acceptance cannot quietly become permanent
  * the decision and every reason end up in one report on the pull request

Inputs understood:
  SARIF 2.1.0  (Semgrep, gitleaks, or any SARIF tool)
  Trivy JSON   (image and dependency vulnerabilities)
  Checkov JSON (Kubernetes manifests, Dockerfile, Terraform)
"""
from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from typing import Any

import yaml

SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SARIF_LEVEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}


@dataclass
class Finding:
    source: str  # code | secret | vuln | iac | policy
    id: str
    severity: str
    title: str
    location: str = ""
    fixable: bool = True
    blocking: bool = False
    waived_by: str | None = None
    why: str = ""


@dataclass
class Report:
    decision: str
    findings: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.blocking]

    def to_dict(self) -> dict[str, Any]:
        return {"decision": self.decision, "counts": self.counts,
                "blocking": [asdict(f) for f in self.blocking],
                "waived": [asdict(f) for f in self.findings if f.waived_by],
                "total_findings": len(self.findings)}


# ---------- parsers ----------
def parse_sarif(doc: dict[str, Any], source: str) -> list[Finding]:
    out = []
    for run in doc.get("runs", []):
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", []) or []}
        for res in run.get("results", []) or []:
            rid = res.get("ruleId", "unknown")
            level = res.get("level") or rules.get(rid, {}).get("defaultConfiguration", {}).get("level", "warning")
            sev = "CRITICAL" if source == "secret" else SARIF_LEVEL.get(level, "MEDIUM")
            loc = ""
            locs = res.get("locations") or []
            if locs:
                pl = locs[0].get("physicalLocation", {})
                loc = f"{pl.get('artifactLocation', {}).get('uri', '')}:{pl.get('region', {}).get('startLine', '')}".rstrip(":")
            msg = (res.get("message") or {}).get("text") or rules.get(rid, {}).get("shortDescription", {}).get("text", rid)
            out.append(Finding(source, rid, sev, msg.strip().splitlines()[0][:160], loc))
    return out


def parse_trivy(doc: dict[str, Any]) -> list[Finding]:
    out = []
    for result in doc.get("Results", []) or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities", []) or []:
            fixed = v.get("FixedVersion") or ""
            out.append(Finding("vuln", v.get("VulnerabilityID", "?"), str(v.get("Severity", "UNKNOWN")).upper(),
                               f"{v.get('PkgName')} {v.get('InstalledVersion')}" + (f" → fixed in {fixed}" if fixed else " (no fix yet)"),
                               target, fixable=bool(fixed)))
    return out


def parse_checkov(doc: Any) -> list[Finding]:
    reports = doc if isinstance(doc, list) else [doc]
    out = []
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        for c in (rep.get("results") or {}).get("failed_checks", []) or []:
            sev = str(c.get("severity") or "MEDIUM").upper()
            loc = f"{c.get('file_path', '')}:{(c.get('file_line_range') or [''])[0]}".rstrip(":")
            out.append(Finding("iac", c.get("check_id", "?"), sev if sev in SEV_RANK else "MEDIUM",
                               f"{c.get('check_name', '')} ({c.get('resource', '')})", loc))
    return out


# ---------- policy ----------
def _today(today: dt.date | None) -> dt.date:
    return today or dt.date.today()


def evaluate(findings: list[Finding], policy: dict[str, Any], today: dt.date | None = None) -> Report:
    rules = policy.get("block", {}) or {}
    vuln_rule = rules.get("vulnerabilities", {}) or {}
    vuln_sevs = {s.upper() for s in vuln_rule.get("severities", ["CRITICAL", "HIGH"])}
    only_fixable = bool(vuln_rule.get("only_fixable", True))
    code_min = SEV_RANK[str(rules.get("code_min_severity", "HIGH")).upper()]
    iac_min = SEV_RANK[str(rules.get("iac_min_severity", "MEDIUM")).upper()]
    block_secrets = bool(rules.get("secrets", True))

    now = _today(today)
    active, extra = {}, []
    for ex in policy.get("exceptions", []) or []:
        missing = [k for k in ("id", "reason", "owner", "expires") if not ex.get(k)]
        if missing:
            extra.append(Finding("policy", f"exception:{ex.get('id', '?')}", "HIGH", f"exception is missing {', '.join(missing)}",
                                 "policy/gate.yaml", blocking=True, why="every exception needs an id, reason, owner and expiry"))
            continue
        exp = ex["expires"] if isinstance(ex["expires"], dt.date) else dt.date.fromisoformat(str(ex["expires"]))
        if exp < now:
            extra.append(Finding("policy", f"exception:{ex['id']}", "HIGH", f"exception for {ex['id']} expired on {exp} (owner {ex['owner']})",
                                 "policy/gate.yaml", blocking=True, why="expired exceptions block until renewed or the issue is fixed"))
        else:
            active[ex["id"]] = ex

    for f in findings:
        if f.source == "secret":
            f.blocking, f.why = block_secrets, "a secret in the code is treated as already leaked"
        elif f.source == "code":
            f.blocking = SEV_RANK.get(f.severity, 0) >= code_min
            f.why = f"code findings at {rules.get('code_min_severity', 'HIGH')} or above block"
        elif f.source == "vuln":
            f.blocking = f.severity in vuln_sevs and (f.fixable or not only_fixable)
            f.why = f"{'/'.join(sorted(vuln_sevs))} vulnerabilities" + (" with a fix available" if only_fixable else "") + " block"
        elif f.source == "iac":
            f.blocking = SEV_RANK.get(f.severity, 0) >= iac_min
            f.why = f"infrastructure misconfigurations at {rules.get('iac_min_severity', 'MEDIUM')} or above block"
        if f.blocking and f.id in active:
            ex = active[f.id]
            f.blocking, f.waived_by = False, f"{ex['owner']} until {ex['expires']}: {ex['reason']}"

    all_f = findings + extra
    counts: dict[str, int] = {}
    for f in all_f:
        counts[f.source] = counts.get(f.source, 0) + 1
    return Report("BLOCK" if any(f.blocking for f in all_f) else "PASS", all_f, counts)


def load_inputs(semgrep=None, gitleaks=None, trivy=None, checkov=None) -> list[Finding]:
    def load(p):
        with open(p, encoding="utf-8") as fh:
            text = fh.read().strip()
        return json.loads(text) if text else {}

    found: list[Finding] = []
    if semgrep:
        found += parse_sarif(load(semgrep), "code")
    if gitleaks:
        found += parse_sarif(load(gitleaks), "secret")
    if trivy:
        found += parse_trivy(load(trivy))
    if checkov:
        found += parse_checkov(load(checkov))
    return found


def load_policy(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


LABEL = {"code": "Code (SAST)", "secret": "Secrets", "vuln": "Vulnerabilities", "iac": "Infrastructure config", "policy": "Gate policy"}


def markdown(rep: Report) -> str:
    icon = "✅" if rep.decision == "PASS" else "⛔"
    lines = [f"## {icon} Release gate: {rep.decision}", ""]
    lines.append("| Check | Findings | Blocking |")
    lines.append("|---|---|---|")
    for src in ("code", "secret", "vuln", "iac", "policy"):
        n = sum(1 for f in rep.findings if f.source == src)
        b = sum(1 for f in rep.blocking if f.source == src)
        if n or src != "policy":
            lines.append(f"| {LABEL[src]} | {n} | {'**' + str(b) + '**' if b else '0'} |")
    if rep.blocking:
        lines += ["", "### What must be fixed", "", "| Check | ID | Severity | Where | Detail |", "|---|---|---|---|---|"]
        for f in rep.blocking:
            lines.append(f"| {LABEL[f.source]} | `{f.id}` | {f.severity} | `{f.location}` | {f.title} |")
    waived = [f for f in rep.findings if f.waived_by]
    if waived:
        lines += ["", "### Accepted risk (time-limited exceptions)", ""]
        lines += [f"- `{f.id}` ({f.severity}): {f.waived_by}" for f in waived]
    return "\n".join(lines)
