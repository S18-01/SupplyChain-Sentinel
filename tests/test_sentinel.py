import datetime as dt
import json
import os
import re
import sys

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)

from app.main import NOTES, app  # noqa: E402
from sentinel import dora, gate  # noqa: E402
from sentinel.__main__ import main as cli  # noqa: E402

POLICY = gate.load_policy("policy/gate.yaml")


def inputs(kind):
    return gate.load_inputs(f"fixtures/{kind}/semgrep.sarif", f"fixtures/{kind}/gitleaks.sarif",
                            f"fixtures/{kind}/trivy.json", f"fixtures/{kind}/checkov.json")


def yaml_docs(path):
    with open(path, encoding="utf-8") as fh:
        return [d for d in yaml.safe_load_all(fh) if d]


# ---------------- release gate ----------------
def test_clean_change_passes_with_waived_exception():
    rep = gate.evaluate(inputs("clean"), POLICY, today=dt.date(2026, 12, 1))
    assert rep.decision == "PASS"
    assert [f.id for f in rep.findings if f.waived_by] == ["CKV_DOCKER_7"]


def test_risky_change_blocked_on_every_category():
    rep = gate.evaluate(inputs("bad"), POLICY, today=dt.date(2026, 12, 1))
    assert rep.decision == "BLOCK"
    assert {f.source for f in rep.blocking} == {"code", "secret", "vuln", "iac"}
    assert len(rep.blocking) == 8


def test_expired_exception_blocks():
    rep = gate.evaluate(inputs("clean"), POLICY, today=dt.date(2027, 7, 1))
    assert rep.decision == "BLOCK"
    ids = {f.id for f in rep.blocking}
    assert "exception:CKV_DOCKER_7" in ids and "CKV_DOCKER_7" in ids


def test_exception_without_owner_is_rejected():
    pol = {**POLICY, "exceptions": [{"id": "CKV_DOCKER_7", "reason": "x", "expires": "2030-01-01"}]}
    rep = gate.evaluate(inputs("clean"), pol)
    assert rep.decision == "BLOCK" and any("missing owner" in f.title for f in rep.blocking)


def test_unfixable_vulns_do_not_block_but_are_reported():
    f = gate.Finding("vuln", "CVE-X", "CRITICAL", "pkg", fixable=False)
    rep = gate.evaluate([f], POLICY)
    assert rep.decision == "PASS" and rep.counts["vuln"] == 1
    strict = {**POLICY, "block": {**POLICY["block"], "vulnerabilities": {"severities": ["CRITICAL"], "only_fixable": False}}}
    assert gate.evaluate([gate.Finding("vuln", "CVE-X", "CRITICAL", "pkg", fixable=False)], strict).decision == "BLOCK"


def test_low_severity_code_findings_do_not_block():
    rep = gate.evaluate([gate.Finding("code", "r", "MEDIUM", "t")], POLICY)
    assert rep.decision == "PASS"


def test_checkov_single_framework_dict_form():
    doc = {"check_type": "kubernetes", "results": {"failed_checks": [{"check_id": "CKV_K8S_8", "check_name": "Liveness", "severity": "LOW"}]}}
    fs = gate.parse_checkov(doc)
    assert fs[0].id == "CKV_K8S_8" and fs[0].severity == "LOW"
    assert gate.evaluate(fs, POLICY).decision == "PASS"  # LOW is under the MEDIUM IaC bar


def test_empty_report_files_are_tolerated(tmp_path):
    p = tmp_path / "empty.json"
    p.write_text("")
    assert gate.load_inputs(trivy=str(p)) == []


def test_cli_exit_codes_and_outputs(tmp_path):
    summary, out = tmp_path / "summary.md", tmp_path / "gate.json"
    args = ["gate", "--semgrep", "fixtures/bad/semgrep.sarif", "--gitleaks", "fixtures/bad/gitleaks.sarif",
            "--trivy", "fixtures/bad/trivy.json", "--checkov", "fixtures/bad/checkov.json", "--summary", str(summary), "--json", str(out)]
    assert cli(args) == 1
    assert "BLOCK" in summary.read_text()
    assert json.loads(out.read_text())["decision"] == "BLOCK"


# ---------------- DORA ----------------
def test_dora_math():
    ds = [
        {"commit_at": "2026-11-01T09:00:00Z", "finished_at": "2026-11-01T10:00:00Z", "ok": True},
        {"commit_at": "2026-11-02T09:00:00Z", "finished_at": "2026-11-02T09:30:00Z", "ok": False},
        {"commit_at": "2026-11-02T09:40:00Z", "finished_at": "2026-11-02T10:00:00Z", "ok": True},
        {"commit_at": "2026-11-03T08:00:00Z", "finished_at": "2026-11-03T10:00:00Z", "ok": True},
    ]
    m = dora.compute(ds)
    assert m["change_failure_rate"]["rate"] == 0.25
    assert m["time_to_restore_hours"]["median"] == 0.5
    assert m["lead_time_hours"]["median"] == 1.0
    assert m["deployment_frequency"]["per_day"] == 1.5


def test_dora_fixture_bands():
    m = dora.compute(json.load(open("fixtures/deploys.json")))
    assert m["deployment_frequency"]["band"] == "Elite" and m["lead_time_hours"]["band"] == "Elite"
    assert dora.compute([]) == {"deploys": 0}


# ---------------- the service ----------------
@pytest.fixture
def client():
    NOTES.clear()
    return app.test_client()


def test_service_crud_and_headers(client):
    r = client.post("/api/notes", json={"title": "Ship it", "text": "safely"})
    assert r.status_code == 201
    nid = r.json["id"]
    assert client.get(f"/api/notes/{nid}").json["title"] == "Ship it"
    assert client.delete(f"/api/notes/{nid}").status_code == 204
    h = client.get("/healthz")
    assert h.json["status"] == "ok" and h.headers["X-Content-Type-Options"] == "nosniff"


@pytest.mark.parametrize("title", ["", "x" * 121, "<script>alert(1)</script>", "a\nb"])
def test_service_rejects_bad_titles(client, title):
    assert client.post("/api/notes", json={"title": title}).status_code == 400


def test_service_rejects_oversized_body(client):
    assert client.post("/api/notes", data="x" * 20000, content_type="application/json").status_code == 413


# ---------------- deployment hardening ----------------
def test_deployment_is_hardened():
    dep = yaml_docs("k8s/app/deployment.yaml")[0]
    pod = dep["spec"]["template"]["spec"]
    c = pod["containers"][0]
    assert re.fullmatch(r"ghcr\.io/s18-01/supplychain-sentinel@sha256:[0-9a-f]{64}", c["image"])
    sc = c["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True and sc["runAsNonRoot"] is True
    assert sc["capabilities"]["drop"] == ["ALL"] and sc["seccompProfile"]["type"] == "RuntimeDefault"
    assert pod["automountServiceAccountToken"] is False and pod["securityContext"]["runAsUser"] >= 10000
    assert c["resources"]["limits"] and c["readinessProbe"] and c["livenessProbe"]


def test_namespace_enforces_restricted_pod_security():
    ns = yaml_docs("k8s/app/namespace.yaml")[0]
    assert ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"


def test_default_deny_network_policy():
    docs = yaml_docs("k8s/app/networkpolicy.yaml")
    deny = next(d for d in docs if d["metadata"]["name"] == "default-deny")
    assert deny["spec"]["podSelector"] == {} and set(deny["spec"]["policyTypes"]) == {"Ingress", "Egress"}


def test_signature_policy_trusts_only_this_pipeline():
    pol = yaml_docs("k8s/policies/verify-signature.yaml")[0]
    assert pol["spec"]["validationFailureAction"] == "Enforce"
    entry = pol["spec"]["rules"][0]["verifyImages"][0]["attestors"][0]["entries"][0]["keyless"]
    assert entry["issuer"] == "https://token.actions.githubusercontent.com"
    assert entry["subject"].endswith("/.github/workflows/pipeline.yml@refs/heads/main")
    assert os.path.exists(".github/workflows/pipeline.yml")


def test_proof_manifests_fail_only_for_the_intended_reason():
    pod = yaml_docs("k8s/tests/unsigned-pod.yaml")[0]
    sc = pod["spec"]["containers"][0]["securityContext"]
    assert sc["allowPrivilegeEscalation"] is False and pod["spec"]["securityContext"]["runAsNonRoot"] is True
    dep = yaml_docs("k8s/tests/by-tag-deployment.yaml")[0]
    assert "@sha256:" not in dep["spec"]["template"]["spec"]["containers"][0]["image"]


def test_dockerfile_runs_as_non_root_with_healthcheck():
    text = open("Dockerfile").read()
    assert re.search(r"^USER 65532$", text, re.M) and "HEALTHCHECK" in text
    assert "ADD " not in text


# ---------------- pipeline wiring ----------------
def test_pipeline_wiring():
    wf = yaml_docs(".github/workflows/pipeline.yml")[0]
    jobs = wf["jobs"]
    assert wf["permissions"] == {"contents": "read"}
    assert set(jobs["gate"]["needs"]) == {"test", "scan-source", "build"}
    assert jobs["publish"]["needs"] == "gate" and jobs["deploy"]["needs"] == "publish"
    assert jobs["publish"]["permissions"]["id-token"] == "write"
    assert "main" in jobs["publish"]["if"]
    uses = [s["uses"] for j in jobs.values() for s in j.get("steps", []) if "uses" in s]
    assert all("@" in u and not u.endswith(("@main", "@master")) for u in uses)
    steps = " ".join(s.get("run", "") for s in jobs["deploy"]["steps"])
    assert "unsigned-pod.yaml" in steps and "by-tag-deployment.yaml" in steps
