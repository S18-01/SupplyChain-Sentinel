"""DORA metrics: how fast and how safely this pipeline ships.

  Deployment frequency   successful production deploys per day
  Lead time for changes  commit time → running in production (median)
  Change failure rate    share of deploys that failed or needed a fix
  Time to restore        failed deploy → next good deploy (median)

Source: a deploy log (fixtures/deploys.json), or live from this repo's GitHub
Actions history (--live, needs GITHUB_TOKEN). Bands follow the Elite / High /
Medium / Low tiers used in Google's State of DevOps (DORA) reports.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import statistics
import urllib.request
from typing import Any

ISO = "%Y-%m-%dT%H:%M:%SZ"


def _t(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, ISO).replace(tzinfo=dt.timezone.utc)


def _band_freq(per_day: float) -> str:
    return "Elite" if per_day >= 1 else "High" if per_day >= 1 / 7 else "Medium" if per_day >= 1 / 30 else "Low"


def _band_hours(h: float, elite: float, high: float, medium: float) -> str:
    return "Elite" if h < elite else "High" if h < high else "Medium" if h < medium else "Low"


def _band_cfr(r: float) -> str:
    return "Elite" if r <= 0.05 else "High" if r <= 0.10 else "Medium" if r <= 0.15 else "Low"


def compute(deploys: list[dict[str, Any]]) -> dict[str, Any]:
    """deploys: [{"commit_at": iso, "finished_at": iso, "ok": bool}], any order."""
    ds = sorted(deploys, key=lambda d: d["finished_at"])
    if not ds:
        return {"deploys": 0}
    first, last = _t(ds[0]["finished_at"]), _t(ds[-1]["finished_at"])
    days = max(1.0, (last - first).total_seconds() / 86400)
    good = [d for d in ds if d["ok"]]
    failed = [d for d in ds if not d["ok"]]

    lead_h = [(_t(d["finished_at"]) - _t(d["commit_at"])).total_seconds() / 3600 for d in good]
    restore_h = []
    for f in failed:
        nxt = next((g for g in good if g["finished_at"] > f["finished_at"]), None)
        if nxt:
            restore_h.append((_t(nxt["finished_at"]) - _t(f["finished_at"])).total_seconds() / 3600)

    per_day = len(good) / days
    lead = statistics.median(lead_h) if lead_h else 0.0
    cfr = len(failed) / len(ds)
    mttr = statistics.median(restore_h) if restore_h else 0.0
    return {
        "deploys": len(ds), "days": round(days, 1),
        "deployment_frequency": {"per_day": round(per_day, 2), "band": _band_freq(per_day)},
        "lead_time_hours": {"median": round(lead, 2), "band": _band_hours(lead, 24, 24 * 7, 24 * 30)},
        "change_failure_rate": {"rate": round(cfr, 3), "band": _band_cfr(cfr)},
        "time_to_restore_hours": {"median": round(mttr, 2), "band": _band_hours(mttr, 1, 24, 24 * 7)},
    }


def from_github(repo: str, workflow: str = "pipeline.yml", token: str | None = None, limit: int = 100) -> list[dict[str, Any]]:  # pragma: no cover - network
    token = token or os.environ.get("GITHUB_TOKEN", "")
    url = f"https://api.github.com/repos/{repo}/actions/workflows/{workflow}/runs?branch=main&event=push&per_page={limit}"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=20) as r:  # nosec B310 - fixed https GitHub API URL
        runs = json.load(r)["workflow_runs"]
    out = []
    for run in runs:
        if run.get("status") != "completed" or run.get("conclusion") not in ("success", "failure"):
            continue
        out.append({"commit_at": run["head_commit"]["timestamp"].replace("+00:00", "Z"), "finished_at": run["updated_at"], "ok": run["conclusion"] == "success"})
    return out


def markdown(m: dict[str, Any]) -> str:
    if not m.get("deploys"):
        return "No deploys yet."
    return "\n".join([
        f"## DORA metrics ({m['deploys']} deploys over {m['days']} days)", "",
        "| Metric | Value | Band |", "|---|---|---|",
        f"| Deployment frequency | {m['deployment_frequency']['per_day']} / day | {m['deployment_frequency']['band']} |",
        f"| Lead time for changes | {m['lead_time_hours']['median']} h (median) | {m['lead_time_hours']['band']} |",
        f"| Change failure rate | {m['change_failure_rate']['rate'] * 100:.1f}% | {m['change_failure_rate']['band']} |",
        f"| Time to restore | {m['time_to_restore_hours']['median']} h (median) | {m['time_to_restore_hours']['band']} |",
    ])
