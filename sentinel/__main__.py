"""sentinel command line.

  python -m sentinel gate --semgrep S --gitleaks G --trivy T --checkov C   one release decision (exit 1 = BLOCK)
  python -m sentinel dora [--live --repo owner/name]                       DORA metrics
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import dora, gate


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gate")
    g.add_argument("--policy", default="policy/gate.yaml")
    for name in ("semgrep", "gitleaks", "trivy", "checkov"):
        g.add_argument(f"--{name}")
    g.add_argument("--json", help="write the decision as JSON here")
    g.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY"), help="append the markdown report here")
    d = sub.add_parser("dora")
    d.add_argument("--deploys", default="fixtures/deploys.json")
    d.add_argument("--live", action="store_true")
    d.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "S18-01/SupplyChain-Sentinel"))
    a = ap.parse_args(argv)

    if a.cmd == "gate":
        rep = gate.evaluate(gate.load_inputs(a.semgrep, a.gitleaks, a.trivy, a.checkov), gate.load_policy(a.policy))
        md = gate.markdown(rep)
        print(md)
        if a.summary:
            with open(a.summary, "a", encoding="utf-8") as fh:
                fh.write(md + "\n")
        if a.json:
            with open(a.json, "w", encoding="utf-8") as fh:
                json.dump(rep.to_dict(), fh, indent=2)
        return 0 if rep.decision == "PASS" else 1

    if a.cmd == "dora":
        deploys = dora.from_github(a.repo) if a.live else json.load(open(a.deploys, encoding="utf-8"))
        print(dora.markdown(dora.compute(deploys)))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
