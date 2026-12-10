#!/usr/bin/env python3
"""Which planted issues does Checkov catch in the Terraform, before anything is deployed?

Joins Checkov's JSON for terraform/vulnerable with the `iac` field of each issue in
ground-truth.yaml: an issue counts as caught when one of its listed Checkov IDs FAILED
on its Terraform resource. Issues with no `iac` field are not expressible in Terraform
(planted by scripts/plant.py, or the absence of a resource) and are counted separately.

    checkov -d terraform/vulnerable --framework terraform -o json > reports/checkov-vulnerable.json
    python scripts/iac_coverage.py reports/checkov-vulnerable.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]


INSTANCE_KEY = re.compile(r"(\[[^\]]*\])+$")


def address(resource: str) -> str:
    """`aws_x.y[0]` / `aws_x.y["k"]` (count / for_each instances) -> `aws_x.y`."""
    return INSTANCE_KEY.sub("", resource)


def failed_by_resource(checkov: Any) -> dict[str, set[str]]:
    reports = checkov if isinstance(checkov, list) else [checkov]
    out: dict[str, set[str]] = {}
    for rep in reports:
        if rep.get("check_type") not in (None, "terraform"):
            continue
        for f in rep.get("results", {}).get("failed_checks", []):
            out.setdefault(address(f["resource"]), set()).add(f["check_id"])
    return out


def coverage(truth: dict[str, Any], failed: dict[str, set[str]]) -> list[dict[str, Any]]:
    rows = []
    for issue in truth["issues"]:
        iac = issue.get("iac")
        if not iac:
            rows.append(
                {
                    "id": issue["id"],
                    "title": issue["title"],
                    "category": issue["category"],
                    "resource": None,
                    "expected": [],
                    "failed": [],
                    "caught": None,
                }
            )
            continue
        fails = sorted(failed.get(iac["resource"], set()))
        expected = list(iac.get("checkov") or [])
        rows.append(
            {
                "id": issue["id"],
                "title": issue["title"],
                "category": issue["category"],
                "resource": iac["resource"],
                "expected": expected,
                "failed": fails,
                "caught": bool(set(expected) & set(fails)),
            }
        )
    return rows


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("checkov_json", type=Path)
    p.add_argument("--ground-truth", type=Path, default=ROOT / "ground-truth.yaml")
    p.add_argument("--json", type=Path, help="also write rows + summary here")
    args = p.parse_args(argv)

    rows = coverage(
        yaml.safe_load(args.ground_truth.read_text()),
        failed_by_resource(json.loads(args.checkov_json.read_text())),
    )
    print(
        "| Issue | Category | Terraform resource | Checkov IDs that describe it | Caught |\n|---|---|---|---|---|"
    )
    for r in rows:
        caught = "n/a (not in IaC)" if r["caught"] is None else ("yes" if r["caught"] else "**no**")
        print(
            f"| {r['id']} | {r['category']} | {r['resource'] or '-'} | {', '.join(r['expected']) or '-'} | {caught} |"
        )
    planted = [r for r in rows if r["category"] == "planted"]
    in_iac = [r for r in planted if r["caught"] is not None]
    caught = [r for r in in_iac if r["caught"]]
    summary = {
        "planted": len(planted),
        "planted_in_iac": len(in_iac),
        "planted_caught_by_checkov": len(caught),
    }
    print(
        f"\nPlanted issues caught by Checkov before deploy: {len(caught)}/{len(in_iac)} expressible in Terraform "
        f"({len(caught)}/{len(planted)} of all planted)."
    )
    if args.json:
        args.json.write_text(
            json.dumps({"summary": summary, "rows": rows}, indent=2) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
