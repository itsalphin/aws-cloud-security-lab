#!/usr/bin/env python3
"""Turn the files in reports/ into the tables for docs/results.md - no hand copying.

Reads (whichever exist):
  reports/scan-before.json     scan right after `make up`          (posture before)
  reports/scan-after.json      scan after `make harden`            (posture after)
  reports/score.json           cloudlab-scan score --json          (detection / false positives)
  reports/prowler-compare.json cloudlab-scan compare-prowler --json
  reports/ttr.json             scripts/measure_ttr.py
  reports/iac-coverage.json    scripts/iac_coverage.py --json

Prints markdown. With --write-docs it replaces the blocks between
`<!-- results:NAME -->` and `<!-- /results:NAME -->` in docs/results.md.
Anything not measured yet is written as "not measured yet", never guessed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
NOT_YET = "_Not measured yet._"


def _load(name: str) -> dict[str, Any] | None:
    path = REPORTS / name
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def _pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100 * n / d:.1f}%)" if d else "-"


def posture(before: dict | None, after: dict | None) -> str:
    if not before and not after:
        return NOT_YET
    lines = [
        "| | Posture score | Passing checks | Failing checks | Errored | Failed findings (crit/high/med/low) |",
        "|---|---|---|---|---|---|",
    ]
    for label, scan in (("Before (planted)", before), ("After (make harden)", after)):
        if not scan:
            lines.append(f"| {label} | not measured yet | | | | |")
            continue
        s = scan["score"]
        f = s["failed_findings_by_severity"]
        lines.append(
            f"| {label} | {s['score']}/100 | {s['passing_checks']} | {s['failing_checks']} | {s['errored_checks']} "
            f"| {f.get('critical', 0)}/{f.get('high', 0)}/{f.get('medium', 0)}/{f.get('low', 0)} |"
        )
    when = (before or after or {}).get("finished_at", "")
    return "\n".join(lines) + f"\n\nScan time (UTC): {when}"


def detection(score: dict | None) -> str:
    if not score:
        return NOT_YET
    m = score["metrics"]
    dp, da = m["detection_planted"], m["detection_all"]
    missed = [i for i in score.get("issues", []) if i.get("category") == "planted" and not i.get("detected")]
    lines = [
        "| Metric | Value |",
        "|---|---|",
        f"| Detection rate, planted issues | {_pct(dp['detected'], dp['total'])} |",
        f"| Detection rate, all labelled issues | {_pct(da['detected'], da['total'])} |",
        f"| False positives on negative controls | {m['false_positives_on_negative_controls']} |",
        f"| False positives from triage | {m['false_positives_from_triage']} |",
        f"| Precision (TP / (TP + FP) findings) | {m['precision']} |",
        f"| Unlabelled findings left untriaged | {m['untriaged_unlabeled_findings']} |",
    ]
    if missed:
        lines.append("")
        lines.append(
            "Missed planted issues: " + ", ".join(f"{i['id']} ({i.get('title', '')})" for i in missed)
        )
    return "\n".join(lines)


def prowler(cmp: dict | None) -> str:
    if not cmp:
        return NOT_YET
    rows = [r for r in cmp["issues"] if r["category"] == "planted"]
    both = sum(r["cloudlab"] and r["prowler"] for r in rows)
    only_us = [r["id"] for r in rows if r["cloudlab"] and not r["prowler"]]
    only_them = [r["id"] for r in rows if r["prowler"] and not r["cloudlab"]]
    unmapped = [r["id"] for r in rows if not r["mapped"]]
    return "\n".join(
        [
            "| Planted issues | cloudlab | Prowler 5.54.0 |",
            "|---|---|---|",
            f"| Detected | {_pct(sum(r['cloudlab'] for r in rows), len(rows))} "
            f"| {_pct(sum(r['prowler'] for r in rows), len(rows))} |",
            "",
            f"Both: {both}. Only cloudlab: {', '.join(only_us) or 'none'}. "
            f"Only Prowler: {', '.join(only_them) or 'none'}. "
            f"No equivalent Prowler check: {', '.join(unmapped) or 'none'}. "
            f'Prowler FAILs outside ground truth on resources with "cloudlab" in their name or ARN: '
            f"{cmp['summary']['prowler_fails_on_lab_resources_not_in_ground_truth']}.",
        ]
    )


def ttr(data: dict | None) -> str:
    if not data:
        return NOT_YET
    lines = [
        "| Scenario | n | TTR median s (eventTime -> fixed) | min-max | Observed median s (client) "
        "| Exposed median s (anonymous read allowed) |",
        "|---|---|---|---|---|---|",
    ]

    def median_n(s: dict | None) -> str:
        return f"{s['median']} (n={s['n']})" if s and s["n"] else "-"

    for r in data["rows"]:
        t, o = r["ttr_seconds"], r["observed_seconds"]
        if not t["n"] and not o["n"]:
            lines.append(
                f"| {r['scenario']} | 0 | not measured / not remediated ({', '.join(r['outcomes']) or 'no records'}) | | | |"
            )
            continue
        ttr_median, ttr_range = (t["median"], f"{t['min']}-{t['max']}") if t["n"] else ("-", "-")
        lines.append(
            f"| {r['scenario']} | {t['n']} | {ttr_median} | {ttr_range} | {median_n(o)} "
            f"| {median_n(r.get('exposed_seconds'))} |"
        )
    return "\n".join(lines)


def iac(data: dict | None) -> str:
    if not data:
        return NOT_YET
    s = data["summary"]
    missed = [r["id"] for r in data["rows"] if r["category"] == "planted" and r["caught"] is False]
    return (
        f"Checkov caught {s['planted_caught_by_checkov']} of {s['planted_in_iac']} planted issues that exist in "
        f"Terraform ({s['planted_caught_by_checkov']}/{s['planted']} of all planted). Not caught: {', '.join(missed) or 'none'}."
    )


def blocks() -> dict[str, str]:
    return {
        "posture": posture(_load("scan-before.json"), _load("scan-after.json")),
        "detection": detection(_load("score.json")),
        "prowler": prowler(_load("prowler-compare.json")),
        "ttr": ttr(_load("ttr.json")),
        "iac": iac(_load("iac-coverage.json")),
    }


def write_docs(path: Path, content: dict[str, str]) -> None:
    text = path.read_text(encoding="utf-8")
    for name, body in content.items():
        pattern = re.compile(rf"(<!-- results:{name} -->\n).*?(\n<!-- /results:{name} -->)", re.S)
        text, n = pattern.subn(lambda m, body=body: m.group(1) + body + m.group(2), text)
        if not n:
            print(f"warning: no results:{name} block in {path}", file=sys.stderr)
    path.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--write-docs", action="store_true", help="update docs/results.md in place")
    args = p.parse_args(argv)
    content = blocks()
    for name, body in content.items():
        print(f"## {name}\n\n{body}\n")
    if args.write_docs:
        write_docs(ROOT / "docs" / "results.md", content)
        print("updated docs/results.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
