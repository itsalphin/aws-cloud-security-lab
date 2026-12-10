#!/usr/bin/env python3
"""Time-to-remediate from the remediator's own audit records (+ the attack timings).

Pulls `cloudlab.remediation/v1` records from the Lambda's log group (or a local JSONL
file), joins them with reports/attacks-*.jsonl, and writes reports/ttr.json and
reports/ttr.md. Every number comes from those records; nothing is estimated.

  delivery_seconds  CloudTrail eventTime -> Lambda started handling the event
  ttr_seconds       CloudTrail eventTime -> fix finished (the remediation TTR)
  observed_seconds  attack API call returned -> client saw the safe state again
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from _lab import REPORTS, now, session, tf_outputs

RECORD = "cloudlab.remediation/v1"
EVENT_FOR_SCENARIO = {
    "s3-public": "PutBucketPolicy",
    "sg-world": "AuthorizeSecurityGroupIngress",
    "iam-key": "CreateAccessKey",
    "iam-admin": "AttachUserPolicy",
    "iam-inline": "PutUserPolicy",
    "imds": "ModifyInstanceMetadataOptions",
}


def fetch_records(sess, log_group: str, hours: float) -> list[dict[str, Any]]:
    logs = sess.client("logs")
    start = int((now() - timedelta(hours=hours)).timestamp() * 1000)
    records: list[dict[str, Any]] = []
    for page in logs.get_paginator("filter_log_events").paginate(
        logGroupName=log_group, startTime=start, filterPattern=f'{{ $.record_type = "{RECORD}" }}'
    ):
        for ev in page.get("events", []):
            try:
                records.append(json.loads(ev["message"]))
            except json.JSONDecodeError:
                continue
    return records


def load_jsonl(paths: list[Path]) -> list[dict[str, Any]]:
    out = []
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
    return out


def summarize(records: list[dict[str, Any]], attacks: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure function (unit-tested): per event name, stats over remediated records."""
    by_event: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        if r.get("record_type") == RECORD and r.get("event", {}).get("name"):
            by_event.setdefault(r["event"]["name"], []).append(r)
    rows = []
    for scenario, event_name in EVENT_FOR_SCENARIO.items():
        recs = by_event.get(event_name, [])
        fixed = [r for r in recs if r.get("outcome") == "remediated" and r.get("ttr_seconds") is not None]
        observed = [
            a["observed_seconds"]
            for a in attacks
            if a.get("scenario") == scenario and a.get("observed_seconds") is not None
        ]
        exposed = [  # s3-public only: until anonymous reads were denied again
            a["exposed_seconds"]
            for a in attacks
            if a.get("scenario") == scenario and a.get("exposed_seconds") is not None
        ]

        def stats(values: list[float]) -> dict[str, float | int | None]:
            if not values:
                return {"n": 0, "median": None, "min": None, "max": None}
            return {
                "n": len(values),
                "median": round(statistics.median(values), 1),
                "min": round(min(values), 1),
                "max": round(max(values), 1),
            }

        rows.append(
            {
                "scenario": scenario,
                "event": event_name,
                "records": len(recs),
                "outcomes": sorted({str(r.get("outcome")) for r in recs}),
                "ttr_seconds": stats([r["ttr_seconds"] for r in fixed]),
                "delivery_seconds": stats(
                    [r["delivery_seconds"] for r in fixed if r.get("delivery_seconds") is not None]
                ),
                "observed_seconds": stats(observed),
                "exposed_seconds": stats(exposed),
            }
        )
    return {"schema": "cloudlab.ttr/v1", "generated_at": now().isoformat(), "rows": rows}


def to_markdown(summary: dict[str, Any]) -> str:
    def cell(s: dict[str, Any] | None) -> str:
        if not s or not s["n"]:
            return "-"
        return f"{s['median']} (min {s['min']}, max {s['max']}, n={s['n']})"

    lines = [
        "| Scenario | Event | Remediator outcomes | TTR s, median (eventTime -> fixed) | Delivery s "
        "| Observed s (client) | Exposed s (anonymous read allowed) |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in summary["rows"]:
        lines.append(
            f"| {r['scenario']} | {r['event']} | {', '.join(r['outcomes']) or '-'} | {cell(r['ttr_seconds'])} "
            f"| {cell(r['delivery_seconds'])} | {cell(r['observed_seconds'])} | {cell(r.get('exposed_seconds'))} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--profile", help="profile allowed to read the remediator's log group")
    p.add_argument("--hours", type=float, default=6, help="look back this far in the logs (default 6)")
    p.add_argument("--records", type=Path, help="read audit records from this JSONL instead of CloudWatch")
    p.add_argument(
        "--attacks", type=Path, nargs="*", help="attack JSONL files (default: reports/attacks-*.jsonl)"
    )
    args = p.parse_args(argv)

    if args.records:
        records = load_jsonl([args.records])
    else:
        rem = tf_outputs("remediation")
        records = fetch_records(session(args.profile, "us-east-1"), rem["log_group_name"], args.hours)
    attacks = load_jsonl(
        args.attacks if args.attacks is not None else sorted(REPORTS.glob("attacks-*.jsonl"))
    )
    summary = summarize(records, attacks)
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / "ttr.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (REPORTS / "ttr.md").write_text(to_markdown(summary), encoding="utf-8")
    print(to_markdown(summary))
    print(
        f"{len(records)} audit record(s), {len(attacks)} attack record(s) -> reports/ttr.md, reports/ttr.json"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
