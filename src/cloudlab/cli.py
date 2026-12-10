"""cloudlab-scan: scan, explain, score against ground truth, compare with Prowler, remediate.

Exit codes: 0 ok, 1 error / refused, 2 --fail-on threshold reached.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from cloudlab import __version__
from cloudlab.core.check import CIS_VERSION, Check, load_checks
from cloudlab.core.models import Finding, Severity, Status

DEFAULT_REGION = "us-east-1"
console = Console(stderr=False)
err = Console(stderr=True)


# --------------------------------------------------------------------------- helpers
def _session(profile: str | None, region: str) -> Any:
    import boto3

    return boto3.Session(profile_name=profile, region_name=region)


def _select(checks: list[Check], ids: Sequence[str] | None) -> list[Check]:
    if not ids:
        return checks
    known = {c.id: c for c in checks}
    unknown = [i for i in ids if i not in known]
    if unknown:
        raise SystemExit(f"unknown check id(s): {', '.join(unknown)} (see: cloudlab-scan list-checks)")
    return [known[i] for i in ids]


def _write_json(path: str | None, data: Any) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")


def _write_text(path: str | None, text: str) -> None:
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")


# ------------------------------------------------------------------------------ scan
def cmd_scan(args: argparse.Namespace) -> int:
    from cloudlab.core.context import ScanContext
    from cloudlab.report import html, json_report, sarif, terminal
    from cloudlab.scanner import run_scan

    regions = args.region or [os.environ.get("AWS_REGION") or DEFAULT_REGION]
    ctx = ScanContext(_session(args.profile, regions[0]), regions)
    checks = _select(load_checks(), args.check)
    err.print(f"Scanning account {ctx.account_id} in {', '.join(ctx.regions)} with {len(checks)} checks")
    with err.status("starting") as status:
        result = run_scan(ctx, checks, progress=lambda c: status.update(f"running {c.id}"))

    formats = set(args.format)
    prefix = Path(args.out)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    if "terminal" in formats:
        terminal.render(result, console, show_passing=args.show_passing)
    written = []
    if "json" in formats:
        written.append(json_report.write(result, prefix.with_suffix(".json")))
    if "sarif" in formats:
        written.append(sarif.write(result, prefix.with_suffix(".sarif")))
    if "html" in formats:
        written.append(html.write(result, prefix.with_suffix(".html")))
    for path in written:
        err.print(f"wrote {path}")

    if args.fail_on:
        threshold = Severity(args.fail_on).order
        by_id = {c.id: c for c in checks}
        worst = [
            f
            for f in result.findings
            if f.status is Status.FAIL and by_id[f.check_id].severity.order <= threshold
        ]
        if worst:
            err.print(f"[red]{len(worst)} finding(s) at or above {args.fail_on}[/]")
            return 2
    return 0


# ----------------------------------------------------------------------- list/explain
def cmd_list_checks(args: argparse.Namespace) -> int:
    checks = sorted(load_checks(), key=lambda c: (c.severity.order, c.service, c.id))
    if args.format == "json":
        print(json.dumps([c.metadata() for c in checks], indent=2))
        return 0
    if args.format == "markdown":
        print(f"| Check | Severity | {CIS_VERSION} | Auto-fix | Title |")
        print("|---|---|---|---|---|")
        for c in checks:
            cis = ", ".join(c.cis) or "custom"
            fix = "yes" if c.auto_remediation else "-"
            print(f"| `{c.id}` | {c.severity.value} | {cis} | {fix} | {c.title} |")
        return 0
    table = Table(title=f"{len(checks)} checks", header_style="bold")
    for col in ("Check", "Severity", "CIS v3.0.0", "Auto-fix", "Title"):
        table.add_column(col)
    for c in checks:
        table.add_row(
            c.id, c.severity.value, ", ".join(c.cis) or "-", "yes" if c.auto_remediation else "-", c.title
        )
    console.print(table)
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    check = _select(load_checks(), [args.check_id])[0]
    if not args.scan:
        meta = check.metadata()
        print(f"{check.id}: {check.title}")
        print(f"severity: {meta['severity']}   {CIS_VERSION}: {', '.join(meta['cis']) or 'custom'}")
        if meta["references"]:
            print("also maps to: " + ", ".join(meta["references"]))
        print(f"\nWhy it matters:\n  {check.rationale}\n\nHow to fix:\n  {check.recommendation}")
        print(f"\nAutomatic fix: {'yes' if check.auto_remediation else 'no'}")
        return 0
    from cloudlab.report import json_report

    _, findings = json_report.load(Path(args.scan))
    hits = [f for f in findings if f.check_id == check.id and f.status is not Status.PASS]
    if not hits:
        print(f"No FAIL/ERROR findings for {check.id} in {args.scan}")
    for finding in hits:
        print(check.explain(finding) + "\n" + "-" * 92)
    return 0


# ------------------------------------------------------------------- score / compare
def _score(args: argparse.Namespace) -> tuple[dict[str, Any], list[Finding], Any, Any]:
    from cloudlab.groundtruth import scoring
    from cloudlab.report import json_report

    data, findings = json_report.load(Path(args.scan))
    truth = scoring.GroundTruth.load(args.ground_truth)
    triage = scoring.load_triage(args.triage)
    skip = truth.existing_account_skips() if args.existing_account else ()
    return data, findings, truth, scoring.score(findings, truth, data["account_id"], triage, skip=skip)


def cmd_score(args: argparse.Namespace) -> int:
    from cloudlab.groundtruth import scoring

    _, _, _, report = _score(args)
    text = scoring.to_markdown(report)
    print(text)
    _write_text(args.markdown, text)
    _write_json(args.json, scoring.to_dict(report))
    if not report.metrics["final"]:
        err.print(
            f"[yellow]{len(report.unlabeled)} unlabeled FAIL finding(s): triage them in {args.triage} "
            "before quoting these numbers.[/]"
        )
    return 0


def cmd_compare_prowler(args: argparse.Namespace) -> int:
    from cloudlab.benchmark import prowler

    data, findings, truth, ours = _score(args)
    theirs = prowler.load_ocsf(args.prowler)
    if not theirs:
        err.print("[red]no findings in the Prowler output - did the scan run?[/]")
        return 1
    comparison = prowler.compare(
        truth, ours, theirs, prowler.load_mapping(args.mapping), data["account_id"], our_findings=findings
    )
    text = prowler.to_markdown(comparison)
    print(text)
    _write_text(args.markdown, text)
    _write_json(args.json, {"schema": "cloudlab.prowler-compare/v1", **comparison.to_dict()})
    return 0


# ------------------------------------------------------------------------- remediate
def cmd_remediate(args: argparse.Namespace) -> int:
    from cloudlab.core.context import ScanContext
    from cloudlab.remediator import policy, tags
    from cloudlab.remediator.settings import Settings
    from cloudlab.report import json_report

    data, findings = json_report.load(Path(args.scan))
    region = data["regions"][0] if data.get("regions") else DEFAULT_REGION
    ctx = ScanContext(_session(args.profile, region), data.get("regions") or [region])
    if ctx.account_id != data["account_id"]:
        err.print(
            f"[red]Refusing: the scan is from account {data['account_id']}, "
            f"but these credentials are for {ctx.account_id}.[/]"
        )
        return 1
    if args.apply and args.expect_account != ctx.account_id:
        err.print(
            "[red]Refusing to --apply: pass --expect-account "
            f"{ctx.account_id} to confirm this is the lab account.[/]"
        )
        return 1

    env = dict(
        os.environ,
        CLOUDLAB_MODE="enforce" if args.apply else "dry-run",
        CLOUDLAB_REQUIRED_TAG=args.required_tag,
    )
    settings = Settings.from_env(env)
    checks = {c.id: c for c in load_checks()}
    wanted = set(args.check or [])
    targets = [
        f
        for f in findings
        if f.status is Status.FAIL
        and checks[f.check_id].auto_remediation
        and (not wanted or f.check_id in wanted)
        and (
            not args.resource
            or any(fnmatch.fnmatchcase(v or "", args.resource) for v in (f.resource_id, f.resource_name))
        )
    ]
    now = datetime.now(UTC)
    table = Table(title=f"Remediation ({settings.mode})", header_style="bold")
    for col in ("Check", "Resource", "Decision", "Result"):
        table.add_column(col, overflow="fold")
    log = []
    for f in targets:
        kind = tags.KIND_BY_RESOURCE_TYPE.get(f.resource_type)
        resource = f.resource_arn if kind == "cloudtrail-trail" else f.resource_id
        record: dict[str, Any] = {
            "record_type": "cloudlab.cli-remediation/v1",
            "time": now.isoformat(),
            "mode": settings.mode,
            "check_id": f.check_id,
            "resource": f.display_name,
            "resource_id": f.resource_id,
        }
        if kind is None or resource is None:
            record.update(outcome="skipped", reason=f"no tag lookup for {f.resource_type}")
        else:
            try:
                client_region = f.region if f.region != "global" else ctx.home_region
                found = tags.fetch(kind, ctx.client(tags.SERVICE_FOR_KIND[kind], client_region), resource)
            except Exception as exc:
                found = None
                record["tag_error"] = f"{type(exc).__name__}: {exc}"
            decision = policy.evaluate(found, settings, now)
            record["reason"] = decision.reason
            if not decision.act and decision.exception_until and args.ignore_exceptions:
                # Exceptions stop the *automatic* remediator from fighting Terraform. A person
                # running this command with --ignore-exceptions has decided otherwise; scope
                # (the lab tag) is still enforced above.
                decision = policy.Decision(True, f"{decision.reason} - overridden by --ignore-exceptions")
                record.update(reason=decision.reason, exception_overridden=True)
            if not decision.act:
                record["outcome"] = "skipped"
            else:
                try:
                    result = checks[f.check_id].remediate(ctx, f, dry_run=settings.dry_run)
                    record["fix"] = result.to_dict()
                    record["outcome"] = (
                        "no-op"
                        if not result.changed
                        else ("would-remediate" if settings.dry_run else "remediated")
                    )
                except NotImplementedError as exc:
                    record.update(outcome="not-implemented", reason=str(exc))
                except Exception as exc:
                    record.update(outcome="failed", reason=f"{type(exc).__name__}: {exc}")
        log.append(record)
        detail = (record.get("fix") or {}).get("detail") or record.get("reason", "")
        table.add_row(f.check_id, escape(f.display_name), record["outcome"], escape(detail))
    console.print(table)
    if not targets:
        console.print("No auto-remediable FAIL findings matched.")
    if args.log:
        Path(args.log).parent.mkdir(parents=True, exist_ok=True)
        with Path(args.log).open("a", encoding="utf-8") as fh:
            for record in log:
                fh.write(json.dumps(record, default=str) + "\n")
        err.print(f"appended {len(log)} record(s) to {args.log}")
    if not args.apply:
        err.print("Dry run: nothing was changed. Re-run with --apply --expect-account <id> to fix.")
    return 1 if any(r["outcome"] == "failed" for r in log) else 0


# ------------------------------------------------------------------------------ main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloudlab-scan", description="AWS security scanner for the cloudlab lab."
    )
    p.add_argument("--version", action="version", version=f"cloudlab {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan an account")
    s.add_argument("--profile", help="AWS profile (use the read-only scanner role)")
    s.add_argument("--region", action="append", help=f"region to scan (repeatable, default {DEFAULT_REGION})")
    s.add_argument("--check", action="append", help="run only this check id (repeatable)")
    s.add_argument(
        "--format",
        nargs="+",
        default=["terminal", "json", "sarif", "html"],
        choices=["terminal", "json", "sarif", "html"],
    )
    s.add_argument("--out", default="reports/scan", help="output path prefix (default reports/scan)")
    s.add_argument("--show-passing", action="store_true")
    s.add_argument("--fail-on", choices=[x.value for x in Severity], help="exit 2 if a FAIL is this severe")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("list-checks", help="list available checks")
    s.add_argument("--format", choices=["table", "markdown", "json"], default="table")
    s.set_defaults(func=cmd_list_checks)

    s = sub.add_parser("explain", help="explain a check, or its findings in a scan")
    s.add_argument("check_id")
    s.add_argument("--scan", help="scan JSON to explain findings from")
    s.set_defaults(func=cmd_explain)

    for name, func, helptext in (
        ("score", cmd_score, "detection rate and false positives vs ground truth"),
        ("compare-prowler", cmd_compare_prowler, "compare against Prowler JSON-OCSF output"),
    ):
        s = sub.add_parser(name, help=helptext)
        s.add_argument("--scan", required=True, help="cloudlab scan JSON")
        s.add_argument("--ground-truth", default="ground-truth.yaml")
        s.add_argument("--triage", default="benchmarks/triage.yaml")
        s.add_argument("--markdown", help="also write the markdown table here")
        s.add_argument("--json", help="also write machine-readable results here")
        s.add_argument(
            "--existing-account",
            action="store_true",
            help="the lab ran with existing_account_mode = true: leave out the issues it does not plant",
        )
        if name == "compare-prowler":
            s.add_argument("--prowler", nargs="+", required=True, help="Prowler *.ocsf.json file(s)")
            s.add_argument("--mapping", default="benchmarks/prowler-mapping.yaml")
        s.set_defaults(func=func)

    s = sub.add_parser("remediate", help="fix FAIL findings from a scan (dry-run unless --apply)")
    s.add_argument("--scan", required=True)
    s.add_argument("--profile", help="AWS profile with write access to the lab resources")
    s.add_argument("--check", action="append", help="only this check id (repeatable)")
    s.add_argument("--resource", help="only resources whose id or name matches this glob")
    s.add_argument("--required-tag", default="lab=true", help="only touch resources with this tag")
    s.add_argument(
        "--ignore-exceptions",
        action="store_true",
        help="also fix resources with a live cloudlab:exception-until tag (scope is still enforced)",
    )
    s.add_argument("--apply", action="store_true", help="actually change things")
    s.add_argument("--expect-account", help="required with --apply: the account id you mean to change")
    s.add_argument("--log", default="reports/remediation.jsonl", help="append audit records here")
    s.set_defaults(func=cmd_remediate)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        from botocore.exceptions import BotoCoreError, ClientError

        if isinstance(exc, ClientError | BotoCoreError):
            err.print(f"[red]AWS error:[/] {escape(str(exc))}")
            return 1
        raise


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
