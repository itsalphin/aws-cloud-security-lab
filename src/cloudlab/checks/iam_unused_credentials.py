from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import GLOBAL_REGION, Finding, Severity


class IamUnusedCredentials(Check):
    id = "iam_unused_credentials"
    title = "Unused IAM credentials must be removed or disabled"
    service = "iam"
    resource_type = "AWS::IAM::User"
    severity = Severity.MEDIUM
    cis = ("1.11", "1.12")
    references = ("AWS FSBP IAM.22",)
    rationale = (
        "Credentials nobody uses are pure risk: they leak from old laptops, CI logs and "
        "dotfiles, and nobody notices when an attacker starts using them. CIS 1.11 flags "
        "access keys created alongside a console password and never used; CIS 1.12 flags "
        "credentials unused for 45+ days."
    )
    recommendation = (
        "Delete never-used access keys, deactivate keys and passwords unused for 45 days, "
        "and prefer short-lived credentials (aws login / IAM Identity Center / roles)."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        stale = timedelta(days=ctx.config.stale_credential_days)
        try:
            users = inv.users(ctx)
        except ClientError as exc:
            yield self.errored("users", exc, region=GLOBAL_REGION)
            return
        for user in users:
            name = user["UserName"]
            common = {"region": GLOBAL_REGION, "arn": user["Arn"], "name": name}
            try:
                profile = inv.login_profile(ctx, name)
                keys = [k for k in inv.access_keys(ctx, name) if k.get("Status") == "Active"]
                reasons: list[str] = []
                for key in keys:
                    key_id = key["AccessKeyId"]
                    last_used = inv.access_key_last_used(ctx, key_id)
                    if last_used is None:
                        age = (ctx.now - key["CreateDate"]).days
                        if profile is not None:
                            reasons.append(
                                f"key {key_id} never used, user also has a console password (CIS 1.11)"
                            )
                        elif ctx.now - key["CreateDate"] >= stale:
                            reasons.append(f"key {key_id} never used in {age} days (CIS 1.12)")
                    elif ctx.now - last_used >= stale:
                        reasons.append(
                            f"key {key_id} last used {(ctx.now - last_used).days} days ago (CIS 1.12)"
                        )
                if profile is not None:
                    pw_last = user.get("PasswordLastUsed")
                    since = pw_last or profile["CreateDate"]
                    if ctx.now - since >= stale:
                        what = "last used" if pw_last else "never used, created"
                        reasons.append(
                            f"console password {what} {(ctx.now - since).days} days ago (CIS 1.12)"
                        )
            except ClientError as exc:
                yield self.errored(name, exc, **common)
                continue
            if not keys and profile is None:
                continue  # no credentials at all: not applicable
            if reasons:
                yield self.failed(name, "; ".join(reasons), reasons=reasons, **common)
            else:
                yield self.passed(name, "All active credentials are in use", **common)
