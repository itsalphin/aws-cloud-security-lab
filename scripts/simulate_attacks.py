#!/usr/bin/env python3
"""Make the risky changes the remediator watches for, on the DEMO resources only, and
time how long each takes to be reverted.

Scenarios (all on resources from terraform/vulnerable's `demo` output):
  s3-public   delete the demo bucket's Block Public Access, add a public-read statement
  sg-world    open TCP 22 to 0.0.0.0/0 on the demo security group
  iam-key     create an access key for cloudlab-demo-user (secret discarded, never shown)
  iam-admin   attach AdministratorAccess to cloudlab-demo-user (the user has no credentials)
  iam-inline  give cloudlab-demo-user an inline policy that allows everything (PutUserPolicy)
  imds        set the stopped demo instance to allow IMDSv1

Safety
  * Every scenario restores the original state in a `finally` block, reverted or not.
  * The demo bucket holds one dummy text file; the demo instance is stopped, has no
    public IP and sits in a subnet with no internet route; the demo user has no
    password and (outside the iam-key scenario) no keys.
  * Refuses to run unless --expect-account matches the credentials.

Timing: `observed_seconds` runs from the moment the risky API call returned to the first
poll that saw the safe state again (resolution = --interval). The Lambda's own audit
records measure from CloudTrail's eventTime; scripts/measure_ttr.py joins both.
For s3-public, `exposed_seconds` is when an unsigned (anonymous) request for the demo
bucket's object was denied again, if it was ever allowed.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from _lab import REPORTS, error_code, iso, now, require_account, session, tf_outputs
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
ALL_ON = dict.fromkeys(
    ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True
)
PUBLIC_SID = "SimulatedPublicRead"
INLINE_POLICY = "cloudlab-simulated-admin"
INLINE_ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


@dataclass
class Run:
    scenario: str
    resource: str
    calls: list[dict[str, str]] = field(default_factory=list)
    outcome: str = "pending"  # reverted | not-reverted | prevented | error
    observed_seconds: float | None = None
    exposed_seconds: float | None = None  # s3-public only: anonymous reads denied again
    detail: str = ""
    cleanup: str = "pending"


def _wait(check: Callable[[], bool], timeout: float, interval: float) -> float | None:
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if check():
            return time.monotonic()
        time.sleep(interval)
    return None


def _call(run: Run, name: str, fn: Callable[[], Any]) -> float:
    fn()
    t = time.monotonic()
    run.calls.append({"api": name, "returned_at": iso(now())})
    return t


def _readable_by_anyone(anonymous, bucket: str, key: str) -> bool:
    """True if an unsigned request (anyone on the internet) can read the object."""
    try:
        anonymous.head_object(Bucket=bucket, Key=key)
    except ClientError:
        return False
    return True


# ---------------------------------------------------------------- scenarios
def s3_public(sess, demo, run: Run, timeout: float, interval: float) -> None:
    s3, bucket = sess.client("s3"), demo["bucket"]
    anonymous = sess.client("s3", config=Config(signature_version=UNSIGNED))
    objects = s3.list_objects_v2(Bucket=bucket, MaxKeys=1).get("Contents", [])
    key = objects[0]["Key"] if objects else None
    try:
        original = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as exc:
        if error_code(exc) != "NoSuchBucketPolicy":
            raise
        original = None  # cleanup then deletes the policy this scenario adds
    try:
        _call(run, "DeleteBucketPublicAccessBlock", lambda: s3.delete_public_access_block(Bucket=bucket))
        doc = json.loads(original) if original else {"Version": "2012-10-17", "Statement": []}
        doc["Statement"].append(
            {
                "Sid": PUBLIC_SID,
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            }
        )
        try:
            t0 = _call(
                run, "PutBucketPolicy", lambda: s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(doc))
            )
        except ClientError as exc:
            run.outcome, run.detail = "prevented", f"PutBucketPolicy refused: {error_code(exc)}"
            return

        # Not GetBucketPolicyStatus: on 2026-12-10 it kept answering IsPublic=true to the
        # client that made the change until 124 s after the change, while a fresh anonymous
        # request was already denied at 9.5 s (docs/results.md). Instead, read the policy
        # document, the Block Public Access settings, and what an anonymous client gets.
        safe_since: dict[str, float] = {}
        ever_readable = False
        # The anonymous client's requests, counted: on a reused connection S3 kept allowing
        # reads until the client moved to a new connection (results §8.3).
        reads = denied_from_read = 0

        def safe() -> bool:
            nonlocal ever_readable, reads, denied_from_read
            try:
                policy = s3.get_bucket_policy(Bucket=bucket)["Policy"]
            except ClientError as exc:
                if error_code(exc) != "NoSuchBucketPolicy":
                    raise
                policy = ""
            try:
                pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
            except ClientError:
                pab = {}
            readable = key is not None and _readable_by_anyone(anonymous, bucket, key)
            ever_readable = ever_readable or readable
            if key is not None:
                reads += 1
                if readable:
                    denied_from_read = 0
                elif not denied_from_read:
                    denied_from_read = reads
            state = {
                "policy statement gone": PUBLIC_SID not in policy,
                "Block Public Access on": all(pab.get(k) for k in ALL_ON),
                "anonymous read denied": not readable,
            }
            for name, ok in state.items():
                if ok:
                    safe_since.setdefault(name, time.monotonic())
                else:
                    safe_since.pop(name, None)
            return all(state.values())

        _finish(run, t0, _wait(safe, timeout, interval))
        if ever_readable and "anonymous read denied" in safe_since:
            run.exposed_seconds = round(safe_since["anonymous read denied"] - t0, 1)
        seen = ", ".join(f"{name} +{at - t0:.1f}s" for name, at in safe_since.items())
        readable_note = "readable by anyone" if ever_readable else "never seen readable by anyone"
        run.detail = f"{seen}; object {key or '(bucket empty)'} {readable_note}"
        if ever_readable and denied_from_read:
            run.detail += f"; anonymous client denied from its request {denied_from_read} of {reads}"
    finally:
        try:
            s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=ALL_ON)
            if original:
                s3.put_bucket_policy(Bucket=bucket, Policy=original)
            else:
                s3.delete_bucket_policy(Bucket=bucket)
            run.cleanup = "restored Block Public Access and the original policy"
        except ClientError as exc:
            run.cleanup = f"FAILED: {exc} - restore the demo bucket by hand (terraform apply)"


def sg_world(sess, demo, run: Run, timeout: float, interval: float) -> None:
    ec2, gid = sess.client("ec2"), demo["security_group_id"]
    perm = {
        "IpProtocol": "tcp",
        "FromPort": 22,
        "ToPort": 22,
        "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "cloudlab simulated attack"}],
    }

    def open_rule() -> bool:
        sg = ec2.describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]
        return any(
            p.get("FromPort") == 22 and any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", []))
            for p in sg.get("IpPermissions", [])
        )

    try:
        t0 = _call(
            run,
            "AuthorizeSecurityGroupIngress",
            lambda: ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=[perm]),
        )
        _finish(run, t0, _wait(lambda: not open_rule(), timeout, interval))
    finally:
        try:
            if open_rule():
                ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=[perm])
            run.cleanup = "no world-open rule left"
        except ClientError as exc:
            run.cleanup = f"FAILED: {exc}"


def iam_key(sess, demo, run: Run, timeout: float, interval: float) -> None:
    iam, user = sess.client("iam"), demo["iam_user"]
    key_id: str | None = None
    try:

        def create() -> None:
            nonlocal key_id
            key_id = iam.create_access_key(UserName=user)["AccessKey"]["AccessKeyId"]  # secret dropped here

        t0 = _call(run, "CreateAccessKey", create)
        run.resource = f"{user}/{key_id}"

        def inactive() -> bool:
            keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
            return all(k["Status"] == "Inactive" for k in keys if k["AccessKeyId"] == key_id)

        _finish(run, t0, _wait(inactive, timeout, interval))
    finally:
        try:
            if key_id:
                iam.delete_access_key(UserName=user, AccessKeyId=key_id)
            run.cleanup = "access key deleted"
        except ClientError as exc:
            run.cleanup = f"FAILED: {exc} - delete key {key_id} of {user} NOW"


def iam_admin(sess, demo, run: Run, timeout: float, interval: float) -> None:
    iam, user = sess.client("iam"), demo["iam_user"]

    def attached() -> bool:
        return any(
            p["PolicyArn"] == ADMIN_ARN
            for p in iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]
        )

    try:
        t0 = _call(
            run, "AttachUserPolicy", lambda: iam.attach_user_policy(UserName=user, PolicyArn=ADMIN_ARN)
        )
        _finish(run, t0, _wait(lambda: not attached(), timeout, interval))
    finally:
        try:
            if attached():
                iam.detach_user_policy(UserName=user, PolicyArn=ADMIN_ARN)
            run.cleanup = "AdministratorAccess not attached"
        except ClientError as exc:
            run.cleanup = f"FAILED: {exc} - detach AdministratorAccess from {user} NOW"


def iam_inline(sess, demo, run: Run, timeout: float, interval: float) -> None:
    iam, user = sess.client("iam"), demo["iam_user"]
    seen = False

    def present() -> bool:
        nonlocal seen
        found = INLINE_POLICY in iam.list_user_policies(UserName=user)["PolicyNames"]
        seen = seen or found
        return found

    try:
        t0 = _call(
            run,
            "PutUserPolicy",
            lambda: iam.put_user_policy(
                UserName=user, PolicyName=INLINE_POLICY, PolicyDocument=json.dumps(INLINE_ADMIN_DOC)
            ),
        )
        _finish(run, t0, _wait(lambda: not present(), timeout, interval))
        if not seen:
            # IAM reads are eventually consistent: a first poll that misses the new policy
            # would look like an instant revert. The audit log's TTR does not depend on this.
            run.detail = "inline policy never seen by a poll; observed_seconds may be too low"
    finally:
        try:
            if present():
                iam.delete_user_policy(UserName=user, PolicyName=INLINE_POLICY)
            run.cleanup = "inline admin policy not present"
        except ClientError as exc:
            run.cleanup = f"FAILED: {exc} - delete inline policy {INLINE_POLICY} from {user} NOW"


def imds(sess, demo, run: Run, timeout: float, interval: float) -> None:
    ec2, iid = sess.client("ec2"), demo["instance_id"]

    def tokens() -> str:
        return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0][
            "MetadataOptions"
        ]["HttpTokens"]

    try:
        t0 = _call(
            run,
            "ModifyInstanceMetadataOptions",
            lambda: ec2.modify_instance_metadata_options(InstanceId=iid, HttpTokens="optional"),
        )
        _finish(run, t0, _wait(lambda: tokens() == "required", timeout, interval))
        if run.outcome == "not-reverted":
            run.detail = (
                "If the audit log says not-implemented, finish EXERCISE #2 (fixes/ec2.require_imdsv2)."
            )
    finally:
        try:
            ec2.modify_instance_metadata_options(InstanceId=iid, HttpTokens="required")
            run.cleanup = "IMDSv2 required again"
        except ClientError as exc:
            run.cleanup = f"FAILED: {exc}"


def _finish(run: Run, t0: float, t1: float | None) -> None:
    if t1 is None:
        run.outcome = "not-reverted"
    else:
        run.outcome, run.observed_seconds = "reverted", round(t1 - t0, 1)


SCENARIOS = {
    "s3-public": s3_public,
    "sg-world": sg_world,
    "iam-key": iam_key,
    "iam-admin": iam_admin,
    "iam-inline": iam_inline,
    "imds": imds,
}
RESOURCE = {
    "s3-public": "bucket",
    "sg-world": "security_group_id",
    "iam-key": "iam_user",
    "iam-admin": "iam_user",
    "iam-inline": "iam_user",
    "imds": "instance_id",
}


def preflight(sess, demo) -> None:
    iam, user = sess.client("iam"), demo["iam_user"]
    if iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
        sys.exit(f"{user} already has access keys - delete them before simulating.")
    if iam.list_user_policies(UserName=user)["PolicyNames"]:
        sys.exit(f"{user} already has inline policies - delete them before simulating.")
    try:
        iam.get_login_profile(UserName=user)
        sys.exit(f"{user} has a console password - remove it before simulating.")
    except ClientError as exc:
        if error_code(exc) != "NoSuchEntity":
            raise


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--scenario", action="append", choices=list(SCENARIOS), help="default: all")
    p.add_argument("--profile", help="admin profile (default: AWS_PROFILE)")
    p.add_argument("--expect-account", required=True)
    p.add_argument("--timeout", type=float, default=300, help="seconds to wait for a revert (default 300)")
    p.add_argument("--interval", type=float, default=1.0, help="poll interval in seconds (default 1)")
    p.add_argument("--repeat", type=int, default=1, help="run each scenario N times (default 1)")
    args = p.parse_args(argv)

    vulnerable = tf_outputs("vulnerable")
    remediation = tf_outputs("remediation", required=False)
    sess = session(args.profile, vulnerable["region"])
    require_account(sess, args.expect_account)
    demo = vulnerable["demo"]
    mode = remediation.get("mode")
    if not mode:
        print("WARNING: remediation stack not applied - nothing will revert; every scenario will time out.")
    elif mode != "enforce":
        print(f"NOTE: remediator mode is {mode!r}: it will log and alert but not revert.")
    preflight(sess, demo)

    REPORTS.mkdir(exist_ok=True)
    out = REPORTS / f"attacks-{now():%Y%m%dT%H%M%SZ}.jsonl"
    runs: list[Run] = []
    for _ in range(args.repeat):
        for name in args.scenario or list(SCENARIOS):
            run = Run(name, str(demo[RESOURCE[name]]))
            print(f"--> {name} on {run.resource} ...", flush=True)
            try:
                SCENARIOS[name](sess, demo, run, args.timeout, args.interval)
            except ClientError as exc:
                run.outcome, run.detail = "error", str(exc)
            runs.append(run)
            with out.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps({"record_type": "cloudlab.attack/v1", "mode": mode, **asdict(run)}) + "\n"
                )
            secs = f"{run.observed_seconds}s" if run.observed_seconds is not None else "-"
            print(f"    {run.outcome:13} {secs:>8}  cleanup: {run.cleanup}  {run.detail}")
    print(f"\nwrote {out}")
    return 1 if any(r.cleanup.startswith("FAILED") for r in runs) else 0


if __name__ == "__main__":
    sys.exit(main())
