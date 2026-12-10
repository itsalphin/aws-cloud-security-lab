#!/usr/bin/env python3
"""Plant the two issues Terraform cannot express, undo them, and restore guardrails.

    plant               GT-11: share the (empty) lab snapshot publicly
                        GT-13: give cloudlab-console-user a console password, no MFA
    cleanup             undo both (terraform destroy would also remove them)
    restore-guardrails  after `terraform destroy` of the vulnerable stack: turn account-level
                        S3 Block Public Access on, set a strict password policy and turn on
                        EBS encryption by default. All three are free.
    status              show the current state of everything above

Nothing here creates billable resources. The console password is random, used in one
API call and never printed or stored, so nobody can sign in as that user.
"""

from __future__ import annotations

import argparse
import secrets
import string
import sys

from _lab import error_code, require_account, session, tf_outputs
from botocore.exceptions import ClientError

STRICT_PASSWORD_POLICY = {
    "MinimumPasswordLength": 14,
    "RequireSymbols": True,
    "RequireNumbers": True,
    "RequireUppercaseCharacters": True,
    "RequireLowercaseCharacters": True,
    "AllowUsersToChangePassword": True,
    "PasswordReusePrevention": 24,
    "MaxPasswordAge": 90,
}


def throwaway_password() -> str:
    # Satisfies any password policy; discarded right after the API call.
    core = secrets.token_urlsafe(30)
    return core + secrets.choice(string.ascii_uppercase) + secrets.choice(string.digits) + "!a"


def snapshot_is_public(ec2, snapshot_id: str) -> bool:
    perms = ec2.describe_snapshot_attribute(SnapshotId=snapshot_id, Attribute="createVolumePermission")
    return any(p.get("Group") == "all" for p in perms.get("CreateVolumePermissions", []))


def has_login_profile(iam, user: str) -> bool:
    try:
        iam.get_login_profile(UserName=user)
        return True
    except ClientError as exc:
        if error_code(exc) == "NoSuchEntity":
            return False
        raise


def cmd_plant(sess, out) -> None:
    ec2, iam = sess.client("ec2"), sess.client("iam")
    snap, user = out["planted"]["public_snapshot_id"], out["planted"]["console_user"]
    if snapshot_is_public(ec2, snap):
        print(f"GT-11 snapshot {snap} already public")
    else:
        try:
            ec2.modify_snapshot_attribute(
                SnapshotId=snap, Attribute="createVolumePermission", OperationType="add", GroupNames=["all"]
            )
            print(f"GT-11 snapshot {snap} is now PUBLIC (empty 1 GiB volume, no data)")
        except ClientError as exc:
            print(
                f"GT-11 could not share {snap}: {error_code(exc)} - is EBS snapshot Block Public Access on?"
            )
    if has_login_profile(iam, user):
        print(f"GT-13 {user} already has a console password")
    else:
        password = throwaway_password()
        iam.create_login_profile(UserName=user, Password=password, PasswordResetRequired=True)
        del password
        print(f"GT-13 {user} now has a console password (random, not stored) and no MFA")


def cmd_cleanup(sess, out) -> None:
    ec2, iam = sess.client("ec2"), sess.client("iam")
    snap, user = out["planted"]["public_snapshot_id"], out["planted"]["console_user"]
    if snapshot_is_public(ec2, snap):
        ec2.modify_snapshot_attribute(
            SnapshotId=snap, Attribute="createVolumePermission", OperationType="remove", GroupNames=["all"]
        )
        print(f"snapshot {snap} is private again")
    if has_login_profile(iam, user):
        iam.delete_login_profile(UserName=user)
        print(f"removed console password of {user}")
    print("cleanup done")


def cmd_restore(sess, account: str) -> None:
    sess.client("s3control").put_public_access_block(
        AccountId=account,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    print("account-level S3 Block Public Access: all four settings ON")
    sess.client("iam").update_account_password_policy(**STRICT_PASSWORD_POLICY)
    print("password policy: length 14, all character classes, reuse 24, max age 90 days")
    sess.client("ec2").enable_ebs_encryption_by_default()
    print(f"EBS encryption by default: ON in {sess.region_name}")


def cmd_status(sess, account: str) -> None:
    try:
        cfg = sess.client("s3control").get_public_access_block(AccountId=account)[
            "PublicAccessBlockConfiguration"
        ]
        print("account S3 BPA:", "all on" if all(cfg.values()) else f"OFF somewhere {cfg}")
    except ClientError as exc:
        print(
            "account S3 BPA: not configured"
            if error_code(exc) == "NoSuchPublicAccessBlockConfiguration"
            else exc
        )
    try:
        pol = sess.client("iam").get_account_password_policy()["PasswordPolicy"]
        print(
            f"password policy: length {pol.get('MinimumPasswordLength')}, reuse {pol.get('PasswordReusePrevention')}"
        )
    except ClientError as exc:
        print("password policy: none" if error_code(exc) == "NoSuchEntity" else exc)
    on = sess.client("ec2").get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    print(f"EBS encryption by default ({sess.region_name}):", "on" if on else "OFF")
    out = tf_outputs("vulnerable", required=False)
    if out:
        snap, user = out["planted"]["public_snapshot_id"], out["planted"]["console_user"]
        print(
            f"GT-11 snapshot {snap}:", "PUBLIC" if snapshot_is_public(sess.client("ec2"), snap) else "private"
        )
        print(
            f"GT-13 {user} console password:", "yes" if has_login_profile(sess.client("iam"), user) else "no"
        )
    else:
        print("vulnerable stack: not applied")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=["plant", "cleanup", "restore-guardrails", "status"])
    p.add_argument("--profile", help="admin profile (default: AWS_PROFILE)")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--expect-account", help="account id you mean to change (default: from Terraform outputs)")
    args = p.parse_args(argv)

    sess = session(args.profile, args.region)
    out = tf_outputs("vulnerable", required=args.command in ("plant", "cleanup"))
    account = require_account(sess, args.expect_account or out.get("account_id"))
    if args.command == "plant":
        cmd_plant(sess, out)
    elif args.command == "cleanup":
        cmd_cleanup(sess, out)
    elif args.command == "restore-guardrails":
        cmd_restore(sess, account)
    else:
        cmd_status(sess, account)
    return 0


if __name__ == "__main__":
    sys.exit(main())
