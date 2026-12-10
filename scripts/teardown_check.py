#!/usr/bin/env python3
"""After `make down`: is anything left that costs money, or anything from the lab at all?

Exit code 1 if something billable is left (instances, volumes, snapshots, Elastic IPs,
NAT gateways, load balancers, interface endpoints, enabled customer managed KMS keys,
a recording AWS Config recorder). Lab leftovers that are free (IAM, S3 names, log groups,
rules, topics) are listed as warnings. Read-only: this script changes nothing.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Iterator

from _lab import error_code, session
from botocore.exceptions import ClientError

PREFIX = "cloudlab"


def _billable(sess, region: str) -> Iterator[str]:
    ec2 = sess.client("ec2", region_name=region)
    for page in ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
    ):
        for res in page["Reservations"]:
            for i in res["Instances"]:
                yield f"{region} EC2 instance {i['InstanceId']} ({i['State']['Name']})"
    for v in ec2.describe_volumes()["Volumes"]:
        yield f"{region} EBS volume {v['VolumeId']} {v['Size']} GiB ({v['State']})"
    for s in ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"]:
        yield f"{region} EBS snapshot {s['SnapshotId']} ({s.get('VolumeSize')} GiB)"
    for a in ec2.describe_addresses()["Addresses"]:
        yield f"{region} Elastic IP {a.get('PublicIp')} (attached: {bool(a.get('AssociationId'))})"
    for n in ec2.describe_nat_gateways(Filter=[{"Name": "state", "Values": ["pending", "available"]}])[
        "NatGateways"
    ]:
        yield f"{region} NAT gateway {n['NatGatewayId']}"
    for e in ec2.describe_vpc_endpoints()["VpcEndpoints"]:
        if e.get("VpcEndpointType") != "Gateway":
            yield f"{region} VPC endpoint {e['VpcEndpointId']} ({e.get('VpcEndpointType')})"
    for lb in sess.client("elbv2", region_name=region).describe_load_balancers()["LoadBalancers"]:
        yield f"{region} load balancer {lb['LoadBalancerName']}"
    kms = sess.client("kms", region_name=region)
    for page in kms.get_paginator("list_keys").paginate():
        for k in page["Keys"]:
            meta = kms.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
            if meta.get("KeyManager") == "CUSTOMER" and meta.get("KeyState") == "Enabled":
                yield f"{region} KMS customer managed key {meta['KeyId']} (Enabled - $1/month; schedule deletion)"
    config = sess.client("config", region_name=region)
    for st in config.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", []):
        if st.get("recording"):
            yield f"{region} AWS Config recorder {st['name']} is RECORDING"


def _leftovers(sess, region: str) -> Iterator[str]:
    for b in sess.client("s3").list_buckets().get("Buckets", []):
        if b["Name"].startswith(PREFIX):
            yield f"S3 bucket {b['Name']}"
    iam = sess.client("iam")
    for u in iam.list_users()["Users"]:
        if u["UserName"].startswith(PREFIX):
            yield f"IAM user {u['UserName']}"
    for r in iam.list_roles()["Roles"]:
        if r["RoleName"].startswith(PREFIX):
            yield f"IAM role {r['RoleName']} (bootstrap roles are expected to stay)"
    for p in iam.list_policies(Scope="Local")["Policies"]:
        if p["PolicyName"].startswith(PREFIX):
            yield f"IAM policy {p['PolicyName']}"
    for fn in sess.client("lambda", region_name=region).list_functions()["Functions"]:
        if fn["FunctionName"].startswith(PREFIX):
            yield f"{region} Lambda {fn['FunctionName']}"
    logs = sess.client("logs", region_name=region)
    for prefix in (f"/aws/lambda/{PREFIX}", f"/{PREFIX}"):
        for g in logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]:
            yield f"{region} log group {g['logGroupName']}"
    for r in sess.client("events", region_name=region).list_rules(NamePrefix=PREFIX)["Rules"]:
        yield f"{region} EventBridge rule {r['Name']}"
    for t in sess.client("sns", region_name=region).list_topics()["Topics"]:
        if f":{PREFIX}" in t["TopicArn"]:
            yield f"{region} SNS topic {t['TopicArn'].rsplit(':', 1)[-1]}"
    for t in sess.client("cloudtrail", region_name=region).describe_trails()["trailList"]:
        if t["Name"].startswith(PREFIX):
            yield f"CloudTrail trail {t['Name']}"


def _guardrails(sess, region: str) -> Iterator[str]:
    account = sess.client("sts").get_caller_identity()["Account"]
    try:
        cfg = sess.client("s3control").get_public_access_block(AccountId=account)[
            "PublicAccessBlockConfiguration"
        ]
        if not all(cfg.values()):
            yield "account-level S3 Block Public Access is not fully on (scripts/plant.py restore-guardrails)"
    except ClientError as exc:
        if error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
            yield "account-level S3 Block Public Access is not configured (scripts/plant.py restore-guardrails)"
    if not sess.client("ec2", region_name=region).get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        yield f"EBS encryption by default is off in {region} (scripts/plant.py restore-guardrails)"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--profile", help="admin or scanner profile (read-only calls)")
    p.add_argument("--region", default="us-east-1")
    p.add_argument(
        "--all-regions", action="store_true", help="look for billable resources in every enabled region"
    )
    args = p.parse_args(argv)

    sess = session(args.profile, args.region)
    regions = [args.region]
    if args.all_regions:
        regions = [r["RegionName"] for r in sess.client("ec2").describe_regions()["Regions"]]
    billable = [item for r in regions for item in _billable(sess, r)]
    leftovers = list(_leftovers(sess, args.region))
    guardrails = list(_guardrails(sess, args.region))

    print(f"Billable resources in {', '.join(regions)}:")
    print("\n".join(f"  ! {x}" for x in billable) or "  none")
    print("Lab leftovers (free, but should be gone after make down):")
    print("\n".join(f"  - {x}" for x in leftovers) or "  none")
    print("Account guardrails:")
    print("\n".join(f"  - {x}" for x in guardrails) or "  restored")
    if billable:
        print("\nNOT CLEAN: something billable is left. Remove it, then run this again.")
        return 1
    print("\nNothing billable found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
