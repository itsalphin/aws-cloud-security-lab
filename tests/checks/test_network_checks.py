"""Security group and VPC checks on moto."""

from __future__ import annotations

import pytest

from cloudlab.core.models import Status
from tests.conftest import by_name, client, run


def sg(name: str, *perms: dict) -> str:
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.42.0.0/16")["Vpc"]["VpcId"]
    gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    if perms:
        ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=list(perms))
    return gid


def tcp(port: int, cidr: str = "0.0.0.0/0") -> dict:
    key, rng = ("CidrIpv6", "Ipv6Ranges") if ":" in cidr else ("CidrIp", "IpRanges")
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, rng: [{key: cidr}]}


@pytest.mark.parametrize(
    ("perm", "status"),
    [
        (tcp(22), Status.FAIL),
        (tcp(3389, "::/0"), Status.FAIL),
        ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, Status.FAIL),
        (
            {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 1024, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            Status.FAIL,
        ),
        (tcp(22, "10.42.0.0/16"), Status.PASS),
        (tcp(443), Status.PASS),
    ],
)
def test_admin_ports(ctx, checks, perm, status):
    sg("cloudlab-test", perm)
    assert by_name(run(checks, "ec2_sg_admin_ports_open", ctx))["cloudlab-test"].status is status


def test_db_ports(ctx, checks):
    sg("cloudlab-open-db", tcp(3306))
    sg("cloudlab-private-db", tcp(5432, "10.42.0.0/16"))
    found = by_name(run(checks, "ec2_sg_db_ports_open", ctx))
    assert found["cloudlab-open-db"].status is Status.FAIL
    assert found["cloudlab-private-db"].status is Status.PASS


def test_admin_port_fix_keeps_https(ctx, checks):
    gid = sg("cloudlab-test", tcp(22), tcp(443))
    finding = by_name(run(checks, "ec2_sg_admin_ports_open", ctx))["cloudlab-test"]
    fix = checks["ec2_sg_admin_ports_open"].remediate(ctx, finding, dry_run=False)
    assert fix.changed
    perms = client("ec2").describe_security_groups(GroupIds=[gid])["SecurityGroups"][0]["IpPermissions"]
    assert [p["FromPort"] for p in perms] == [443]


def test_default_security_group(ctx, checks):
    ec2 = client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.43.0.0/16")["Vpc"]["VpcId"]
    default = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-name", "Values": ["default"]}]
    )["SecurityGroups"][0]
    found = {f.resource_id: f for f in run(checks, "vpc_default_sg_restricts_all", ctx)}
    assert found[default["GroupId"]].status is Status.FAIL  # AWS default: allow from self + all egress
    if default.get("IpPermissions"):
        ec2.revoke_security_group_ingress(GroupId=default["GroupId"], IpPermissions=default["IpPermissions"])
    if default.get("IpPermissionsEgress"):
        ec2.revoke_security_group_egress(
            GroupId=default["GroupId"], IpPermissions=default["IpPermissionsEgress"]
        )
    ctx._memo.clear()
    found = {f.resource_id: f for f in run(checks, "vpc_default_sg_restricts_all", ctx)}
    assert found[default["GroupId"]].status is Status.PASS


def test_flow_logs(ctx, checks):
    ec2 = client("ec2")
    s3 = client("s3")
    s3.create_bucket(Bucket="cloudlab-flow-logs")
    logged = ec2.create_vpc(CidrBlock="10.44.0.0/16")["Vpc"]["VpcId"]
    ec2.create_flow_logs(
        ResourceIds=[logged],
        ResourceType="VPC",
        TrafficType="ALL",
        LogDestinationType="s3",
        LogDestination="arn:aws:s3:::cloudlab-flow-logs",
    )
    unlogged = ec2.create_vpc(CidrBlock="10.45.0.0/16")["Vpc"]["VpcId"]
    found = {f.resource_id: f for f in run(checks, "vpc_flow_logs_enabled", ctx)}
    assert found[logged].status is Status.PASS
    assert found[unlogged].status is Status.FAIL


def test_default_vpc_in_use(ctx, checks):
    ec2 = client("ec2")
    [default] = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
    assert {f.resource_id: f for f in run(checks, "vpc_default_in_use", ctx)}[
        default["VpcId"]
    ].status is Status.PASS
    subnet = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [default["VpcId"]]}])["Subnets"][0]
    ec2.create_network_interface(SubnetId=subnet["SubnetId"])
    ctx._memo.clear()
    assert {f.resource_id: f for f in run(checks, "vpc_default_in_use", ctx)}[
        default["VpcId"]
    ].status is Status.FAIL
