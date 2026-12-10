"""The policy approximation helpers. Pure functions: no AWS, no moto."""

from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from cloudlab import iam_policy as ip

BUCKET = "arn:aws:s3:::cloudlab-demo"


def stmt(**kw) -> dict:
    return {"Effect": "Allow", **kw}


@pytest.mark.parametrize(
    ("pattern", "value", "expected"),
    [
        ("s3:*", "s3:GetObject", True),
        ("S3:get*", "s3:GetObject", True),
        ("iam:Pass?ole", "iam:PassRole", True),
        ("ec2:Describe*", "ec2:RunInstances", False),
        ("*", "anything:AtAll", True),
    ],
)
def test_action_glob_is_case_insensitive(pattern, value, expected):
    assert ip.glob_match(pattern, value) is expected


def test_resource_glob_is_case_sensitive():
    s = stmt(Action="s3:*", Resource="arn:aws:s3:::Cloudlab-*")
    assert not ip.resource_matches(s, "arn:aws:s3:::cloudlab-demo")


def test_not_action_and_not_resource():
    s = stmt(NotAction="iam:*", Resource="*")
    assert ip.action_matches(s, "s3:GetObject")
    assert not ip.action_matches(s, "iam:CreateUser")
    s = stmt(Action="*", NotResource="arn:aws:s3:::secret*")
    assert not ip.resource_matches(s, "arn:aws:s3:::secret-bucket")


@pytest.mark.parametrize(
    ("statement", "admin"),
    [
        (stmt(Action="*", Resource="*"), True),
        (stmt(Action=["*:*"], Resource=["*"]), True),
        (stmt(Action="*", Resource="arn:aws:s3:::x"), False),
        (stmt(Action="s3:*", Resource="*"), False),
        ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
        (stmt(NotAction="iam:*", Resource="*"), False),  # broad, but not CIS 1.16's definition
    ],
)
def test_full_admin_definition(statement, admin):
    assert ip.is_full_admin({"Statement": [statement]}) is admin


def test_load_document_handles_url_encoded_json():
    doc = {"Version": "2012-10-17", "Statement": [stmt(Action="*", Resource="*")]}
    assert ip.load_document(quote(json.dumps(doc))) == doc
    assert ip.load_document(doc) == doc
    with pytest.raises(ValueError, match="JSON object"):
        ip.load_document("[1, 2]")


@pytest.mark.parametrize(
    ("condition", "public"),
    [
        (None, True),
        ({"Bool": {"aws:SecureTransport": "true"}}, True),  # not a restricting key
        ({"StringEquals": {"aws:SourceVpce": "vpce-0abc"}}, False),
        ({"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}, False),
        ({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, False),
        ({"IpAddress": {"aws:SourceIp": ["0.0.0.0/0"]}}, True),
        ({"StringNotEquals": {"aws:PrincipalAccount": "123456789012"}}, True),
        ({"StringEqualsIfExists": {"aws:PrincipalAccount": "123456789012"}}, True),
        ({"StringLike": {"aws:PrincipalArn": "*"}}, True),
    ],
)
def test_public_statement_conditions(condition, public):
    s = stmt(Principal="*", Action="s3:GetObject", Resource=f"{BUCKET}/*")
    if condition:
        s["Condition"] = condition
    assert ip.statement_is_public(s) is public


@pytest.mark.parametrize(
    ("principal", "wildcard"),
    [
        ("*", True),
        ({"AWS": "*"}, True),
        ({"AWS": ["arn:aws:iam::1:root", "*"]}, True),
        ({"AWS": "arn:aws:iam::1:root"}, False),
        ({"Service": "*"}, False),
        (None, False),
    ],
)
def test_principal_wildcard(principal, wildcard):
    assert ip.principal_is_wildcard(principal) is wildcard


def test_evaluate_explicit_deny_wins():
    allow = {"Statement": [stmt(Action="s3:*", Resource="*")]}
    deny = {"Statement": [{"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}]}
    assert ip.evaluate([allow], "s3:DeleteBucket").allowed
    decision = ip.evaluate([allow, deny], "s3:DeleteBucket")
    assert decision.denied_explicitly and not decision.allowed


def test_conditional_deny_is_ignored_and_conditional_allow_is_flagged():
    allow = {
        "Statement": [
            stmt(Action="s3:*", Resource="*", Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})
        ]
    }
    deny = {
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "*",
                "Condition": {"Bool": {"aws:ViaAWSService": "false"}},
            }
        ]
    }
    decision = ip.evaluate([allow, deny], "s3:GetObject")
    assert decision.allowed and decision.conditional


ROLE = "arn:aws:iam::123456789012:role/cloudlab-lambda-admin"


@pytest.mark.parametrize(
    ("statement", "can_pass"),
    [
        (stmt(Action="iam:PassRole", Resource="*"), True),
        (stmt(Action="iam:PassRole", Resource=ROLE), True),
        (stmt(Action="iam:Pass*", Resource="arn:aws:iam::123456789012:role/cloudlab-*"), True),
        (stmt(Action="iam:PassRole", Resource="arn:aws:iam::123456789012:role/other"), False),
        (
            stmt(
                Action="iam:PassRole",
                Resource=ROLE,
                Condition={"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}},
            ),
            False,
        ),
        (
            stmt(
                Action="iam:PassRole",
                Resource=ROLE,
                Condition={"StringLike": {"iam:PassedToService": "lambda.*"}},
            ),
            True,
        ),
    ],
)
def test_can_pass_role_to_lambda(statement, can_pass):
    assert ip.can_pass_role_to_service([{"Statement": [statement]}], ROLE, "lambda.amazonaws.com") is can_pass


def test_unconditional_deny_blocks_passrole():
    docs = [
        {"Statement": [stmt(Action="iam:PassRole", Resource="*")]},
        {"Statement": [{"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"}]},
    ]
    assert not ip.can_pass_role_to_service(docs, ROLE, "lambda.amazonaws.com")


def test_allows_action_somewhere():
    docs = [{"Statement": [stmt(Action="lambda:Create*", Resource="arn:aws:lambda:*:*:function:dev-*")]}]
    assert ip.allows_action_somewhere(docs, "lambda:CreateFunction")
    docs.append({"Statement": [{"Effect": "Deny", "Action": "lambda:*", "Resource": "*"}]})
    assert not ip.allows_action_somewhere(docs, "lambda:CreateFunction")


def test_trust_helpers():
    trust = {"Statement": [stmt(Principal={"Service": "lambda.amazonaws.com"}, Action="sts:AssumeRole")]}
    assert ip.trusts_service(trust, "lambda.amazonaws.com")
    assert not ip.public_trust_statements(trust)
    anyone = {"Statement": [stmt(Principal={"AWS": "*"}, Action="sts:AssumeRole")]}
    assert ip.public_trust_statements(anyone)


@pytest.mark.parametrize(
    ("resource", "values", "ok"),
    [
        ([BUCKET, f"{BUCKET}/*"], "false", True),
        ("arn:aws:s3:::cloudlab-*", ["false"], True),
        ([f"{BUCKET}/*"], "false", False),  # objects only: bucket-level calls over HTTP still allowed
        ([BUCKET, f"{BUCKET}/*"], "true", False),
    ],
)
def test_denies_insecure_transport(resource, values, ok):
    doc = {
        "Statement": [
            {
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": resource,
                "Condition": {"Bool": {"aws:SecureTransport": values}},
            }
        ]
    }
    assert ip.denies_insecure_transport(doc, BUCKET) is ok


def test_statement_label():
    assert ip.statement_label({"Sid": "X"}, 3) == "X"
    assert ip.statement_label({}, 3) == "statement[3]"
