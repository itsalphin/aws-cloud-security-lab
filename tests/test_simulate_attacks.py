"""scripts/simulate_attacks.py on moto: the iam-inline scenario, the scenario registry, and
which of the s3-public scenario's anonymous requests was the first one denied.

The remediator itself is tested in test_remediator.py. Here the "remediator" is the real
fix function called by hand, so these tests show that the change the script makes is one
the remediator's route and fix treat as admin, and that the script cleans up either way.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import boto3
import pytest

from cloudlab.fixes.iam import delete_admin_inline_user_policies
from cloudlab.remediator import routes
from cloudlab.remediator.settings import Settings
from tests.conftest import REGION, event

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import measure_ttr  # noqa: E402
import simulate_attacks  # noqa: E402

USER = "cloudlab-demo-user"
DEMO = {"iam_user": USER}


@pytest.fixture
def sess(aws: None) -> boto3.Session:
    session = boto3.Session(region_name=REGION)
    session.client("iam").create_user(UserName=USER, Tags=[{"Key": "lab", "Value": "true"}])
    return session


def inline_names(sess: boto3.Session) -> list[str]:
    return sess.client("iam").list_user_policies(UserName=USER)["PolicyNames"]


def test_iam_inline_is_reverted_by_the_real_fix(sess, monkeypatch):
    real_wait = simulate_attacks._wait
    fixes = []

    def remediate_then_wait(check, timeout, interval):
        # Stands in for the Lambda: the same fix the iam-admin-inline route runs.
        fixes.append(
            delete_admin_inline_user_policies(
                sess.client("iam"), USER, only_names=[simulate_attacks.INLINE_POLICY]
            )
        )
        return real_wait(check, timeout, interval)

    monkeypatch.setattr(simulate_attacks, "_wait", remediate_then_wait)
    run = simulate_attacks.Run("iam-inline", USER)
    simulate_attacks.iam_inline(sess, DEMO, run, timeout=2, interval=0.01)

    assert fixes[0].changed, "the fix must judge the scenario's policy to be full admin"
    assert fixes[0].extra["deleted"] == {simulate_attacks.INLINE_POLICY: simulate_attacks.INLINE_ADMIN_DOC}
    assert run.calls[0]["api"] == "PutUserPolicy"
    assert run.outcome == "reverted"
    assert run.observed_seconds is not None
    assert run.cleanup == "inline admin policy not present"
    assert inline_names(sess) == []


def test_iam_inline_cleans_up_when_nothing_reverts_it(sess):
    run = simulate_attacks.Run("iam-inline", USER)
    simulate_attacks.iam_inline(sess, DEMO, run, timeout=0.05, interval=0.01)
    assert run.outcome == "not-reverted"
    assert run.observed_seconds is None
    assert run.detail == ""  # the poll saw the policy, so no eventual-consistency warning
    assert run.cleanup == "inline admin policy not present"
    assert inline_names(sess) == []


def test_iam_inline_flags_a_policy_no_poll_ever_saw(sess, monkeypatch):
    # IAM is eventually consistent: if the first poll misses the new policy, the scenario
    # would look reverted at once. It must say so instead of reporting a fast revert silently.
    iam = sess.client("iam")
    real_client = sess.client

    class Lagging:
        def __init__(self) -> None:
            self.calls = 0

        def __getattr__(self, name):
            return getattr(iam, name)

        def list_user_policies(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                return {"PolicyNames": []}
            return iam.list_user_policies(**kwargs)

    lagging = Lagging()
    monkeypatch.setattr(
        sess, "client", lambda name, **kw: lagging if name == "iam" else real_client(name, **kw)
    )
    run = simulate_attacks.Run("iam-inline", USER)
    simulate_attacks.iam_inline(sess, DEMO, run, timeout=1, interval=0.01)
    assert run.outcome == "reverted"
    assert "never seen" in run.detail
    assert inline_names(sess) == []  # the cleanup still found and deleted it


def test_preflight_refuses_a_user_that_already_has_an_inline_policy(sess):
    sess.client("iam").put_user_policy(
        UserName=USER, PolicyName="leftover", PolicyDocument=json.dumps(simulate_attacks.INLINE_ADMIN_DOC)
    )
    with pytest.raises(SystemExit, match="inline policies"):
        simulate_attacks.preflight(sess, DEMO)


def test_the_scenarios_put_user_policy_event_routes_to_the_inline_fix():
    detail = event(
        "put_user_policy_admin",
        requestParameters={
            "userName": USER,
            "policyName": simulate_attacks.INLINE_POLICY,
            "policyDocument": json.dumps(simulate_attacks.INLINE_ADMIN_DOC),
        },
    )["detail"]
    actions = routes.route(detail, Settings(dry_run=False, self_role_name="cloudlab-remediator")).actions
    assert [(a.route, a.resource_id, a.params) for a in actions] == [
        ("iam-admin-inline", USER, {"only_names": [simulate_attacks.INLINE_POLICY]})
    ]


def test_every_scenario_has_a_target_and_an_event_the_rule_listens_for():
    pattern = json.loads((ROOT / "terraform" / "remediation" / "event-pattern.json").read_text())
    assert set(simulate_attacks.SCENARIOS) == set(simulate_attacks.RESOURCE)
    assert set(simulate_attacks.SCENARIOS) == set(measure_ttr.EVENT_FOR_SCENARIO)
    for scenario, event_name in measure_ttr.EVENT_FOR_SCENARIO.items():
        assert event_name in pattern["detail"]["eventName"], scenario


def test_ttr_reports_the_inline_scenario_under_put_user_policy():
    records = [
        {
            "record_type": "cloudlab.remediation/v1",
            "outcome": "remediated",
            "event": {"name": "PutUserPolicy"},
            "ttr_seconds": 2.5,
            "delivery_seconds": 2.0,
        }
    ]
    attacks = [{"scenario": "iam-inline", "observed_seconds": 3.1}]
    rows = {r["scenario"]: r for r in measure_ttr.summarize(records, attacks)["rows"]}
    assert rows["iam-inline"]["event"] == "PutUserPolicy"
    assert rows["iam-inline"]["ttr_seconds"]["n"] == 1
    assert rows["iam-inline"]["observed_seconds"]["median"] == 3.1


BUCKET = "cloudlab-demo-123456789012"


@pytest.fixture
def s3_sess(aws: None) -> boto3.Session:
    session = boto3.Session(region_name=REGION)
    s3 = session.client("s3")
    s3.create_bucket(Bucket=BUCKET)
    s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration=simulate_attacks.ALL_ON)
    s3.put_object(Bucket=BUCKET, Key="readme.txt", Body=b"dummy")
    return session


def test_s3_public_records_which_anonymous_request_was_first_denied(s3_sess, monkeypatch):
    s3, calls = s3_sess.client("s3"), 0

    def reader(anonymous, bucket, key):
        nonlocal calls
        calls += 1
        if calls == 3:  # stands in for the remediator; from here on S3 refuses the reader
            s3.delete_bucket_policy(Bucket=bucket)
            s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=simulate_attacks.ALL_ON)
        return calls < 3

    monkeypatch.setattr(simulate_attacks, "_readable_by_anyone", reader)
    run = simulate_attacks.Run("s3-public", BUCKET)
    simulate_attacks.s3_public(s3_sess, {"bucket": BUCKET}, run, timeout=2, interval=0.01)

    assert [c["api"] for c in run.calls] == ["DeleteBucketPublicAccessBlock", "PutBucketPolicy"]
    assert run.outcome == "reverted"
    assert run.exposed_seconds is not None
    # Request 3 saw the policy statement still there (read before the fix) but was denied;
    # request 4 found everything safe and ended the wait.
    assert run.detail.endswith(
        "object readme.txt readable by anyone; anonymous client denied from its request 3 of 4"
    )
    assert run.cleanup == "restored Block Public Access and the original policy"
