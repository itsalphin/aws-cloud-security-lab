"""scripts/s3_exposure_probe.py without AWS: the summary maths, the stop rule, and that each
prober differs from the baseline in exactly the one thing it is meant to.

Requests are answered by a botocore `before-send` stub, so nothing leaves the machine.
"""

from __future__ import annotations

import io
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from botocore.awsrequest import AWSResponse

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import s3_exposure_probe as probe  # noqa: E402

BUCKET, KEY = "cloudlab-demo-123456789012", "readme.txt"
SPECS = {s.name: s for s in probe.PROBERS}


class _Body(io.BytesIO):
    def stream(self, **_: Any):
        yield self.getvalue()


def stub(prober: probe.Prober, status: int, seen: list[Any]) -> None:
    """Answer every request of this prober's clients with `status`, recording the request."""
    make = prober._make_client

    def make_stubbed() -> Any:
        client = make()

        def answer(request: Any, **_: Any) -> AWSResponse:
            seen.append(request)
            return AWSResponse(
                request.url, status, {}, _Body(b"dummy" if (status, request.method) == (200, "GET") else b"")
            )

        client.meta.events.register("before-send.s3", answer)
        return client

    prober._make_client = make_stubbed  # type: ignore[method-assign]


def test_summary_of_a_reader_that_stays_allowed_after_the_fix():
    # change at t=100, fix at t=110; allowed until 300, then denied
    samples = [(101, "403"), (102, "200"), (150, "200"), (300, "200"), (301, "403"), (302, "403")]
    s = probe.summarize(samples, t_change=100, t_fix=110)
    assert s["first_allowed_s"] == 2
    assert s["last_allowed_after_fix_s"] == 190
    assert s["denied_from_after_fix_s"] == 191
    assert s["exposed_s"] == 201
    assert s["flips"] == 2
    assert s["statuses"] == {"403": 3, "200": 3}
    assert s["timeline"] == [[1, "403"], [2, "200"], [201, "403"]]


def test_summary_of_a_reader_denied_soon_after_the_fix_or_never_allowed():
    quick = probe.summarize([(102, "200"), (111, "403"), (112, "403")], t_change=100, t_fix=110)
    assert quick["last_allowed_after_fix_s"] is None
    assert quick["denied_from_after_fix_s"] == 1
    assert quick["exposed_s"] == 11

    never = probe.summarize([(101, "403"), (112, "403")], t_change=100, t_fix=110)
    assert never["first_allowed_s"] is None
    assert never["exposed_s"] is None
    assert never["denied_from_after_fix_s"] == 2


def test_summary_counts_a_reader_that_flips_back_as_still_exposed():
    samples = [(102, "200"), (112, "403"), (120, "200"), (130, "403")]
    s = probe.summarize(samples, t_change=100, t_fix=110)
    assert s["last_allowed_after_fix_s"] == 10
    assert s["denied_from_after_fix_s"] == 20  # the denial at +2 s did not last
    assert s["flips"] == 3


def test_settled_needs_every_prober_denied_for_the_whole_window():
    denied = [(t, "403") for t in range(110, 141)]
    assert probe.settled([denied, denied], t_fix=110, settle=30, at=140)
    assert not probe.settled([denied], t_fix=110, settle=30, at=139)  # too soon after the fix
    assert not probe.settled([denied, [*denied[:-1], (140, "200")]], t_fix=110, settle=30, at=140)
    assert not probe.settled([denied, []], t_fix=110, settle=30, at=140)  # a prober that never answered
    assert not probe.settled([[(t, "error:Timeout") for t in range(110, 141)]], 110, 30, 140)


def test_probers_change_one_thing_at_a_time():
    base = SPECS["baseline"]
    assert (base.client, base.method, base.endpoint) == ("reused", "HEAD", "global")
    differences = {
        name: {f for f in ("client", "method", "endpoint") if getattr(s, f) != getattr(base, f)}
        for name, s in SPECS.items()
    }
    assert differences == {
        "baseline": set(),
        "new-client": {"client"},
        "new-connection": {"client"},
        "get": {"method"},
        "regional": {"endpoint"},
        "all-three": {"client", "method", "endpoint"},
        "curl": {"client", "method", "endpoint"},
    }


@pytest.mark.parametrize(
    ("name", "host", "method", "closes"),
    [
        ("baseline", f"{BUCKET}.s3.amazonaws.com", "HEAD", False),
        ("new-client", f"{BUCKET}.s3.amazonaws.com", "HEAD", False),
        ("new-connection", f"{BUCKET}.s3.amazonaws.com", "HEAD", True),
        ("get", f"{BUCKET}.s3.amazonaws.com", "GET", False),
        ("regional", f"{BUCKET}.s3.us-east-1.amazonaws.com", "HEAD", False),
        ("all-three", f"{BUCKET}.s3.us-east-1.amazonaws.com", "GET", False),
    ],
)
def test_each_boto3_prober_sends_what_its_spec_says(name, host, method, closes):
    prober = probe.Prober(SPECS[name], BUCKET, KEY, profile=None, region="us-east-1")
    seen: list[Any] = []
    stub(prober, 200, seen)
    assert [prober.request(), prober.request()] == ["200", "200"]
    assert prober.hosts == {host}
    assert {r.method for r in seen} == {method}
    assert all((r.headers.get("Connection") in (b"close", "close")) is closes for r in seen)
    assert all("Authorization" not in r.headers for r in seen)  # anonymous, like the attack script
    if SPECS[name].client == "new-client":
        assert prober._client is None  # nothing kept between requests
    else:
        assert prober._client is not None


@pytest.mark.parametrize("method", ["HEAD", "GET"])
def test_a_denied_request_is_reported_as_403(method):
    spec = SPECS["baseline"] if method == "HEAD" else SPECS["get"]
    prober = probe.Prober(spec, BUCKET, KEY, profile=None, region="us-east-1")
    stub(prober, 403, [])
    assert prober.request() == "403"


def test_curl_prober_uses_a_new_process_per_request(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(cmd, **_):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=f"403 192.0.2.{len(calls)} 1.1", stderr="")

    monkeypatch.setattr(probe.subprocess, "run", fake_run)
    prober = probe.Prober(SPECS["curl"], BUCKET, KEY, profile=None, region="us-east-1")
    assert [prober.request(), prober.request()] == ["403", "403"]
    assert calls[0][-1] == f"https://{BUCKET}.s3.us-east-1.amazonaws.com/{KEY}"
    assert "--head" not in calls[0]  # GET
    assert prober.remote_ips == {"192.0.2.1", "192.0.2.2"}
    assert prober.http_versions == {"1.1"}


def test_curl_failure_is_an_error_not_a_status(monkeypatch):
    monkeypatch.setattr(
        probe.subprocess,
        "run",
        lambda cmd, **_: subprocess.CompletedProcess(cmd, 28, stdout="000  0", stderr="timeout"),
    )
    prober = probe.Prober(SPECS["curl"], BUCKET, KEY, profile=None, region="us-east-1")
    assert prober.request() == "error:curl-exit-28"


def test_connection_counter_counts_new_and_reset_connections_per_thread():
    import logging

    counter = probe.ConnectionCounter()
    for msg, thread in [
        ("Starting new HTTPS connection (%d): %s:%s", "baseline"),
        ("Resetting dropped connection: %s", "new-connection"),
        ("Starting new HTTPS connection (%d): %s:%s", "new-connection"),
        ("https://%s:%s %s %s %s", "baseline"),  # an ordinary request line: not a connection
    ]:
        record = logging.LogRecord("urllib3.connectionpool", logging.DEBUG, __file__, 1, msg, None, None)
        record.threadName = thread
        counter.emit(record)
    assert counter.counts == {"baseline": 1, "new-connection": 2}


def test_by_connection_groups_consecutive_requests_on_one_connection():
    statuses = ["200", "200", "403", "403", "200"]
    assert probe.by_connection(statuses, [1, 1, 2, 2, 3]) == [
        [1, 1, 2, {"200": 2}],
        [2, 3, 4, {"403": 2}],
        [3, 5, 5, {"200": 1}],
    ]
    assert probe.by_connection(["200", "403", "200"], [1, 1, 1]) == [[1, 1, 3, {"200": 2, "403": 1}]]
    assert probe.by_connection([], []) == []


def test_loop_records_which_connection_each_request_went_on(monkeypatch):
    import threading

    counter = probe.ConnectionCounter()
    prober = probe.Prober(SPECS["baseline"], BUCKET, KEY, profile=None, region="us-east-1", counter=counter)
    stop = threading.Event()
    answers = iter([(1, "200"), (1, "200"), (2, "403")])

    def fake_request() -> str:
        connections, status = next(answers)
        counter.counts["baseline"] = connections  # what urllib3's log lines would have counted
        if len(prober.samples) == 2:
            stop.set()
        return status

    monkeypatch.setattr(prober, "request", fake_request)
    prober.loop(stop, interval=0)
    assert [s for _, s in prober.samples] == ["200", "200", "403"]
    assert prober.connection_of == [1, 1, 2]
