#!/usr/bin/env python3
"""Experiment: after the demo bucket is made public and then fixed, how long does each
kind of anonymous reader keep being allowed to read its object?

On 2026-12-10 the attack script's anonymous reader (one unsigned boto3 client, HEAD
requests, the global s3.amazonaws.com endpoint) could read the object for about 190 s,
while a fresh curl GET per request to the regional endpoint was denied 9.5 s after the
change. This script changes one of those things at a time. All probers run at the same
time, during the same exposure, so they all see the same S3 change:

  prober          client                                   method  endpoint
  baseline        one unsigned boto3 client, reused        HEAD    global   (the attack script's reader)
  new-client      a new boto3 client for every request     HEAD    global
  new-connection  one client, but "Connection: close"      HEAD    global
  get             one client, reused                       GET     global
  regional        one client, reused                       HEAD    regional
  all-three       a new boto3 client for every request     GET     regional
  curl            a new curl process for every request    GET     regional (the 2026-12-10 by-hand test)

Each run (--runs N):
  1. deletes the demo bucket's Block Public Access and adds a public-read statement:
     the same two calls as simulate_attacks.py s3-public;
  2. starts the probers right after the policy call returns, one request per --interval each;
  3. after --exposure seconds fixes the bucket itself with the remediator's two calls (the
     original policy back, then Block Public Access on), so the fix time is known exactly;
  4. stops once every prober has been denied for --settle seconds in a row, or --observe
     seconds after the fix.
It always restores Block Public Access and the original policy. It refuses to run while the
remediator is in enforce mode, which would race its fix (run `make dry-run` first).

Every request's host and every new connection are recorded per prober, so the output shows
whether each prober really differs from the baseline only in the one thing it is meant to.
For the probers that reuse one client, it also records which connection each request went
on, and which answers each connection got.

Writes reports/s3-exposure-<time>.jsonl, one record per run. Cost: a few thousand S3
requests per run (well under one US cent); the bucket holds one dummy text file.
"""

from __future__ import annotations

import argparse
import itertools
import json
import logging
import platform
import statistics
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import boto3
import botocore
import urllib3
from _lab import REPORTS, error_code, iso, now, require_account, session, tf_outputs
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from simulate_attacks import ALL_ON, PUBLIC_SID

ALLOWED, DENIED = "200", "403"


@dataclass(frozen=True)
class Spec:
    name: str
    client: str  # reused | new-client | new-connection | curl
    method: str  # HEAD | GET
    endpoint: str  # global | regional


PROBERS = (
    Spec("baseline", "reused", "HEAD", "global"),
    Spec("new-client", "new-client", "HEAD", "global"),
    Spec("new-connection", "new-connection", "HEAD", "global"),
    Spec("get", "reused", "GET", "global"),
    Spec("regional", "reused", "HEAD", "regional"),
    Spec("all-three", "new-client", "GET", "regional"),
    Spec("curl", "curl", "GET", "regional"),
)


class ConnectionCounter(logging.Handler):
    """Counts the HTTPS connections urllib3 opens, per thread (each prober is one thread)."""

    MARKERS = ("Starting new HTTPS connection", "Resetting dropped connection")

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.counts: Counter[str] = Counter()

    def emit(self, record: logging.LogRecord) -> None:
        if str(record.msg).startswith(self.MARKERS):
            self.counts[record.threadName] += 1


def _close_connection(request: Any, **_: Any) -> None:
    request.headers["Connection"] = "close"


class Prober:
    def __init__(
        self,
        spec: Spec,
        bucket: str,
        key: str,
        profile: str | None,
        region: str,
        counter: ConnectionCounter | None = None,
    ) -> None:
        self.spec, self.bucket, self.key = spec, bucket, key
        self.profile, self.region = profile, region
        self.counter = counter
        self.samples: list[tuple[float, str]] = []  # (time.monotonic() when the answer came, status)
        self.connection_of: list[int] = []  # per sample: connections this thread had opened by then
        self.hosts: set[str] = set()
        self.remote_ips: set[str] = set()  # curl only
        self.http_versions: set[str] = set()  # curl only
        self._session: boto3.Session | None = None
        self._client: Any = None

    # -- boto3 -----------------------------------------------------------------
    def _record_host(self, request: Any, **_: Any) -> None:
        self.hosts.add(urlsplit(request.url).hostname or "")

    def _make_client(self) -> Any:
        if self._session is None:  # one Session per prober thread; Sessions are not thread-safe
            self._session = boto3.Session(profile_name=self.profile or None, region_name=self.region)
        # The baseline is built exactly like simulate_attacks.py's anonymous client.
        config = Config(signature_version=UNSIGNED)
        if self.spec.endpoint == "regional":
            config = config.merge(Config(s3={"us_east_1_regional_endpoint": "regional"}))
        client = self._session.client("s3", config=config)
        client.meta.events.register("before-send.s3", self._record_host)
        if self.spec.client == "new-connection":
            client.meta.events.register("request-created.s3", _close_connection)
        return client

    def _boto3(self) -> str:
        fresh = self.spec.client == "new-client"
        if fresh or self._client is None:
            client = self._make_client()
            if not fresh:
                self._client = client
        else:
            client = self._client
        try:
            if self.spec.method == "HEAD":
                client.head_object(Bucket=self.bucket, Key=self.key)
            else:
                # Read to the end and do not close(): closing the body would also close the
                # connection, and GET must differ from HEAD only in the method.
                client.get_object(Bucket=self.bucket, Key=self.key)["Body"].read()
            return ALLOWED
        except ClientError as exc:
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            return str(status or error_code(exc) or "error")
        except (BotoCoreError, OSError) as exc:
            return f"error:{type(exc).__name__}"
        finally:
            if fresh:
                client.close()

    # -- curl ------------------------------------------------------------------
    def url(self) -> str:
        host = "s3.amazonaws.com" if self.spec.endpoint == "global" else f"s3.{self.region}.amazonaws.com"
        return f"https://{self.bucket}.{host}/{self.key}"

    def _curl(self) -> str:
        url = self.url()
        self.hosts.add(urlsplit(url).hostname or "")
        cmd = ["curl", "-sS", "-o", "/dev/null", "--max-time", "10"]
        if self.spec.method == "HEAD":
            cmd.append("--head")
        cmd += ["-w", "%{http_code} %{remote_ip} %{http_version}", url]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"error:{type(exc).__name__}"
        code, ip, version = [*out.stdout.split(), "", "", ""][:3]
        if ip:
            self.remote_ips.add(ip)
        if version:
            self.http_versions.add(version)
        return code if code and code != "000" else f"error:curl-exit-{out.returncode}"

    # -- loop ------------------------------------------------------------------
    def request(self) -> str:
        return self._curl() if self.spec.client == "curl" else self._boto3()

    def loop(self, stop: threading.Event, interval: float) -> None:
        while not stop.is_set():
            started = time.monotonic()
            status = self.request()
            self.samples.append((time.monotonic(), status))
            self.connection_of.append(self.counter.counts[self.spec.name] if self.counter else 0)
            stop.wait(max(0.0, interval - (time.monotonic() - started)))


# ------------------------------------------------------------------ pure parts (unit-tested)
def summarize(samples: list[tuple[float, str]], t_change: float, t_fix: float) -> dict[str, Any]:
    """What one prober saw. `*_after_fix_s` are seconds after the fix returned; `exposed_s`
    is seconds after the change, like simulate_attacks.py's exposed_seconds."""
    samples = sorted(samples)
    allowed = [t for t, s in samples if s == ALLOWED]
    after = [(t, s) for t, s in samples if t >= t_fix]
    last_allowed = max((t for t, s in after if s == ALLOWED), default=None)
    denied_from = next(
        (t for t, s in after if s == DENIED and (last_allowed is None or t > last_allowed)), None
    )
    changes = [samples[0]] if samples else []
    changes += [b for a, b in itertools.pairwise(samples) if a[1] != b[1]]

    def rel(t: float | None, origin: float) -> float | None:
        return None if t is None else round(t - origin, 1)

    return {
        "requests": len(samples),
        "statuses": dict(Counter(s for _, s in samples)),
        "first_allowed_s": rel(min(allowed) if allowed else None, t_change),
        "last_allowed_after_fix_s": rel(last_allowed, t_fix),
        "denied_from_after_fix_s": rel(denied_from, t_fix),
        "exposed_s": rel(denied_from, t_change) if allowed else None,
        "flips": max(len(changes) - 1, 0),
        "timeline": [[rel(t, t_change), s] for t, s in changes],  # seconds after the change
    }


def by_connection(statuses: list[str], connection_of: list[int]) -> list[list[Any]]:
    """Runs of consecutive requests on the same connection, requests numbered from 1:
    [connection, first request, last request, {status: count}]."""
    runs: list[list[Any]] = []
    for number, (status, conn) in enumerate(zip(statuses, connection_of, strict=True), start=1):
        if runs and runs[-1][0] == conn:
            runs[-1][2] = number
            runs[-1][3][status] = runs[-1][3].get(status, 0) + 1
        else:
            runs.append([conn, number, number, {status: 1}])
    return runs


def settled(sample_lists: list[list[tuple[float, str]]], t_fix: float, settle: float, at: float) -> bool:
    """True once every prober has answered, and only been denied, for the last `settle` s."""
    if at - t_fix < settle:
        return False
    for samples in sample_lists:
        recent = [s for t, s in list(samples) if t >= at - settle]
        if not recent or any(s != DENIED for s in recent):
            return False
    return True


# ---------------------------------------------------------------------------- AWS
def restore(s3: Any, bucket: str, original: str | None) -> None:
    """The remediator's two fixes: the public statement gone, Block Public Access on."""
    if original:
        s3.put_bucket_policy(Bucket=bucket, Policy=original)
    else:
        s3.delete_bucket_policy(Bucket=bucket)
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=ALL_ON)


def one_run(
    s3: Any, bucket: str, key: str, original: str | None, args: argparse.Namespace, index: int
) -> dict[str, Any]:
    counter = ConnectionCounter()
    log = logging.getLogger("urllib3.connectionpool")
    log.setLevel(logging.DEBUG)
    log.propagate = False
    log.addHandler(counter)
    probers = [Prober(spec, bucket, key, args.profile, args.region, counter) for spec in PROBERS]
    stop = threading.Event()
    threads: list[threading.Thread] = []
    record: dict[str, Any] = {"record_type": "cloudlab.s3-exposure/v1", "run": index, "outcome": "pending"}
    t_change = t_fix = None
    try:
        s3.delete_public_access_block(Bucket=bucket)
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
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(doc))
        except ClientError as exc:
            record["outcome"] = f"prevented: PutBucketPolicy refused ({error_code(exc)})"
            return record
        t_change = time.monotonic()
        record["change_returned_at"] = iso(now())
        for p in probers:
            thread = threading.Thread(
                target=p.loop, args=(stop, args.interval), name=p.spec.name, daemon=True
            )
            thread.start()
            threads.append(thread)
        time.sleep(max(0.0, args.exposure - (time.monotonic() - t_change)))
        restore(s3, bucket, original)
        t_fix = time.monotonic()
        record["fix_returned_at"] = iso(now())
        record["fix_returned_s"] = round(t_fix - t_change, 1)
        while time.monotonic() - t_fix < args.observe:
            if settled([p.samples for p in probers], t_fix, args.settle, time.monotonic()):
                break
            time.sleep(1)
        record["settled"] = settled([p.samples for p in probers], t_fix, args.settle, time.monotonic())
        record["outcome"] = "measured"
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=30)
        log.removeHandler(counter)
        try:
            restore(s3, bucket, original)
            record["cleanup"] = "restored Block Public Access and the original policy"
        except ClientError as exc:
            record["cleanup"] = f"FAILED: {exc} - restore the demo bucket by hand (terraform apply)"
    if t_change is not None and t_fix is not None:
        record["probers"] = {
            p.spec.name: {
                "client": p.spec.client,
                "method": p.spec.method,
                "endpoint": p.spec.endpoint,
                "hosts": sorted(h.removeprefix(f"{bucket}.") for h in p.hosts),
                "connections": len(p.samples) if p.spec.client == "curl" else counter.counts[p.spec.name],
                "remote_ips": len(p.remote_ips) if p.spec.client == "curl" else None,
                "http_versions": sorted(p.http_versions) if p.spec.client == "curl" else None,
                # The other probers use a new connection for every request (connections == requests).
                "by_connection": (
                    by_connection([s for _, s in p.samples], p.connection_of)
                    if p.spec.client == "reused"
                    else None
                ),
                **summarize(p.samples, t_change, t_fix),
            }
            for p in probers
        }
    return record


def print_run(record: dict[str, Any]) -> None:
    print(
        f"run {record['run']}: {record['outcome']}; change {record.get('change_returned_at', '-')}, "
        f"fix returned +{record.get('fix_returned_s', '-')} s; settled={record.get('settled')}; "
        f"cleanup: {record.get('cleanup')}"
    )
    print(
        f"  {'prober':15}{'host':28}{'reqs':>5}{'conns':>6}  {'first 200':>9}  "
        f"{'last 200 after fix':>18}  {'denied from (after fix)':>23}  flips"
    )
    for name, p in (record.get("probers") or {}).items():
        print(
            f"  {name:15}{','.join(p['hosts']):28}{p['requests']:>5}{p['connections']:>6}  "
            f"{p['first_allowed_s']!s:>9}  {p['last_allowed_after_fix_s']!s:>18}  "
            f"{p['denied_from_after_fix_s']!s:>23}  {p['flips']}"
        )
    for name, p in (record.get("probers") or {}).items():
        if p.get("by_connection"):
            runs = "; ".join(f"connection {c}: requests {a}-{b} {s}" for c, a, b, s in p["by_connection"])
            print(f"  {name}: {runs}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--profile", help="admin profile (default: AWS_PROFILE)")
    p.add_argument("--expect-account", required=True)
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--runs", type=int, default=1, help="exposures to measure (default 1)")
    p.add_argument("--exposure", type=float, default=10, help="seconds public before the fix (default 10)")
    p.add_argument(
        "--observe", type=float, default=300, help="max seconds to watch after the fix (default 300)"
    )
    p.add_argument("--settle", type=float, default=30, help="stop once all denied this long (default 30)")
    p.add_argument(
        "--interval", type=float, default=1.0, help="seconds between a prober's requests (default 1)"
    )
    p.add_argument("--pause", type=float, default=60, help="seconds between runs (default 60)")
    args = p.parse_args(argv)

    vulnerable = tf_outputs("vulnerable")
    mode = tf_outputs("remediation", required=False).get("mode")
    if mode == "enforce":
        sys.exit(
            "The remediator is in enforce mode and would race this script's fix. Run `make dry-run` first."
        )
    sess = session(args.profile, args.region)
    require_account(sess, args.expect_account)
    s3, bucket = sess.client("s3"), vulnerable["demo"]["bucket"]
    objects = s3.list_objects_v2(Bucket=bucket, MaxKeys=1).get("Contents", [])
    if not objects:
        sys.exit(f"{bucket} is empty: nothing for the probers to read.")
    key = objects[0]["Key"]
    try:
        original: str | None = s3.get_bucket_policy(Bucket=bucket)["Policy"]
    except ClientError as exc:
        if error_code(exc) != "NoSuchBucketPolicy":
            raise
        original = None
    if original and PUBLIC_SID in original:
        sys.exit(f"{bucket} still has the {PUBLIC_SID} statement from an earlier run: restore it first.")
    pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    if not all(pab.get(k) for k in ALL_ON):
        sys.exit(f"{bucket} does not have all four Block Public Access settings on: restore it first.")

    try:
        curl = subprocess.run(["curl", "--version"], capture_output=True, text=True, check=False).stdout
    except OSError:
        sys.exit("curl is needed for the curl prober.")
    versions = {
        "python": platform.python_version(),
        "boto3": boto3.__version__,
        "botocore": botocore.__version__,
        "urllib3": urllib3.__version__,
        "curl": curl.split(" ")[1] if curl.startswith("curl ") else "unknown",
    }
    print(f"remediator mode: {mode or 'not deployed'}; versions: {versions}")
    REPORTS.mkdir(exist_ok=True)
    out = REPORTS / f"s3-exposure-{now():%Y%m%dT%H%M%SZ}.jsonl"
    records = []
    for index in range(1, args.runs + 1):
        if index > 1:
            time.sleep(args.pause)
        record = one_run(s3, bucket, key, original, args, index)
        record.update(
            remediator_mode=mode,
            versions=versions,
            settings={k: getattr(args, k) for k in ("exposure", "observe", "settle", "interval")},
        )
        records.append(record)
        with out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        print_run(record)
        if record["outcome"] != "measured" or str(record.get("cleanup", "")).startswith("FAILED"):
            break

    print("\ndenied from (s after the fix), per prober across runs:")
    for spec in PROBERS:
        values = [
            r["probers"][spec.name]["denied_from_after_fix_s"]
            for r in records
            if r.get("probers") and r["probers"][spec.name]["denied_from_after_fix_s"] is not None
        ]
        median = statistics.median(values) if values else None
        print(f"  {spec.name:15} {values}  median {median}")
    print(f"\nwrote {out}")
    return 1 if any(str(r.get("cleanup", "")).startswith("FAILED") for r in records) else 0


if __name__ == "__main__":
    sys.exit(main())
