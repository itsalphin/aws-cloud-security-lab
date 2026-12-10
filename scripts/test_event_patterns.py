#!/usr/bin/env python3
"""Check terraform/remediation/event-pattern.json with EventBridge's own matcher.

The unit tests use moto's matcher (moto's TestEventPattern API is a stub). This calls the
real `events:TestEventPattern` API for every fixture in tests/fixtures/events and compares
with tests/fixtures/events/pattern-cases.json. Read-only: creates nothing.
"""

from __future__ import annotations

import argparse
import json
import sys

from _lab import ROOT, session

FIXTURES = ROOT / "tests" / "fixtures" / "events"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile")
    p.add_argument("--region", default="us-east-1")
    args = p.parse_args(argv)
    events = session(args.profile, args.region).client("events")
    pattern = (ROOT / "terraform" / "remediation" / "event-pattern.json").read_text()
    cases = {
        k: v
        for k, v in json.loads((FIXTURES / "pattern-cases.json").read_text()).items()
        if not k.startswith("_")
    }
    failures = 0
    for name, expected in sorted(cases.items()):
        event = (FIXTURES / f"{name}.json").read_text()
        got = events.test_event_pattern(EventPattern=pattern, Event=event)["Result"]
        ok = got is expected
        failures += not ok
        print(f"{'ok ' if ok else 'BAD'} {name:35} expected={expected!s:5} aws={got}")
    print(f"\n{len(cases) - failures}/{len(cases)} match AWS")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
