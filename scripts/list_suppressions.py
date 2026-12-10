#!/usr/bin/env python3
"""List every `#checkov:skip=ID:reason` in terraform/ as a markdown table.

--check (used in CI): fail if a suppression has no reason, a reason shorter than
20 characters, or sits in terraform/vulnerable (that stack is supposed to fail).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = re.compile(r"#\s*checkov:skip=([A-Z0-9_]+)(?::(.*))?$")


def find(root: Path) -> list[tuple[str, int, str, str]]:
    found = []
    for tf in sorted(root.rglob("*.tf")):
        if ".terraform" in tf.parts:
            continue
        for n, line in enumerate(tf.read_text(encoding="utf-8").splitlines(), 1):
            m = SKIP.search(line.strip())
            if m:
                found.append((tf.relative_to(ROOT).as_posix(), n, m.group(1), (m.group(2) or "").strip()))
    return found


def problems(rows: list[tuple[str, int, str, str]]) -> list[str]:
    out = []
    for path, line, check, reason in rows:
        if len(reason) < 20:
            out.append(f"{path}:{line} {check}: reason missing or too short")
        if path.startswith("terraform/vulnerable/"):
            out.append(f"{path}:{line} {check}: no suppressions in the vulnerable stack")
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true")
    args = p.parse_args(argv)
    rows = find(ROOT / "terraform")
    print("| Where | Check | Reason |\n|---|---|---|")
    for path, line, check, reason in rows:
        print(f"| `{path}:{line}` | {check} | {reason.replace('|', '/')} |")
    print(f"\n{len(rows)} suppression(s)")
    bad = problems(rows)
    for b in bad:
        print("ERROR:", b, file=sys.stderr)
    return 1 if (args.check and bad) else 0


if __name__ == "__main__":
    sys.exit(main())
