"""Docs that are generated from, or point into, the code must not drift from it."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from cloudlab.cli import main

ROOT = Path(__file__).parents[1]
DOCS = sorted([ROOT / "README.md", *(ROOT / "docs").rglob("*.md"), ROOT / "benchmarks" / "README.md"])
LINK = re.compile(r"\]\(([^)\s#]+)(?:#[^)]*)?\)")


def test_scanner_doc_check_table_matches_code(capsys):
    assert main(["list-checks", "--format", "markdown"]) == 0
    table = capsys.readouterr().out.strip()
    doc = (ROOT / "docs" / "scanner.md").read_text(encoding="utf-8")
    block = doc.split("<!-- checks:begin -->\n", 1)[1].split("\n<!-- checks:end -->", 1)[0]
    assert block.strip() == table, "regenerate with: cloudlab-scan list-checks --format markdown"


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_resolve(doc):
    broken = [
        target
        for target in LINK.findall(doc.read_text(encoding="utf-8"))
        if not target.startswith(("http://", "https://", "mailto:"))
        and not (doc.parent / target).resolve().exists()
    ]
    assert broken == []
