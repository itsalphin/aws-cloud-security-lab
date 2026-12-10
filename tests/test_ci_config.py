"""Guards for the CI and Makefile wiring that a green build would not reveal."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]


def _checkov_commands() -> list[str]:
    text = (ROOT / "Makefile").read_text() + (ROOT / ".github" / "workflows" / "iac-security.yml").read_text()
    text = text.replace("\\\n", " ")  # join continued lines
    return [line for line in text.splitlines() if re.search(r"(?:\bcheckov|\$\(CHECKOV\))\s+-d\b", line)]


def test_checkov_is_given_one_directory_per_run():
    """Checkov 3.4.14 scanned only the first of several -d flags, silently skipping the rest."""
    commands = _checkov_commands()
    assert commands, "no Checkov invocations found"
    for command in commands:
        assert len(re.findall(r"\s-d\s", f" {command} ")) == 1, command


def test_hardened_scan_covers_every_stack_except_vulnerable():
    hardened = [c for c in _checkov_commands() if "--skip-path terraform/vulnerable" in c]
    assert len(hardened) == 2  # Makefile iac-check + CI
    assert all(" -d terraform " in f" {c} " for c in hardened)
    stacks = {p.name for p in (ROOT / "terraform").iterdir() if p.is_dir()}
    assert stacks == {"bootstrap", "vulnerable", "remediation", "secure", "modules"}, (
        "a new stack was added: make sure the hardened Checkov run should cover it"
    )


def test_workflows_pin_actions_to_commit_shas():
    for wf in (ROOT / ".github" / "workflows").glob("*.yml"):
        for step in (s for job in yaml.safe_load(wf.read_text())["jobs"].values() for s in job["steps"]):
            if "uses" in step:
                assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), (wf.name, step["uses"])
