# Template: adding a check

A check is one file. Adding one touches four places: the check, its tests, the answer key
(if the lab has the issue) and, optionally, the Prowler mapping.

## 1. The check: `src/cloudlab/checks/<check_id>.py`

The module name **is** the check id. The registry picks the file up automatically.

```python
from __future__ import annotations

from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity


class MyNewCheck(Check):
    id = "service_thing_property"            # = the file name
    title = "Things must have the property"  # phrased as the requirement
    service = "ec2"
    resource_type = "AWS::EC2::Thing"        # CloudFormation-style type
    severity = Severity.MEDIUM               # critical / high / medium / low
    cis = ()                                 # e.g. ("2.2.1",) or () for custom
    references = ()                          # e.g. ("AWS FSBP EC2.7",)
    rationale = "What an attacker can do if this is wrong, in one or two sentences."
    recommendation = "What to change, concretely."
    auto_remediation = False                 # True only if remediate() below is implemented

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                things = ...  # prefer an inventory helper; add one to core/inventory.py if missing
            except ClientError as exc:
                yield self.errored(f"things/{region}", exc, region=region)
                continue
            for thing in things:
                common = {"region": region, "arn": ..., "name": inv.name_tag(thing.get("Tags"))}
                if ...:  # the safe condition
                    yield self.passed(thing["ThingId"], "Why it passes", **common)
                else:
                    yield self.failed(thing["ThingId"], "What is wrong, specifically", **common)
```

Rules of thumb:

- One finding per resource, every time: PASS as well as FAIL, so the report shows coverage.
- Never turn an exception into PASS. Catch `ClientError` per region (or per resource, if one bad resource should not hide the others) and yield `errored`.
- The message should say what is wrong with *this* resource ("allows 0.0.0.0/0 on 3306"), not repeat the title.
- Read-only calls only. The scanner role is `SecurityAudit`; check that your API call is covered by it (most `Describe*`, `Get*`, `List*` are).

If you add `remediate()`, put the actual fix in `src/cloudlab/fixes/<service>.py` as an
idempotent, dry-run-aware function returning `FixResult` (see `revoke_world_ingress`), and
call it from the check. Then check that `terraform/modules/remediation-policy` allows the
API call for lab-tagged resources only.

## 2. Tests: `tests/checks/test_<area>_checks.py`

At least: one vulnerable resource → FAIL, one safe resource → PASS, built with moto.

```python
def test_my_new_check_flags_the_bad_thing(ctx, checks):
    bad, good = make_things()  # create them with boto3 inside the moto fixture
    found = {f.resource_id: f for f in checks["service_thing_property"].detect(ctx)}
    assert found[bad].status is Status.FAIL
    assert found[good].status is Status.PASS
```

The `checks` and `ctx` fixtures are in `tests/conftest.py`. Run `make test`.

## 3. Answer key: `ground-truth.yaml`

If the lab has this issue, add it so the scorer can count it:

```yaml
  - id: GT-46                       # next free id
    title: Thing without the property
    category: incidental            # planted only if you also plant it in terraform/vulnerable
    area: ec2
    resource: {type: "AWS::EC2::Thing", name: "cloudlab-*"}
    detected_by: [service_thing_property]
    severity: medium
    iac: {resource: aws_thing.example, checkov: []}   # the Terraform resource, and Checkov rules that describe it
```

If it is a new **planted** issue, plant it in `terraform/vulnerable` (with the
`local.planted_tags` exception tags), mirror it in `tests/test_lab_e2e.py`'s `build_lab()`,
and the end-to-end test will hold you to detecting it.

## 4. Prowler mapping (optional): `benchmarks/prowler-mapping.yaml`

Map the new issue to the Prowler check IDs that test the same thing (they must exist in
`benchmarks/prowler-checks.txt`; a test enforces it), or leave `checks: []` with a note.

## 5. Docs

Regenerate the table in `docs/scanner.md` (a test fails until you do):

```bash
.venv/bin/cloudlab-scan list-checks --format markdown
```
