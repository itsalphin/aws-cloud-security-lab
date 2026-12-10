# Benchmarks

| File | What it is |
|---|---|
| `prowler-mapping.yaml` | Ground-truth issue -> equivalent Prowler check IDs (and `related` checks that are not counted) |
| `prowler-checks.txt` | All 687 AWS check IDs in Prowler 5.54.0 (from the PyPI wheel, `prowler/providers/aws/services/*/<check>/<check>.metadata.json`). The test suite rejects mapping entries that are not in this list |
| `triage.yaml` | Verdicts for real findings that are not part of the lab (AWS account defaults) |

The comparison is produced by `make prowler` (runs Prowler in Docker or from a local install,
see `scripts/run_prowler.sh`) and `cloudlab-scan compare-prowler`. Results go to
`reports/` (git-ignored) and the numbers you choose to publish go into `docs/results.md`.

**Fairness rules used in the comparison**

1. Both tools scan the same account, region (`us-east-1`) and point in time (run back to back).
2. A Prowler check counts only if its purpose matches the issue (listed under `checks`).
   Checks that only catch a precondition go under `related` and are shown, not counted.
3. Prowler findings on lab resources that ground truth does not list are reported as
   "Prowler-only candidates" - they may be real issues our scanner does not cover.
