# Four-week plan

Written for evenings and weekends around college: about 8 to 10 hours a week, three or four
sittings. Every AWS sitting ends with `make down` and [the teardown checklist](teardown-checklist.md).
Each week ends with that phase's five interview questions ([interview prep](interview/questions.md)),
answered out loud without notes.

## Week 1: Break it (the lab and the account)

| Sitting | Do | Output |
|---|---|---|
| 1 | Create the account and lock it down: [account setup](setup/account-setup.md) steps 1 to 5. Install tools, `make setup`, `make test`, `make iac-check` | MFA on root and your admin user, CLI working, tests green |
| 2 | `make bootstrap`. Read [cost guardrails](cost-guardrails.md) and the [architecture](architecture.md) | budget alert in place, two roles assumable |
| 3 | Read `terraform/vulnerable/` next to `ground-truth.yaml`. For eight planted issues, write in your own words what an attacker could do with it | a page of notes (keep it for the blog post) |
| 4 | First session: `make up`, look at every resource in the console, find three planted issues by hand, `make down`, full teardown checklist | one clean up/down cycle; billing page checked |

## Week 2: Catch it (the scanner)

| Sitting | Do | Output |
|---|---|---|
| 1 | Read `src/cloudlab/core/` and three checks of different kinds (one S3, one IAM, one network) with their tests. Read [scanner.md](scanner.md) | can explain how a check becomes a finding |
| 2 | **Exercise #1** ([exercises](exercises.md)): write `ebs_snapshot_public.detect()`, remove the `xfail` markers | your first check, tests green |
| 3 | AWS session: `make up`, `make scan`, `make score`, triage any unlabelled findings, `make prowler`, `make results`, `make down` | first real detection rate, false positives, Prowler comparison in `docs/results.md` |
| 4 | Read the Prowler-only candidates. Pick one real gap and write a new check for it with [the template](templates/new-check.md), or write down why it is out of scope | a second check of your own, or a documented decision |

## Week 3: Fix it automatically (the remediator)

| Sitting | Do | Output |
|---|---|---|
| 1 | Read `src/cloudlab/remediator/` in this order: `routes.py`, `policy.py`, `handler.py`, `audit.py`. Read [remediation.md](remediation.md) | can draw the event flow from memory |
| 2 | **Exercise #2**: write `require_imdsv2()`, remove the `xfail` markers | your first remediation, tests green |
| 3 | AWS session: `make up`, `make attack` in dry-run (see `would-remediate`), `make enforce`, attack three times (`--repeat 3`), `make ttr`, `make harden`, `make results`, `make down` | measured time-to-remediate and posture before/after |
| 4 | Copy one real CloudTrail event from that session into `tests/fixtures/events/` and make the tests use it. Check the pattern against real EventBridge: `scripts/test_event_patterns.py --profile cloudlab-admin` | the event fixtures are no longer only hand-written |

## Week 4: Shift left, then tell people

| Sitting | Do | Output |
|---|---|---|
| 1 | Create a **public** GitHub repo. Before the first push: `pre-commit run --all-files`, `git status` shows no `tfvars`, state or `reports/`. Push, watch both workflows, open the Security tab | CI green, hardened SARIF in the Security tab, IaC coverage in the job summary |
| 2 | Read [shift-left.md](shift-left.md). Re-run `make iac-coverage` and confirm the 16/23 (or explain the difference) | you can explain why IaC scanning missed what it missed |
| 3 | Final AWS session for clean numbers: the whole [runbook](runbook.md) once, start to finish, then `make results`. Fill in cost from the Billing console | `docs/results.md` complete, every number dated |
| 4 | Turn the drafts into finished pieces using only numbers from `docs/results.md`: [blog post](deliverables/blog-post.md), [2-minute video](deliverables/video-script.md), [resume bullets](deliverables/resume-bullets.md), [LinkedIn post](deliverables/linkedin-post.md). Do a mock interview with all 20 questions | published post, video, updated resume |

## Definition of done

- [ ] Clean account → `make up` → `make scan` shows every planted issue (GT-11 included, after exercise #1), and `make score` reports it with zero untriaged findings.
- [ ] Making the demo bucket public is reverted automatically (`make attack`, `s3-public` = `reverted`).
- [ ] `make down` leaves nothing billable (`make check-teardown` exits 0, checklist done).
- [ ] Both exercises written by you, tests green, `xfail` markers removed.
- [ ] `docs/results.md` filled from real runs, with dates; nothing in the write-ups that is not in it.
