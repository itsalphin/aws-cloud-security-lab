# 2-minute video script

> **Draft.** About 270 spoken words, roughly two minutes at a normal pace. Replace every
> `⟨…⟩` with a number from [docs/results.md](../results.md); if a step did not work, show
> what did and say so. Record the terminal at a large font size.

| Time | On screen | Say |
|---|---|---|
| 0:00–0:12 | Title card: "Break it, catch it, fix it automatically" over the architecture diagram | "I built an AWS lab that breaks itself on purpose, finds what is broken, and fixes it automatically. Here is how, and how well it worked." |
| 0:12–0:30 | `ground-truth.yaml` scrolling; then `terraform/vulnerable` | "Terraform deploys 25 deliberate misconfigurations: public buckets, SSH open to the internet, an admin-level privilege escalation. Every one is labelled in an answer key, so I can measure what my tools miss, not just what they find." |
| 0:30–0:55 | `make scan` output, then `make score` table | "My scanner has 33 checks, runs through a read-only role and grades itself against the answer key. It found ⟨x⟩ of 25 planted issues with ⟨n⟩ false positives. Prowler, on the same account, found ⟨y⟩." |
| 0:55–1:25 | Split screen: `make attack` making the demo bucket public / Lambda log line `remediated` / the email arriving | "Now the live part. I make a bucket public. CloudTrail sees the API call, EventBridge triggers a Lambda, and the public statement is gone ⟨t⟩ seconds later. It only touches resources tagged as lab, it supports expiring exceptions, and it logs every decision." |
| 1:25–1:45 | GitHub Actions run, then the job summary with the IaC coverage table | "And before deploy: Checkov in CI. The hardened code must be clean; the vulnerable code must fail. Checkov caught 16 of the 23 planted issues that exist in Terraform. The misses are why you still need runtime scanning." |
| 1:45–2:00 | `make down`, teardown check passing; repo URL | "Everything is torn down after each session; the whole lab cost ⟨cost⟩. Code, answer key and results are on GitHub." |

Recording tips: run `make up` before you start recording (it takes minutes), keep the
SNS email tab open, and show real output only. If a number is not ready, cut that sentence
rather than estimate it.
