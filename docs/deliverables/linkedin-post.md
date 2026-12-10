# LinkedIn post

> **Draft.** Fill every `⟨…⟩` from [docs/results.md](../results.md) or cut the sentence.
> Attach the 2-minute video or the architecture diagram.

I spent the last four weeks breaking an AWS account on purpose. 🔓

The idea: build something insecure with Terraform, then see how well I can catch it, fix it
automatically, and stop it before deploy. With numbers, not vibes.

🧨 Break it: 25 deliberate misconfigurations (public buckets, SSH open to the internet, an
IAM privilege-escalation path, an admin Lambda…) and an answer key listing every one.

🔍 Catch it: a Python scanner with 33 checks (22 mapped to CIS controls), run through a read-only role. It
found ⟨x⟩ of 25 with ⟨n⟩ false positives. Prowler, on the same account: ⟨y⟩ of 25.

🛠️ Fix it automatically: CloudTrail → EventBridge → Lambda. Make a bucket public and the
change is reverted in ⟨t⟩ seconds (median of ⟨n⟩ runs). It only touches lab-tagged
resources, supports expiring exceptions, and logs every decision.

🚦 Stop it early: Checkov in CI caught 16 of the 23 issues that exist in Terraform. My
favourite miss: an admin-role attachment slipped through because the ARN was built from a
data source, which static analysis cannot resolve.

Biggest lesson: shift-left and runtime scanning are not rivals. Each caught what the other
could not.

Total cost: ⟨cost⟩. Code, answer key and results: ⟨link⟩

#AWS #CloudSecurity #Terraform #DevSecOps #Python
