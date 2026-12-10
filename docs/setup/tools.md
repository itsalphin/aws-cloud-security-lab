# Tools

| Tool | Version used | Needed for |
|---|---|---|
| Python | 3.12+ | scanner, remediator, scripts, tests |
| GNU make, bash | any recent | the Makefile |
| Terraform | 1.17.3 | all stacks |
| tflint + AWS ruleset | 0.66.0 + 0.50.0 | `make iac-check` |
| Checkov | 3.4.14 | `make iac-check`, `make iac-coverage` |
| AWS CLI v2 | 2.32.0+ for `aws login` | everything that touches AWS |
| Prowler | 5.54.0 (local) **or** Docker | `make prowler` |
| pre-commit | optional | local hooks in `.pre-commit-config.yaml` |

The Makefile looks in `.tools/` first and falls back to your `PATH`, so either install
style works. `.tools/` is git-ignored.

## Python package

```bash
make setup
```

Creates `.venv` and installs the package with its test tools (`pytest`, `moto`, `ruff`). The
CLI is then `.venv/bin/cloudlab-scan`.

## Terraform 1.17.3

Download the zip for your platform and its `SHA256SUMS` from
<https://releases.hashicorp.com/terraform/1.17.3/>, check the hash, and put the binary in
`.tools/bin/` (or install it any way you like and keep it on `PATH`). The Makefile sets
`TF_PLUGIN_CACHE_DIR=.tools/plugin-cache`, so the AWS provider is downloaded once for all
four stacks.

## tflint 0.66.0

Download from <https://github.com/terraform-linters/tflint/releases/tag/v0.66.0> (check it
against the release's `checksums.txt`) into `.tools/bin/`. The AWS ruleset version is pinned
in `.tflint.hcl`; `make iac-check` runs `tflint --init`, which installs it into
`.tools/tflint-plugins`.

## Checkov 3.4.14

Checkov pins many dependencies, so give it its own virtualenv instead of `.venv`:

```bash
python3 -m venv .tools/checkov-venv
```

```bash
.tools/checkov-venv/bin/pip install checkov==3.4.14
```

## AWS CLI v2

Install from <https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html>.
Version 2.32.0 or later is needed for `aws login`; see [account-setup.md](account-setup.md).

## Prowler 5.54.0

`scripts/run_prowler.sh` uses a local `prowler` if it reports version 5.54.0, otherwise the
official image `prowlercloud/prowler:5.54.0`. For a local install, use a separate virtualenv:

```bash
python3 -m venv .tools/prowler-venv
```

```bash
.tools/prowler-venv/bin/pip install prowler==5.54.0
```

and put `.tools/prowler-venv/bin` on your `PATH` for the `make prowler` run.

## pre-commit (optional)

```bash
.venv/bin/pip install pre-commit
```

```bash
.venv/bin/pre-commit install
```

The hooks are all local: refuse Terraform state, plans and real `tfvars`; refuse private
keys and AWS access key IDs; run ruff and `terraform fmt`.

## Checking the setup

```bash
make test
```

```bash
make iac-check
```

Both run without AWS credentials.
