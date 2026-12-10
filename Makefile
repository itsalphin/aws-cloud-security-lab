# cloudlab - run `make help`. Every AWS-changing target prints what it creates and what it
# can cost; Terraform then shows its plan and asks before it changes anything.

SHELL := /bin/bash
.DEFAULT_GOAL := help

ACCOUNT_ID          ?= $(shell grep -h '^expected_account_id' terraform/vulnerable/terraform.tfvars 2>/dev/null | cut -d'"' -f2)
ADMIN_PROFILE       ?= cloudlab-admin
SCANNER_PROFILE     ?= cloudlab-scanner
REMEDIATION_PROFILE ?= cloudlab-remediation
REGION              := us-east-1
EXCEPTION_DAYS      ?= 3
# true when the account also holds non-lab resources (docs/setup/account-setup.md, path B)
EXISTING_ACCOUNT    ?= $(if $(shell grep -hE '^existing_account_mode *= *true' terraform/vulnerable/terraform.tfvars 2>/dev/null),true,false)
EXISTING_FLAG       := $(if $(filter true,$(EXISTING_ACCOUNT)),--existing-account)

PYTHON  ?= python3
PY      := .venv/bin/python
SCAN    := .venv/bin/cloudlab-scan
TF      := $(if $(wildcard .tools/bin/terraform),.tools/bin/terraform,terraform)
TFLINT  := $(if $(wildcard .tools/bin/tflint),.tools/bin/tflint,tflint)
CHECKOV := $(if $(wildcard .tools/checkov-venv/bin/python),.tools/checkov-venv/bin/python -m checkov.main,checkov)
STACKS  := bootstrap vulnerable remediation secure
# Planted resources carry a remediation exception until this date (works with macOS and GNU date).
EXCEPTION_UNTIL := $(shell date -u -v+$(EXCEPTION_DAYS)d +%Y-%m-%d 2>/dev/null || date -u -d "+$(EXCEPTION_DAYS) days" +%Y-%m-%d)

export TF_PLUGIN_CACHE_DIR := $(CURDIR)/.tools/plugin-cache
export TFLINT_PLUGIN_DIR   := $(CURDIR)/.tools/tflint-plugins
export CHECKPOINT_DISABLE  := 1
# Checkov: do not download guideline links from Prisma Cloud (results are unaffected)
export BC_SKIP_MAPPING     := TRUE

.PHONY: help guard-account setup test lint fmt iac-check suppressions iac-coverage \
        bootstrap up plant unplant status scan score prowler enforce dry-run attack ttr harden results \
        down restore-guardrails check-teardown

help: ## show this help
	@grep -hE '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[1m%-18s\033[0m %s\n", $$1, $$2}'

guard-account:
	@[[ "$(ACCOUNT_ID)" =~ ^[0-9]{12}$$ ]] || { echo "Set ACCOUNT_ID=<12-digit lab account id> or create terraform/vulnerable/terraform.tfvars"; exit 1; }

# ------------------------------------------------------------------ local only
setup: ## create .venv and install the scanner with dev tools (no AWS)
	@$(PYTHON) -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else "Python 3.12+ needed, e.g. make setup PYTHON=python3.12")'
	$(PYTHON) -m venv .venv && .venv/bin/pip install -q --upgrade pip && .venv/bin/pip install -q -e '.[dev]'
	@echo "Terraform, tflint and Checkov: see docs/setup/tools.md"

test: ## unit + integration tests on moto (no AWS, no credentials)
	.venv/bin/pytest

lint: ## ruff
	.venv/bin/ruff check src tests scripts && .venv/bin/ruff format --check src tests scripts

fmt: ## format Python and Terraform
	.venv/bin/ruff format src tests scripts && $(TF) fmt -recursive terraform

iac-check: ## fmt/validate + tflint + Checkov (hardened stacks must have zero failures)
	$(TF) fmt -check -recursive terraform
	@for s in $(STACKS); do $(TF) -chdir=terraform/$$s init -backend=false -input=false >/dev/null && $(TF) -chdir=terraform/$$s validate || exit 1; done
	$(TFLINT) --init --config "$(CURDIR)/.tflint.hcl" >/dev/null && $(TFLINT) --recursive --config "$(CURDIR)/.tflint.hcl"
	$(CHECKOV) -d terraform --skip-path terraform/vulnerable --framework terraform --quiet --compact
	$(PY) scripts/list_suppressions.py --check >/dev/null

suppressions: ## list every Checkov suppression and its reason
	$(PY) scripts/list_suppressions.py

iac-coverage: ## which planted issues Checkov catches before deploy -> reports/iac-coverage.*
	@mkdir -p reports
	-$(CHECKOV) -d terraform/vulnerable --framework terraform --quiet -o json > reports/checkov-vulnerable.json
	$(PY) scripts/iac_coverage.py reports/checkov-vulnerable.json --json reports/iac-coverage.json | tee reports/iac-coverage.md

# ----------------------------------------------------------------- AWS: create
bootstrap: guard-account ## ONE TIME: budget alert + scanner/remediation roles (free)
	@echo ">> Creates: AWS Budget 'cloudlab-monthly' with email alerts; IAM roles cloudlab-scanner (SecurityAudit)"
	@echo "   and cloudlab-remediation (lab-scoped fixes). Cost: none (Budgets and IAM are free)."
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/bootstrap init -input=false
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/bootstrap apply

up: guard-account ## deploy the vulnerable lab, plant the extra issues, deploy the remediator (dry-run)
	@echo ">> Creates: 1 VPC (no internet gateway, no NAT); 2 t4g.micro instances that are STOPPED right away;"
	@echo "   3 small gp3 volumes (at most about 17 GiB) and 1 snapshot of an empty volume; 4 S3 buckets with dummy text;"
	@echo "   1 CloudTrail trail (an account's first trail of management events is free); IAM users, roles and"
	@echo "   policies (free); 1 Lambda, 1 EventBridge rule, 1 SNS topic (free tier). No public IPs, no NAT,"
	@echo "   no Elastic IPs, no Config recorder."
	@echo "   Cost: mainly EBS storage, under 5 US cents per day at the gp3 list price of \$$0.08/GB-month, plus a few minutes of"
	@echo "   instance time before they stop. On the Free plan this comes out of your credits."
	@echo ">> Planted resources carry a remediation exception until $(EXCEPTION_UNTIL). Run 'make down' when you finish."
	@if ls reports/scan*.json reports/score.json reports/ttr.json reports/attacks-*.jsonl 2>/dev/null | grep -q .; then echo ">> NOTE: reports/ still holds results from an earlier session. Move them to reports-archive/ first so before/after numbers do not mix."; fi
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/vulnerable init -input=false
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/vulnerable apply -var exception_until=$(EXCEPTION_UNTIL) -var existing_account_mode=$(EXISTING_ACCOUNT)
	$(MAKE) plant
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/remediation init -input=false
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/remediation apply -var mode=dry-run

plant: guard-account ## make the snapshot public + give the console user a password (scripts/plant.py)
	$(PY) scripts/plant.py plant --profile $(ADMIN_PROFILE) --expect-account $(ACCOUNT_ID)

unplant: guard-account ## undo plant
	$(PY) scripts/plant.py cleanup --profile $(ADMIN_PROFILE) --expect-account $(ACCOUNT_ID)

status: guard-account ## show guardrails and planted state (read-only)
	$(PY) scripts/plant.py status --profile $(ADMIN_PROFILE) --expect-account $(ACCOUNT_ID)

# ------------------------------------------------------------------- AWS: read
scan: ## scan with the read-only role -> reports/scan.{json,sarif,html}
	$(SCAN) scan --profile $(SCANNER_PROFILE) --region $(REGION) --out reports/scan --format terminal json sarif html
	@[[ -f reports/scan-before.json ]] || { cp reports/scan.json reports/scan-before.json && echo "saved reports/scan-before.json"; }

score: ## detection rate + false positives against ground-truth.yaml -> reports/score.*
	$(SCAN) score --scan reports/scan.json --markdown reports/score.md --json reports/score.json $(EXISTING_FLAG)

prowler: ## run Prowler 5.54.0 (read-only) and compare -> reports/prowler-compare.*
	PROFILE=$(SCANNER_PROFILE) scripts/run_prowler.sh
	$(SCAN) compare-prowler --scan reports/scan.json --prowler $$(ls -t reports/prowler/*.ocsf.json | head -1) \
	  --markdown reports/prowler-compare.md --json reports/prowler-compare.json $(EXISTING_FLAG)

# ------------------------------------------------------- AWS: remediation demo
enforce: guard-account ## switch the remediator from dry-run to enforce
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/remediation apply -var mode=enforce

dry-run: guard-account ## switch the remediator back to dry-run
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/remediation apply -var mode=dry-run

attack: guard-account ## make the 5 risky changes on demo resources and time the reverts
	$(PY) scripts/simulate_attacks.py --profile $(ADMIN_PROFILE) --expect-account $(ACCOUNT_ID)

ttr: ## time-to-remediate from the Lambda audit log -> reports/ttr.*
	$(PY) scripts/measure_ttr.py --profile $(ADMIN_PROFILE)

harden: guard-account ## fix the last scan's findings with the remediation role (shows a dry run, asks), rescan
	$(SCAN) remediate --scan reports/scan.json --profile $(REMEDIATION_PROFILE) --ignore-exceptions
	@read -r -p "Apply these fixes to account $(ACCOUNT_ID)? [y/N] " a && [[ "$$a" == y ]]
	$(SCAN) remediate --scan reports/scan.json --profile $(REMEDIATION_PROFILE) --ignore-exceptions --apply --expect-account $(ACCOUNT_ID)
	$(SCAN) scan --profile $(SCANNER_PROFILE) --region $(REGION) --out reports/scan-after --format terminal json html

results: ## fill the tables in docs/results.md from reports/
	@[ -f reports/iac-coverage.json ] || $(MAKE) iac-coverage
	$(PY) scripts/collect_results.py --write-docs

# ------------------------------------------------------------------ AWS: delete
down: guard-account ## tear the lab down (bootstrap stays), restore guardrails, check nothing billable is left
	-$(PY) scripts/plant.py cleanup --profile $(ADMIN_PROFILE) --expect-account $(ACCOUNT_ID)
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/remediation destroy -var mode=dry-run
	AWS_PROFILE=$(ADMIN_PROFILE) $(TF) -chdir=terraform/vulnerable destroy -var existing_account_mode=$(EXISTING_ACCOUNT)
	@if [[ "$(EXISTING_ACCOUNT)" == true ]]; then echo "existing-account mode: account-wide settings were never changed; nothing to restore"; else $(MAKE) restore-guardrails; fi
	$(MAKE) check-teardown

restore-guardrails: guard-account ## account S3 BPA on, strict password policy, EBS encryption by default
	@[[ "$(EXISTING_ACCOUNT)" != true ]] || { echo "Refusing: existing-account mode never changed these, and overwriting your own settings is not this tool's call."; exit 1; }
	$(PY) scripts/plant.py restore-guardrails --profile $(ADMIN_PROFILE) --expect-account $(ACCOUNT_ID)

check-teardown: ## list anything billable or lab-related that is still there (read-only)
	$(PY) scripts/teardown_check.py --profile $(ADMIN_PROFILE) --region $(REGION)
