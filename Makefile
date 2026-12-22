.PHONY: setup tools test lint scan image dast gate demo assess agents-pins clean
SHELL := /usr/bin/env bash
export PATH := $(CURDIR)/.venv/bin:$(CURDIR)/.tools:$(PATH)

setup: tools ## Install everything into this folder
	python3.13 -m venv .venv
	.venv/bin/pip install --quiet --no-deps --require-hashes --requirement requirements-dev.txt

tools:
	scripts/install-tools.sh .tools

test: ## All tests: Python, policy, Semgrep rules, Terraform, admission
	pytest --quiet
	opa test policy
	semgrep scan --quiet --metrics off --test security/semgrep
	terraform -chdir=deploy/terraform init -backend=false -input=false > /dev/null
	terraform -chdir=deploy/terraform test
	scripts/test-admission.sh

lint:
	ruff check .
	ruff format --check .
	opa check --strict policy
	test -z "$$(opa fmt --list policy)"
	terraform fmt -check -recursive deploy/terraform
	shellcheck scripts/*.sh
	actionlint
	scripts/render.sh | kubeconform -strict -summary

scan: ## Every scan that doesn't need the app running
	scripts/scan.sh . reports

image: ## Build the image and scan it
	docker build --file app/Dockerfile --tag bank:local .
	mkdir -p reports
	trivy image bank:local --quiet --scanners vuln --format json --output reports/trivy-image.json

dast: ## Attack a running copy with ZAP
	scripts/dast.sh bank:local reports

gate: ## Decide, using the reports from scan, image and dast
	python -m shipgate.cli gate --stage main --reports reports --out reports/decision

demo: ## An insecure AI change is blocked, the fixed one passes
	scripts/demo.sh

assess: ## Score this repository against the target state
	python -m shipgate.cli assess --answers assessment/answers.yaml --target assessment/target.yaml

agents-pins: ## Print the MCP tool hashes for security/mcp-policy.yaml
	python -m scripts.pin_mcp_tools

clean:
	rm -rf reports .shipgate
