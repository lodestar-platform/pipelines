# The checks of CI, with the same pinned tools (make tools). CI calls these targets.
SHELL := /bin/bash
.DEFAULT_GOAL := help

export PATH := $(CURDIR)/.tools/bin:$(PATH)
PYTHON ?= $(CURDIR)/.tools/venv/bin/python

.PHONY: docs-style-check help tools check workflows-check scripts-check python-check secrets-check docs-check candidate-run

help: ## List these commands
	@awk -F':.*## ' '/^[a-z-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

tools: ## Install the pinned tools and Python packages into ./.tools
	@scripts/tools.sh install

check: workflows-check scripts-check python-check secrets-check docs-check ## Run CI's checks, but its job on pins and the baseline

workflows-check: ## actionlint, zizmor (offline) and scripts/check_workflows.py
	@actionlint
	@zizmor --offline --no-progress .github
	@$(PYTHON) scripts/check_workflows.py

scripts-check: ## shellcheck, shfmt -d and bats
	@shellcheck -x policy/tests/*.sh scripts/*.sh scripts/ci/*.sh scripts/release/*.sh scripts/lib/*.sh infra/security/*.sh infra/security/local/*.sh infra/security/local/tests/*.bats tests/scripts/fixtures/*.sh tests/*.bats tests/scripts/*.bats tests/scripts/lib/*.bash
	@shfmt -d -i 2 -ci policy/tests/*.sh scripts/*.sh scripts/ci/*.sh scripts/release/*.sh scripts/lib/*.sh infra/security/local/*.sh infra/security/run.sh infra/security/project-checks.sh # not the frozen eight
	@bats tests/ tests/scripts/ infra/security/local/tests/

python-check: ## ruff and pytest
	@$(PYTHON) -m ruff check .
	@$(PYTHON) -m ruff format --check .
	@$(PYTHON) -m pytest -q

secrets-check: ## gitleaks over the whole history
	@gitleaks git --redact --no-banner .

# tools/docs_check.py and tools/naming_copy.py are sealed copies from the organization's .github repository.
docs-check: docs-style-check ## Check the Markdown pages (tools/docs-check.json) and that the copied checker is unedited
	@python3 -I tools/naming_copy.py check tools/docs_check.py
	@python3 -I tools/naming_copy.py check tools/naming_copy.py
	@python3 -I tools/docs_check.py

# markdownlint-cli2 v0.25.0. Nothing updates this pin by itself: take the digest of the new version from Docker Hub.
MARKDOWNLINT_IMAGE := davidanson/markdownlint-cli2@sha256:b08223e17462fa15145e5ec429cd965cda4f9bc006ead6cd4dacc7de1a4edb06

# The container reads the checkout and nothing else: no network, no write access, no rights.
docs-style-check: ## markdownlint over the pages (needs Docker; part of docs-check)
	@command -v docker >/dev/null || { echo "docs-style-check needs Docker" >&2; exit 127; }
	@docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
	  -v "$(CURDIR):/workdir:ro" $(MARKDOWNLINT_IMAGE) '**/*.md'

candidate-run: ## scripts/candidate-run.sh: try the release PR on a project before the release (PR=N, PROJECT=OWNER/REPO)
	@scripts/candidate-run.sh $(if $(PROJECT),--project "$(PROJECT)") $(PR)
