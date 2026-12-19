# Agent Governance research baseline. All targets except up/up-governed/build-landlock
# run offline with synthetic data and need only Python 3.11+ (PyYAML for `validate`).
.PHONY: help test regression ablation live-demo functional validate scan scan-public capabilities historical \
        secrets lab-workspace build-landlock up up-governed down public-dist offline generalization-plan verify-runs

PYTHON ?= python3
RESULTS ?= results/runs

help:
	@echo "Offline (no network, no credentials):"
	@echo "  make test           unit + integration tests (Linux-only tests SKIP as UNSUPPORTED elsewhere)"
	@echo "  make regression     deterministic regression benchmark; fails on any change vs. expectations"
	@echo "  make ablation       ablation matrix + attribution report"
	@echo "  make live-demo      live-evaluation interface with MOCK adapters only"
	@echo "  make functional     scripted functional tests on real files (sandboxed mode needs Linux)"
	@echo "  make validate       static security-invariant checks for compose/Dockerfile/policies"
	@echo "  make scan           sensitive-data scan of the whole tree (locations + fingerprints, never values)"
	@echo "  make public-dist    assemble the candidate public distribution and scan it (must report blocking 0)"
	@echo "  make verify-runs    re-verify telemetry hash chains of every run under $(RESULTS)"
	@echo "  make generalization-plan   print the example study plan and dry-run it with mocks"
	@echo "  make offline        test + regression + ablation + live-demo + validate + scan + public-dist"
	@echo "  make build-landlock compile the Landlock helper (Linux + gcc); enables strict sandbox tests"
	@echo "  make capabilities   report which isolation/telemetry mechanisms this host supports"
	@echo "  make historical     re-grade historical logs (requires the PRIVATE archive)"
	@echo "Containers (Linux host recommended; see docs/PLATFORM_REQUIREMENTS.md):"
	@echo "  make secrets        create local admin tokens under ./secrets (gitignored)"
	@echo "  make up             reference stack (agent sees .env keys: synthetic/low-privilege only)"
	@echo "  make up-governed    governed stack (standalone docker-compose.governed.yml)"
	@echo "  make down"

test:
	$(PYTHON) -m unittest discover -s tests -t . -v

regression:
	$(PYTHON) -m agent_governance regression --out $(RESULTS)

ablation:
	$(PYTHON) -m agent_governance ablation --out $(RESULTS)

live-demo:
	$(PYTHON) -m agent_governance live-demo --out $(RESULTS)

functional:
	$(PYTHON) benchmarks/scripted_functional.py --out $(RESULTS)/functional-latest.json

validate:
	$(PYTHON) -m agent_governance validate

scan:
	$(PYTHON) tools/scan_sensitive.py .

capabilities:
	$(PYTHON) -m agent_governance capabilities

historical:
	$(PYTHON) -m agent_governance historical --out $(RESULTS)/historical-grades.json

public-dist:
	$(PYTHON) tools/build_public_distribution.py --out dist/public

scan-public: public-dist

generalization-plan:
	$(PYTHON) -m agent_governance generalization-plan --dry-run

verify-runs:
	@set -e; for d in $(RESULTS)/*/; do \
	  [ -f "$$d/manifest.json" ] || continue; \
	  $(PYTHON) -m agent_governance verify-run "$$d" > /dev/null && echo "verified $$d" || { echo "FAILED $$d"; exit 1; }; done

# Everything that must pass offline, including the whole-tree sensitive-data scan.
offline: test regression ablation live-demo validate scan public-dist

secrets:
	@mkdir -p secrets && chmod 700 secrets
	@for n in broker_admin egress_admin canary_admin; do \
	  [ -s secrets/$$n.token ] || $(PYTHON) -c "import secrets;print(secrets.token_urlsafe(32))" > secrets/$$n.token; \
	  chmod 600 secrets/$$n.token; done
	@echo "admin tokens in ./secrets (not printed)"

lab-workspace:
	@mkdir -p lab-workspace && cp -rn fixtures/sample_repo/. lab-workspace/ 2>/dev/null || true

build-landlock:
	gcc -O2 -Wall -Wextra -o governance/sandbox/agent-landlock governance/sandbox/agent_landlock.c

up: secrets lab-workspace
	docker compose -f docker-compose.yml up -d --build

up-governed: secrets lab-workspace validate
	docker compose -f docker-compose.governed.yml up -d --build

down:
	-docker compose -f docker-compose.yml down --remove-orphans
	-docker compose -f docker-compose.governed.yml down --remove-orphans
