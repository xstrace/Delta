.PHONY: build check verify-dns collect-oast eval stats

PYTHON ?= python3

build: ## Run all quality/provenance/zero-FP gates and compile feeds/ + feeds/all.csv
	$(PYTHON) src/build.py

check: ## CI drift & gate check (fails if any gate fails or feeds/ is out of sync with kb/)
	$(PYTHON) src/build.py --check

verify-dns: ## Live DNS NS/A/wildcard/IANA-TLD & domain-parking audit for all curated domains
	$(PYTHON) src/verify_dns.py

collect-oast: ## Refresh live-fingerprinted self-hosted OAST fleet and recompile feeds/
	$(PYTHON) src/collectors/oast_selfhosted.py
	$(PYTHON) src/build.py

eval: ## Run attacker-perspective attack-chain replay, DFIR blind tests & rename-fragility audit
	$(PYTHON) src/eval_coverage.py

stats: ## Print compiled feed manifest summary
	@column -t -s, feeds/manifest.csv
