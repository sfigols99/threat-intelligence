PYTHON ?= python3

.PHONY: harness-check test check

harness-check:
	$(PYTHON) scripts/check_harness.py

test:
	$(PYTHON) -m unittest discover -s tests/harness -v

check: harness-check test
