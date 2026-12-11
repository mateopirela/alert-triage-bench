# Alert triage benchmark. docs/REPLICATION.md says what each step does.
#
#   make setup        create .venv and install the requirements
#   make reproduce    every table and figure from the saved model answers (under a minute, no API key)
#   make check        compare the results with the published ones (tests/check_results.py)
#   make test         unit tests of the evaluator
#   make rebuild      download the alerts (96 MB) and build the test set again from the originals
#   make try          example of the test on your own alerts: make try ALERTS=file.jsonl ARGS="--base-url ... --model ..."

PY ?= python3
VENV_PY := .venv/bin/python
ifneq ($(wildcard $(VENV_PY)),)
PY := $(VENV_PY)
endif

.PHONY: setup reproduce baselines score figures check test rebuild try

setup:
	python3 -m venv .venv
	.venv/bin/pip install -r requirements.txt

baselines:
	$(PY) scripts/03_baselines.py

score:
	$(PY) scripts/05_score.py

figures:
	$(PY) scripts/06_figures.py

test:
	$(PY) -m pytest -q tests/test_unit.py

check:
	$(PY) tests/check_results.py

reproduce: test baselines score figures check

rebuild:
	$(PY) scripts/01_download.py
	$(PY) scripts/02_build_test_set.py
	git diff --stat --exit-code data/bench data/derived

ALERTS ?= examples/my_alerts.jsonl
try:
	$(PY) scripts/try_your_alerts.py $(ALERTS) $(ARGS)
