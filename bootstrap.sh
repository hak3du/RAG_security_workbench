#!/usr/bin/env bash
set -euo pipefail
if [[ ! -d .venv ]]; then python3 -m venv .venv; fi
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]" -r requirements-dev.txt
python -m compileall -q app adapters tests scripts
python -m pytest -q
python scripts/ci_reference_assessment.py
python scripts/demo_attack_to_fix.py
python -m bandit -q -r app adapters
python -m pip_audit -r requirements-dev.txt
printf '\nRAG SECURITY WORKBENCH RELEASE PIPELINE: ALL GATES PASSED\n'
