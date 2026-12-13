#!/usr/bin/env bash
set -euo pipefail
if [[ ! -d .venv ]]; then python3 -m venv .venv; fi
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements-dev.txt
python -m compileall -q app adapters tests scripts
python -m pytest
python -m bandit -q -r app adapters
python -m pip_audit -r requirements-dev.txt
python -m app.cli demo
