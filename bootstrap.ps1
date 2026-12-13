$ErrorActionPreference = 'Stop'
if (-not (Test-Path '.venv')) { py -3 -m venv .venv }
$Python = '.\.venv\Scripts\python.exe'
& $Python -m pip install --upgrade pip
& $Python -m pip install -r requirements-dev.txt
& $Python -m compileall -q app adapters tests scripts
if ($LASTEXITCODE -ne 0) { throw 'Python compilation failed.' }
& $Python -m pytest
if ($LASTEXITCODE -ne 0) { throw 'Regression tests failed; workbench not started.' }
& $Python -m bandit -q -r app adapters
if ($LASTEXITCODE -ne 0) { throw 'Bandit security scan failed; workbench not started.' }
& $Python -m pip_audit -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency audit failed; workbench not started.' }
& $Python -m app.cli demo
