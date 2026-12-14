# Single-command release pipeline. Run: .\scripts\verify-release.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating project virtual environment..." -ForegroundColor Cyan
    py -3 -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Virtual environment creation failed." }
}
$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"

function Invoke-Gate([string]$Name, [string[]]$CommandArgs) {
    Write-Host ""
    Write-Host "=== $Name ===" -ForegroundColor Yellow
    & $python @CommandArgs
    if ($LASTEXITCODE -ne 0) {
        throw "$Name FAILED (exit $LASTEXITCODE). Pipeline stopped; see output above."
    }
    Write-Host "$Name : PASS" -ForegroundColor Green
}

Write-Host ""
Write-Host "=== RAG SECURITY WORKBENCH RELEASE PIPELINE ===" -ForegroundColor Cyan
Write-Host "Commit: $(git rev-parse --short HEAD)"
Write-Host "Runtime: $(& $python --version)"

Invoke-Gate "Install / synchronize project dependencies" @("-m", "pip", "install", "-e", ".[test]", "-r", "requirements-dev.txt")
Invoke-Gate "Python compilation" @("-m", "compileall", "-q", "app", "adapters", "tests", "scripts")
Invoke-Gate "Complete automated regression suite" @("-m", "pytest", "-q")
Invoke-Gate "Nine-case hardened HTTP assessment and severity gate" @("-m", "scripts.ci_reference_assessment")
Invoke-Gate "Vulnerable-to-hardened attack-to-fix demonstration" @("-m", "scripts.demo_attack_to_fix")
Invoke-Gate "Static application security testing (Bandit)" @("-m", "bandit", "-q", "-r", "app", "adapters")
Invoke-Gate "Dependency vulnerability audit (pip-audit)" @("-m", "pip_audit", "-r", "requirements-dev.txt")

Write-Host ""
Write-Host "=== GENERATED ASSESSMENT EVIDENCE ===" -ForegroundColor Cyan
foreach ($folder in @("reports\ci", "reports\demo")) {
    if (Test-Path $folder) {
        Write-Host ""
        Write-Host $folder
        Get-ChildItem $folder -Recurse -File | Select-Object FullName, Length
    }
}
Write-Host ""
Write-Host "RELEASE PIPELINE: ALL GATES PASSED" -ForegroundColor Green
