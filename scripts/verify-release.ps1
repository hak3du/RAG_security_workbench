# Run from the repository root: .\scripts\verify-release.ps1
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    throw "Project virtual environment not found. Create it once with: py -3.12 -m venv .venv"
}

Write-Host ""
Write-Host "=== RAG SECURITY WORKBENCH: RELEASE VALIDATION ===" -ForegroundColor Cyan
Write-Host "Python: $(& $python --version)"
Write-Host "Commit: $(git rev-parse --short HEAD)"

$steps = @(
    @{ Name = "Python compilation"; Args = @("-m", "compileall", "-q", "app", "adapters", "tests", "scripts") },
    @{ Name = "Automated test suite"; Args = @("-m", "pytest", "-q") },
    @{ Name = "Attack-to-fix demonstration"; Args = @("scripts/demo_attack_to_fix.py") }
)

foreach ($step in $steps) {
    Write-Host ""
    Write-Host "=== $($step.Name) ===" -ForegroundColor Yellow
    $pythonArgs = $step.Args
    & $python @pythonArgs
    if ($LASTEXITCODE -ne 0) {
        throw "$($step.Name) FAILED (exit $LASTEXITCODE). See output above; later stages were not run."
    }
    Write-Host "$($step.Name): PASS" -ForegroundColor Green
}

Write-Host ""
Write-Host "=== DEMO EVIDENCE ===" -ForegroundColor Cyan
$evidence = Join-Path (Get-Location) "reports\demo"
if (Test-Path $evidence) {
    Get-ChildItem $evidence -Recurse -File | Select-Object FullName, Length
} else {
    Write-Warning "No demo evidence directory was generated."
}
Write-Host ""
Write-Host "RELEASE VALIDATION: PASS" -ForegroundColor Green
