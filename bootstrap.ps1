$ErrorActionPreference = 'Stop'
# Keep the historical quick-start entry point, but use the single canonical release pipeline.
& (Join-Path $PSScriptRoot 'scripts\verify-release.ps1')
if ($LASTEXITCODE -ne 0) {
    throw 'RAG Security Workbench release pipeline failed.'
}
