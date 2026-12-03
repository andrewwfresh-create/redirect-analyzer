<#
.SYNOPSIS
  Runs Go integration tests (real SQLite storage + real HTTP API + SSRFGuard + Crawler + local httptest mock).
  Generates full-package combined coverage profile across all internal packages.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ArtifactsDir = Join-Path $RepoRoot "artifacts"
New-Item -ItemType Directory -Force -Path $ArtifactsDir | Out-Null

Push-Location $RepoRoot
try {
    if (-not (Get-Command "go" -ErrorAction SilentlyContinue)) {
        Write-Error "Required tool 'go' not found on PATH."
        exit 2
    }

    $rev = (git rev-parse --short HEAD 2>$null)
    if (-not $rev) { $rev = "uncommitted" }
    Write-Output "=== [INTEGRATION] Revision=$rev | Go=$((go version)) ==="

    $intJson = Join-Path $ArtifactsDir "integration-go.json"
    $allCov = Join-Path $ArtifactsDir "coverage-all.out"
    $allCovTxt = Join-Path $ArtifactsDir "coverage-all-func.txt"

    go test -v -count=1 -shuffle=on -timeout=120s -json ./internal/storage/... ./internal/api/... | Tee-Object -FilePath $intJson | Out-Null
    $intExit = $LASTEXITCODE

    # Combined coverage report for all internal packages (NFR-05 >= 75%)
    go test -count=1 -timeout=120s -coverprofile="$allCov" ./internal/... | Out-Null
    $covExit = $LASTEXITCODE
    if (Test-Path $allCov) {
        go tool cover -func="$allCov" | Out-File -FilePath $allCovTxt -Encoding utf8
        Write-Output "--- Combined Internal Coverage ---"
        Get-Content $allCovTxt | Select-Object -Last 8
    }

    if ($intExit -ne 0 -or $covExit -ne 0) {
        Write-Error "Integration tests failed (intExit=$intExit, covExit=$covExit)."
        exit 1
    }
    Write-Output "=== [INTEGRATION] PASSED. Artifacts saved in $ArtifactsDir ==="
    exit 0
} finally {
    Pop-Location
}
