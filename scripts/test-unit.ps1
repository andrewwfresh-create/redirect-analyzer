<#
.SYNOPSIS
  Runs Go unit tests (validator, ssrf, crawler, auth), Go coverage, Go benchmark, and Node.js JS unit tests.
  Contract for Lab 10 & Lab 12: non-interactive, bounded timeout, machine-readable outputs, non-zero exit on failure.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ArtifactsDir = Join-Path $RepoRoot "artifacts"
New-Item -ItemType Directory -Force -Path $ArtifactsDir | Out-Null

Push-Location $RepoRoot
try {
    foreach ($tool in @("go", "node")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            Write-Error "Required tool '$tool' not found on PATH."
            exit 2
        }
    }

    $rev = (git rev-parse --short HEAD 2>$null)
    if (-not $rev) { $rev = "uncommitted" }
    Write-Output "=== [UNIT] Revision=$rev | Go=$((go version)) | Node=$((node -v)) ==="

    $unitJson = Join-Path $ArtifactsDir "unit-go.json"
    $covOut = Join-Path $ArtifactsDir "coverage.out"
    $covFunc = Join-Path $ArtifactsDir "coverage-func.txt"
    $benchOut = Join-Path $ArtifactsDir "bench-go.txt"
    $jsOut = Join-Path $ArtifactsDir "unit-js.txt"

    # Run Go unit tests with coverage and shuffle for order-independence
    $goExit = 0
    go test -v -count=1 -shuffle=on -timeout=60s -coverprofile="$covOut" -json ./internal/validator/... ./internal/ssrf/... ./internal/crawler/... ./internal/auth/... | Tee-Object -FilePath $unitJson | Out-Null
    $goExit = $LASTEXITCODE
    if (Test-Path $covOut) {
        go tool cover -func="$covOut" | Out-File -FilePath $covFunc -Encoding utf8
        Get-Content $covFunc | Select-Object -Last 10
    }

    # Run Go single-hop microbenchmark (NFR-01)
    go test -run=^$ -bench=BenchmarkSingleHopProcessing -benchmem -benchtime=2s -timeout=30s ./internal/crawler/... | Tee-Object -FilePath $benchOut

    # Run pure JS unit tests in Node.js (FR-07 Canvas logic)
    $jsExit = 0
    node --test web/tests/graph_logic.test.mjs | Tee-Object -FilePath $jsOut
    $jsExit = $LASTEXITCODE

    if ($goExit -ne 0 -or $jsExit -ne 0) {
        Write-Error "Unit tests failed (goExit=$goExit, jsExit=$jsExit). Reports saved in $ArtifactsDir."
        exit 1
    }
    Write-Output "=== [UNIT] PASSED. Artifacts saved in $ArtifactsDir ==="
    exit 0
} finally {
    Pop-Location
}
