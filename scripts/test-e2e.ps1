<#
.SYNOPSIS
  Builds RedirectAnalyzer + local MockTarget binaries, launches isolated local stand,
  executes headless Chrome Selenium E2E suite (FR-07 Canvas screenshot + RBAC + SSRF),
  and tears down all processes and temporary database files cleanly.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ArtifactsDir = Join-Path $RepoRoot "artifacts"
$BinDir = Join-Path $RepoRoot "bin"
$TmpDir = Join-Path $ArtifactsDir "tmp\e2e"
New-Item -ItemType Directory -Force -Path $ArtifactsDir, $BinDir, $TmpDir | Out-Null

$AppPort = 18080
$MockPort = 18081
$DbPath = Join-Path $TmpDir "e2e.db"
$ServerProc = $null
$MockProc = $null

Push-Location $RepoRoot
try {
    foreach ($tool in @("go", "python")) {
        if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
            Write-Error "Required tool '$tool' not found on PATH."
            exit 2
        }
    }

    Write-Output "=== [E2E] Building server.exe and mocktarget.exe ==="
    $serverExe = Join-Path $BinDir "server.exe"
    $mockExe = Join-Path $BinDir "mocktarget.exe"
    go build -o $serverExe ./cmd/server
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go build -o $mockExe ./cmd/mocktarget
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (Test-Path $DbPath) { Remove-Item "$DbPath*" -Force }

    $MockProc = Start-Process -FilePath $mockExe -ArgumentList "-addr=127.0.0.1:$MockPort" -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $TmpDir "mock.err.log")
    $ServerProc = Start-Process -FilePath $serverExe -ArgumentList @(
        "-addr=127.0.0.1:$AppPort",
        "`"-db=$DbPath`"",
        "-static=web",
        "-openapi=api/openapi.yaml",
        "-test-allow-target=127.0.0.1:$MockPort",
        "-rate-limit=60"
    ) -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $TmpDir "server.err.log")

    $env:RA_E2E_APP_URL = "http://127.0.0.1:$AppPort"
    $env:RA_E2E_MOCK_URL = "http://127.0.0.1:$MockPort"
    $env:RA_E2E_OUT_JSON = Join-Path $ArtifactsDir "e2e-results.json"
    $env:RA_E2E_SCREENSHOT = Join-Path $ArtifactsDir "e2e_canvas_graph.png"

    python tests/e2e/e2e_browser.py
    $e2eExit = $LASTEXITCODE
    if ($e2eExit -ne 0) {
        Write-Error "E2E suite failed with exit code $e2eExit."
        exit $e2eExit
    }
    Write-Output "=== [E2E] PASSED ==="
    exit 0
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) { Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue }
    if ($MockProc -and -not $MockProc.HasExited) { Stop-Process -Id $MockProc.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 300
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    Pop-Location
}
