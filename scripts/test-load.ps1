<#
.SYNOPSIS
  Executes controlled k6 load testing against local RedirectAnalyzer + local MockTarget stand.
  Performs 1 smoke run + 3 equivalent main runs (50 VUs, 5s warmup + 20s measurement) with clean DB restored per run.
  Requires explicit -ConfirmLocalStand switch so general test runners never launch load tests silently.
#>
param(
    [switch]$ConfirmLocalStand,
    [string]$K6Path = ""
)

$ErrorActionPreference = "Stop"
if (-not $ConfirmLocalStand) {
    Write-Error "Safety guard: pass -ConfirmLocalStand to execute bounded local load experiment against 127.0.0.1:18090."
    exit 2
}

if (-not $K6Path) {
    $cmd = Get-Command "k6" -ErrorAction SilentlyContinue
    if ($cmd) { $K6Path = $cmd.Source }
    elseif ($env:K6_BIN -and (Test-Path $env:K6_BIN)) { $K6Path = $env:K6_BIN }
    else {
        Write-Error "k6 binary not found. Put k6 on PATH or pass -K6Path / set K6_BIN."
        exit 2
    }
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ArtifactsDir = Join-Path $RepoRoot "artifacts\load"
$BinDir = Join-Path $RepoRoot "bin"
$TmpDir = Join-Path $RepoRoot "artifacts\tmp\load"
New-Item -ItemType Directory -Force -Path $ArtifactsDir, $BinDir, $TmpDir | Out-Null

$AppPort = 18090
$MockPort = 18091
$MockProc = $null
$ServerProc = $null

function Wait-Health([string]$Url, [int]$TimeoutSec = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -Uri "$Url/health" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) { return }
        } catch {}
        Start-Sleep -Milliseconds 200
    }
    throw "Health check timed out for $Url"
}

Push-Location $RepoRoot
try {
    $rev = (git rev-parse --short HEAD 2>$null)
    if (-not $rev) { $rev = "uncommitted" }
    Write-Output "=== [LOAD] Revision=$rev | k6=$((& $K6Path version)) ==="

    $serverExe = Join-Path $BinDir "server.exe"
    $mockExe = Join-Path $BinDir "mocktarget.exe"
    go build -o $serverExe ./cmd/server
    go build -o $mockExe ./cmd/mocktarget

    $MockProc = Start-Process -FilePath $mockExe -ArgumentList "-addr=127.0.0.1:$MockPort" -PassThru -WindowStyle Hidden
    Wait-Health "http://127.0.0.1:$MockPort" 15

    $runs = @(
        @{ Name = "smoke"; Mode = "smoke" },
        @{ Name = "run1";  Mode = "load"  },
        @{ Name = "run2";  Mode = "load"  },
        @{ Name = "run3";  Mode = "load"  }
    )

    $resourceLog = @()
    $overallFailed = $false

    foreach ($run in $runs) {
        $dbPath = Join-Path $TmpDir "load_$($run.Name).db"
        if (Test-Path $dbPath) { Remove-Item "$dbPath*" -Force }

        # RateLimit=0 isolates core concurrency/latency NFR-06 without tripping per-user 60/min quota
        $ServerProc = Start-Process -FilePath $serverExe -ArgumentList @(
            "-addr=127.0.0.1:$AppPort",
            "`"-db=$dbPath`"",
            "-static=web",
            "-openapi=api/openapi.yaml",
            "-test-allow-target=127.0.0.1:$MockPort",
            "-rate-limit=0"
        ) -PassThru -WindowStyle Hidden
        Wait-Health "http://127.0.0.1:$AppPort" 15

        $summaryOut = Join-Path $ArtifactsDir "k6-$($run.Name).json"
        $consoleOut = Join-Path $ArtifactsDir "k6-$($run.Name).txt"
        Write-Output "--- Starting k6 $($run.Name) (MODE=$($run.Mode)) with fresh DB ---"

        $env:APP_URL = "http://127.0.0.1:$AppPort"
        $env:MOCK_URL = "http://127.0.0.1:$MockPort"
        $env:MODE = $run.Mode

        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $K6Path run --summary-export "$summaryOut" tests/load/k6_analyze.js 2>&1 | Tee-Object -FilePath $consoleOut
        $k6Exit = $LASTEXITCODE
        $ErrorActionPreference = $prevEAP
        if ($k6Exit -ne 0) { $overallFailed = $true }

        $procSnap = Get-Process -Id $ServerProc.Id -ErrorAction SilentlyContinue
        $peakMemMB = if ($procSnap) { [math]::Round($procSnap.PeakWorkingSet64 / 1MB, 2) } else { 0 }
        $cpuSec = if ($procSnap) { [math]::Round($procSnap.CPU, 2) } else { 0 }

        # Verify persisted scan count in SQLite via admin/history endpoint or health
        $resourceLog += [PSCustomObject]@{
            run = $run.Name
            mode = $run.Mode
            revision = $rev
            exit_code = $k6Exit
            server_peak_mem_mb = $peakMemMB
            server_cpu_sec = $cpuSec
            timestamp = (Get-Date).ToUniversalTime().ToString("o")
        }

        Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue
        $ServerProc = $null
        Start-Sleep -Seconds 2
    }

    $resourceLog | ConvertTo-Json -Depth 4 | Out-File -FilePath (Join-Path $ArtifactsDir "load-resources.json") -Encoding utf8
    if ($overallFailed) {
        Write-Error "One or more k6 load runs failed thresholds. Inspect $ArtifactsDir."
        exit 1
    }
    Write-Output "=== [LOAD] ALL RUNS COMPLETED. Artifacts saved in $ArtifactsDir ==="
    exit 0
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) { Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue }
    if ($MockProc -and -not $MockProc.HasExited) { Stop-Process -Id $MockProc.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 300
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    Pop-Location
}
