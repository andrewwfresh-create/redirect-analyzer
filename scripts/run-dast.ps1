<#
.SYNOPSIS
  Executes automated OWASP ZAP 2.17.1 DAST (Automation Framework: OpenAPI + Spider + Authenticated Requestor
  + Passive Scan + Bounded Active Scan) against the isolated local RedirectAnalyzer stand (127.0.0.1:18180).
#>
param(
    [ValidateSet("before", "after")]
    [string]$Phase = "before",
    [switch]$ConfirmLocalStand,
    [string]$JavaExe = "",
    [string]$ZapDir = ""
)

$ErrorActionPreference = "Stop"
if (-not $ConfirmLocalStand) {
    Write-Error "Safety guard: pass -ConfirmLocalStand to run bounded local DAST against 127.0.0.1:18180."
    exit 2
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$OutDir = Join-Path $RepoRoot "artifacts\security"
$BinDir = Join-Path $RepoRoot "bin"
$TmpDir = Join-Path $RepoRoot "artifacts\tmp\zap_$Phase"
$ZapHome = Join-Path $TmpDir "zaphome"
New-Item -ItemType Directory -Force -Path $OutDir, $BinDir, $TmpDir, $ZapHome | Out-Null

$defaultTools = Join-Path $env:USERPROFILE ".gemini\antigravity\brain\4d301bdf-e80a-4435-b48f-6cd75ec069ee\scratch\tools"
if (-not $JavaExe) {
    $cmdJava = Get-Command "java" -ErrorAction SilentlyContinue
    if ($cmdJava) { $JavaExe = $cmdJava.Source }
    elseif (Test-Path (Join-Path $defaultTools "jre17\jdk-17.0.21.1+2-jre\bin\java.exe")) {
        $JavaExe = Join-Path $defaultTools "jre17\jdk-17.0.21.1+2-jre\bin\java.exe"
    } else {
        Write-Error "Java 17+ runtime not found. Pass -JavaExe."
        exit 2
    }
}
if (-not $ZapDir) {
    if ($env:ZAP_HOME -and (Test-Path $env:ZAP_HOME)) { $ZapDir = $env:ZAP_HOME }
    elseif (Test-Path (Join-Path $defaultTools "zap\ZAP_2.17.1")) {
        $ZapDir = Join-Path $defaultTools "zap\ZAP_2.17.1"
    } else {
        Write-Error "OWASP ZAP directory not found. Pass -ZapDir or set ZAP_HOME."
        exit 2
    }
}

$AppPort = 18180
$MockPort = 18181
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
    Write-Output "=== [DAST ZAP] Phase=$Phase | Revision=$rev | Target=http://127.0.0.1:$AppPort ==="

    $serverExe = Join-Path $BinDir "server.exe"
    $mockExe = Join-Path $BinDir "mocktarget.exe"
    go build -o $serverExe ./cmd/server
    go build -o $mockExe ./cmd/mocktarget

    $dbPath = Join-Path $TmpDir "dast_zap_$Phase.db"
    if (Test-Path $dbPath) { Remove-Item "$dbPath*" -Force }

    $MockProc = Start-Process -FilePath $mockExe -ArgumentList "-addr=127.0.0.1:$MockPort" -PassThru -WindowStyle Hidden
    Wait-Health "http://127.0.0.1:$MockPort" 15

    # RateLimit=0 ensures ZAP active scan does not get blocked by per-user 60/min quota during bounded test
    $ServerProc = Start-Process -FilePath $serverExe -ArgumentList @(
        "-addr=127.0.0.1:$AppPort",
        "`"-db=$dbPath`"",
        "-static=web",
        "-openapi=api/openapi.yaml",
        "-test-allow-target=127.0.0.1:$MockPort",
        "-rate-limit=0"
    ) -PassThru -WindowStyle Hidden
    Wait-Health "http://127.0.0.1:$AppPort" 15

    # Stage ASCII paths in $env:TEMP because Java on Windows mangles Cyrillic CLI arguments
    $AsciiStage = Join-Path $env:TEMP "ra_zap_$Phase"
    $AsciiZapHome = Join-Path $AsciiStage "zaphome"
    $AsciiReportDir = Join-Path $AsciiStage "reports"
    if (Test-Path $AsciiStage) { Remove-Item -Path $AsciiStage -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $AsciiZapHome, $AsciiReportDir | Out-Null

    $AsciiOpenAPI = Join-Path $AsciiStage "openapi.yaml"
    $AsciiPlan = Join-Path $AsciiStage "zap-plan.yaml"
    Copy-Item (Join-Path $RepoRoot "api\openapi.yaml") $AsciiOpenAPI -Force
    Copy-Item (Join-Path $RepoRoot "tests\dast\zap-plan.yaml") $AsciiPlan -Force

    $env:ZAP_ADMIN_USER = "admin1"
    $env:ZAP_ADMIN_PASS = "AdminPass123!"
    $env:ZAP_OPENAPI_FILE = $AsciiOpenAPI
    $env:ZAP_REPORT_DIR = $AsciiReportDir
    $env:ZAP_PHASE = $Phase

    $zapJar = Join-Path $ZapDir "zap-2.17.1.jar"
    $consoleLog = Join-Path $OutDir "zap-$Phase-console.txt"

    Push-Location $ZapDir
    try {
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $JavaExe -Xmx1024m "-Dfile.encoding=UTF-8" -jar $zapJar -cmd -dir $AsciiZapHome -autorun $AsciiPlan 2>&1 | Tee-Object -FilePath $consoleLog
        $zapExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEAP
        Write-Output "=== [DAST ZAP] Finished Phase=$Phase | ExitCode=$zapExit ==="
    } finally {
        Pop-Location
    }

    foreach ($ext in @("json", "html")) {
        $src = Join-Path $AsciiReportDir "zap-$Phase.$ext"
        if (Test-Path $src) {
            Copy-Item $src (Join-Path $OutDir "zap-$Phase.$ext") -Force
        }
    }
    Remove-Item -Path $AsciiStage -Recurse -Force -ErrorAction SilentlyContinue

    $jsonReport = Join-Path $OutDir "zap-$Phase.json"
    if (-not (Test-Path $jsonReport)) {
        Write-Error "ZAP report was not generated: $jsonReport"
        exit 1
    }
    Write-Output "Report saved: $jsonReport ($( (Get-Item $jsonReport).Length ) bytes)"
    exit 0
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) { Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue }
    if ($MockProc -and -not $MockProc.HasExited) { Stop-Process -Id $MockProc.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 300
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    Pop-Location
}
