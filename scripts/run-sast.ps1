<#
.SYNOPSIS
  Runs static analysis (gosec for Go, ESLint security rules for JS) and SCA (govulncheck)
  on RedirectAnalyzer without sending source code to any external service.
#>
param(
    [ValidateSet("before", "after")]
    [string]$Phase = "before"
)

$ErrorActionPreference = "Continue"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$OutDir = Join-Path $RepoRoot "artifacts\security"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$gosecExe = Join-Path $env:USERPROFILE "go\bin\gosec.exe"
$vulnExe  = Join-Path $env:USERPROFILE "go\bin\govulncheck.exe"

Push-Location $RepoRoot
try {
    $rev = (git rev-parse --short HEAD 2>$null)
    Write-Output "=== [SAST/SCA] Phase=$Phase | Revision=$rev ==="

    # 1. gosec (Go SAST)
    $gosecJson = Join-Path $OutDir "gosec-$Phase.json"
    $gosecTxt  = Join-Path $OutDir "gosec-$Phase.txt"
    & $gosecExe -fmt=json -out="$gosecJson" ./... 2>&1 | Out-Null
    & $gosecExe -fmt=text -out="$gosecTxt" ./... 2>&1 | Out-Null
    Write-Output "--- gosec ($Phase) saved: $gosecJson ---"

    # 2. ESLint + eslint-plugin-security (JS SAST)
    $eslintJson = Join-Path $OutDir "eslint-$Phase.json"
    npx eslint web/static --format json --output-file "$eslintJson" 2>&1 | Out-Null
    Write-Output "--- eslint ($Phase) saved: $eslintJson ---"

    # 3. govulncheck (Go SCA - tracked separately from SAST per Lab 11)
    $vulnJson = Join-Path $OutDir "govulncheck-$Phase.json"
    $vulnTxt  = Join-Path $OutDir "govulncheck-$Phase.txt"
    & $vulnExe -format=json ./... | Out-File -FilePath $vulnJson -Encoding utf8
    & $vulnExe ./... 2>&1 | Out-File -FilePath $vulnTxt -Encoding utf8
    Write-Output "--- govulncheck ($Phase) saved: $vulnTxt ---"
} finally {
    Pop-Location
}
