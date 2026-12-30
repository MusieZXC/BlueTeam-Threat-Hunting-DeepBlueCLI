<#
.SYNOPSIS
    t/t.ps1 - Automated testing script for all EVTX files in the repository
#>
[CmdletBinding()]
param(
    [string]$EvtxDir,
    [string]$RunnerScript
)

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $repoRoot) { $repoRoot = (Get-Location).Path }

$resolvedEvtxDir = if ($EvtxDir) { $EvtxDir } else { Join-Path $repoRoot "evtx" }
$resolvedRunner  = if ($RunnerScript) { $RunnerScript } else { Join-Path $repoRoot "DeepBlue.ps1" }

if (-not (Test-Path -LiteralPath $resolvedRunner -PathType Leaf)) {
    Write-Error "Runner script not found: $resolvedRunner"
    exit 1
}

$evtxFiles = @(Get-ChildItem -Path (Join-Path $resolvedEvtxDir "*.evtx") -File -ErrorAction SilentlyContinue)
if ($evtxFiles.Count -eq 0) {
    Write-Warning "No .evtx files found in '$resolvedEvtxDir'."
    exit 0
}

Write-Host "Running automated detection tests across $($evtxFiles.Count) EVTX files..." -ForegroundColor Cyan

$failures = 0
foreach ($file in $evtxFiles) {
    Write-Host "Testing $($file.Name)... " -NoNewline
    try {
        $output = @(& $resolvedRunner -File $file.FullName -ErrorAction Stop)
        if ($output.Count -gt 0) {
            Write-Host "[PASSED - $($output.Count) alerts]" -ForegroundColor Green
        } else {
            Write-Host "[NO ALERTS / PASSED]" -ForegroundColor Yellow
        }
    } catch {
        $failures++
        Write-Host "[FAILED]" -ForegroundColor Red
        Write-Warning "Error testing $($file.Name): $($_.Exception.Message)"
    }
}

if ($failures -gt 0) {
    exit 1
}
