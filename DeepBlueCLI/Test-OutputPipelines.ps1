<#
.SYNOPSIS
    Test-OutputPipelines.ps1
.DESCRIPTION
    Automated pipeline verification harness for DeepBlueCLI.
    Tests console display, data serialization, markup rendering, and optional Out-GridView.
#>
[CmdletBinding()]
param(
    [string]$EvtxPath,
    [switch]$TestGui
)

$scriptDir = if ($PSScriptRoot) {
    $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Definition) {
    Split-Path -Parent $MyInvocation.MyCommand.Definition
} else {
    (Get-Location).Path
}

$runnerScript = Join-Path $scriptDir "DeepBlue.ps1"
$resolvedEvtxPath = if ($EvtxPath) {
    $EvtxPath
} else {
    Join-Path $scriptDir "evtx\psattack-security.evtx"
}

if (-not (Test-Path -LiteralPath $resolvedEvtxPath -PathType Leaf)) {
    Write-Error "EVTX test file not found at path: $resolvedEvtxPath"
    exit 1
}

if (-not (Test-Path -LiteralPath $runnerScript -PathType Leaf)) {
    Write-Error "DeepBlue.ps1 not found at path: $runnerScript"
    exit 1
}

Write-Host "====================================================" -ForegroundColor Cyan
Write-Host " Starting DeepBlueCLI Pipeline Output Test Harness" -ForegroundColor Cyan
Write-Host " Target File: $resolvedEvtxPath" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

$failures = 0

# 1. Capture raw PSCustomObject findings from DeepBlue.ps1
Write-Host "`n[1/7] Fetching threat findings from DeepBlue.ps1..." -NoNewline
$findings = @()
try {
    $findings = @(& $runnerScript -File $resolvedEvtxPath -ErrorAction Stop)
    if ($findings.Count -eq 0) {
        Write-Host " [WARNING: No alerts generated for this file]" -ForegroundColor Yellow
    } else {
        Write-Host " [OK: Captured $($findings.Count) alert object(s)]" -ForegroundColor Green
    }
} catch {
    $failures++
    Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
}

# 2. Test Console Display Cmdlets (Format-List)
Write-Host "[2/7] Testing Format-List pipeline..." -NoNewline
try {
    $null = $findings | Format-List | Out-String
    Write-Host " [PASSED]" -ForegroundColor Green
} catch {
    $failures++
    Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
}

# 3. Test Console Display Cmdlets (Format-Table)
Write-Host "[3/7] Testing Format-Table pipeline..." -NoNewline
try {
    $null = $findings | Format-Table -AutoSize | Out-String
    Write-Host " [PASSED]" -ForegroundColor Green
} catch {
    $failures++
    Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
}

# 4. Test Data Interchange Serialization (ConvertTo-Csv)
Write-Host "[4/7] Testing ConvertTo-Csv pipeline..." -NoNewline
try {
    $csvOutput = if ($findings.Count -gt 0) {
        $findings | ConvertTo-Csv -NoTypeInformation -ErrorAction Stop
    } else {
        @()
    }
    if ($findings.Count -eq 0 -or $csvOutput) {
        Write-Host " [PASSED]" -ForegroundColor Green
    } else {
        $failures++
        Write-Host " [FAILED: Empty CSV output]" -ForegroundColor Red
    }
} catch {
    $failures++
    Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
}

# 5. Test Data Interchange Serialization (ConvertTo-Json)
Write-Host "[5/7] Testing ConvertTo-Json pipeline..." -NoNewline
try {
    $jsonOutput = $findings | ConvertTo-Json -Depth 4 -ErrorAction Stop
    if ($null -ne $jsonOutput) {
        Write-Host " [PASSED]" -ForegroundColor Green
    } else {
        $failures++
        Write-Host " [FAILED: Null JSON output]" -ForegroundColor Red
    }
} catch {
    $failures++
    Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
}

# 6. Test Markup & Document Cmdlets (ConvertTo-Html & ConvertTo-Xml)
Write-Host "[6/7] Testing ConvertTo-Html & ConvertTo-Xml pipelines..." -NoNewline
try {
    $htmlOutput = $findings | ConvertTo-Html -ErrorAction Stop
    $xmlOutput  = $findings | ConvertTo-Xml -Depth 3 -ErrorAction Stop
    if ($htmlOutput -and $null -ne $xmlOutput) {
        Write-Host " [PASSED]" -ForegroundColor Green
    } else {
        $failures++
        Write-Host " [FAILED: Missing HTML or XML output]" -ForegroundColor Red
    }
} catch {
    $failures++
    Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
}

# 7. Test Interactive GUI Window (Optional)
if ($TestGui) {
    Write-Host "[7/7] Launching Out-GridView window..." -NoNewline
    if (-not (Get-Command -Name Out-GridView -ErrorAction SilentlyContinue)) {
        $failures++
        Write-Host " [FAILED: Out-GridView is not available in this host]" -ForegroundColor Red
    } else {
        try {
            $findings | Out-GridView -Title "DeepBlueCLI Test Triage Grid" -ErrorAction Stop
            Write-Host " [PASSED]" -ForegroundColor Green
        } catch {
            $failures++
            Write-Host " [FAILED: $($_.Exception.Message)]" -ForegroundColor Red
        }
    }
} else {
    Write-Host "[7/7] Out-GridView test skipped (use -TestGui switch to enable GUI test)." -ForegroundColor DarkGray
}

Write-Host "`n====================================================" -ForegroundColor Cyan
Write-Host " Pipeline Testing Complete (Failures: $failures)" -ForegroundColor Cyan
Write-Host "====================================================" -ForegroundColor Cyan

if ($failures -gt 0) {
    exit 1
}
