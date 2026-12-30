<#
.SYNOPSIS
    DeepBlueHash-checker.ps1 - Compares collected hashes against reference safelists
#>
[CmdletBinding()]
param(
    [string]$HashFile = ".\hashes\collected_hashes.txt",
    [string]$SafelistFile = ".\safelists\known_good_hashes.txt",
    [string]$ContextCsv
)

if (-not (Test-Path -LiteralPath $HashFile -PathType Leaf)) {
    Write-Error "Hash file not found: $HashFile"
    return
}
if (-not (Test-Path -LiteralPath $SafelistFile -PathType Leaf)) {
    Write-Error "Safelist file not found: $SafelistFile"
    return
}

function Import-HashSet {
    param([string]$Path)
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith("#")) { continue }
        # Support optional "SHA256  comment" or CSV-like leading token
        $token = ($trimmed -split '[\s,;]+')[0]
        if ($token -match '^[A-Fa-f0-9]{64}$') {
            [void]$set.Add($token.ToUpperInvariant())
        }
    }
    return $set
}

$collectedSet = Import-HashSet -Path $HashFile
$safelistSet  = Import-HashSet -Path $SafelistFile

# Optional context map built from DeepBlueHash-collector.ps1's CSV output
$contextByHash = @{}
$resolvedCsv = if ($ContextCsv) {
    $ContextCsv
} else {
    Join-Path -Path (Split-Path -Parent $HashFile) -ChildPath "collected_hashes.csv"
}
if ($resolvedCsv -and (Test-Path -LiteralPath $resolvedCsv -PathType Leaf)) {
    foreach ($row in (Import-Csv -LiteralPath $resolvedCsv)) {
        if ($row.SHA256) {
            $key = $row.SHA256.Trim().ToUpperInvariant()
            if (-not $contextByHash.ContainsKey($key)) {
                $contextByHash[$key] = $row
            }
        }
    }
}

$suspiciousHashes = [System.Collections.Generic.List[psobject]]::new()

foreach ($hash in ($collectedSet | Sort-Object)) {
    if (-not $safelistSet.Contains($hash)) {
        $ctx = $contextByHash[$hash]
        $suspiciousHashes.Add([PSCustomObject]@{
            SHA256      = $hash
            Status      = "Unverified / Potential Threat"
            EventID     = if ($ctx) { $ctx.EventID } else { $null }
            Image       = if ($ctx) { $ctx.Image } else { $null }
            TimeCreated = if ($ctx) { $ctx.TimeCreated } else { $null }
        })
    }
}

return $suspiciousHashes
