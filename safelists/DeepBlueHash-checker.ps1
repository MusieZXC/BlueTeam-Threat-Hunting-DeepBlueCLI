<#
.SYNOPSIS
    DeepBlueHash-checker.ps1 - Compares collected hashes against reference safelists
#>
param(
    [string]$HashFile = ".\hashes\collected_hashes.txt",
    [string]$SafelistFile = ".\safelists\known_good_hashes.txt"
)

if (-not (Test-Path $HashFile) -or -not (Test-Path $SafelistFile)) {
    Write-Error "Hash file or Safelist file not found."
    exit
}

$collected = Get-Content $HashFile
$safelist = Get-Content $SafelistFile
$suspiciousHashes = @()

foreach ($hash in $collected) {
    if ($safelist -notcontains $hash) {
        $suspiciousHashes += [PSCustomObject]@{
            SHA256 = $hash
            Status = "Unverified / Potential Threat"
        }
    }
}

return $suspiciousHashes
