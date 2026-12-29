<#
.SYNOPSIS
    DeepBlueHash-collector.ps1 - Extracts SHA256 file hashes from Sysmon Event Logs (IDs 1, 6, 7)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$File,

    [string]$OutDir = (Join-Path -Path (Get-Location) -ChildPath "hashes"),

    [string]$SafelistPath
)

$targetIds = 1, 6, 7
$safelist = @()
if ($SafelistPath -and (Test-Path -LiteralPath $SafelistPath -PathType Leaf)) {
    $safelist = Get-Content -LiteralPath $SafelistPath | Where-Object { $_ -and -not $_.Trim().StartsWith("#") }
}

$records = [System.Collections.Generic.List[psobject]]::new()
$uniqueHashes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

$events = Get-WinEvent -Path $File -ErrorAction Stop | Where-Object { $_.Id -in $targetIds }

foreach ($event in $events) {
    $eventXml = [xml]$event.ToXml()
    $dataNodes = @($eventXml.Event.EventData.Data)

    $hashesData = ($dataNodes | Where-Object { $_.Name -eq "Hashes" } | Select-Object -First 1).'#text'
    if (-not $hashesData) { continue }

    $image = ($dataNodes | Where-Object { $_.Name -eq "Image" } | Select-Object -First 1).'#text'
    if ($safelist -and $image) {
        $isSafe = $false
        foreach ($pattern in $safelist) {
            if ($image -match $pattern) { $isSafe = $true; break }
        }
        if ($isSafe) { continue }
    }

    $matchesFound = [regex]::Matches([string]$hashesData, '(?i)SHA256=([A-Fa-f0-9]{64})')
    foreach ($m in $matchesFound) {
        $sha256 = $m.Groups[1].Value.ToUpperInvariant()
        [void]$uniqueHashes.Add($sha256)
        $records.Add([PSCustomObject]@{
            TimeCreated = $event.TimeCreated
            EventID     = $event.Id
            Image       = $image
            SHA256      = $sha256
        })
    }
}

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$hashFile = Join-Path -Path $OutDir -ChildPath "collected_hashes.txt"
$csvFile  = Join-Path -Path $OutDir -ChildPath "collected_hashes.csv"

$sortedHashes = @($uniqueHashes | Sort-Object)
$sortedHashes | Set-Content -LiteralPath $hashFile -Encoding UTF8
$records | Export-Csv -LiteralPath $csvFile -NoTypeInformation -Encoding UTF8

Write-Output "Extracted $($sortedHashes.Count) unique SHA256 hashes to $hashFile (context saved to $csvFile)."
