<#
.SYNOPSIS
    DeepBlueCLI - Threat Hunting via Windows Event Logs
    Hardened hunting script aligned with the earlier regex pattern groups
#>
param(
    [Parameter(Position=0)]
    [string]$File,
    [Parameter(Position=1)]
    [string]$Log = "Security",
    [switch]$IncludeAll4625
)

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$regexFile = Join-Path $scriptDir "regexes.txt"
$safelistFile = Join-Path $scriptDir "safelist.txt"

# Fallback patterns aligned with the three earlier detection groups
$defaultPatterns = @(
    "Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|iwr|curl|wget",
    "(?:^|\s)-(?:e|enc|encodedcommand)\s+|FromBase64String|IO\.Compression",
    "lsadump::sam|sekurlsa::logonpasswords|Invoke-Mimikatz|PsExec|wmic\s+process\s+call\s+create"
)

$regexes = @()
if (Test-Path $regexFile) {
    $regexes = Get-Content $regexFile | Where-Object { $_ -and -not $_.Trim().StartsWith("#") }
}
if (-not $regexes) {
    $regexes = $defaultPatterns
}

$safelist = @()
if (Test-Path $safelistFile) {
    $safelist = Get-Content $safelistFile | Where-Object { $_ -and -not $_.Trim().StartsWith("#") }
}

function Test-Safelisted {
    param([string]$Value)
    if (-not $Value -or -not $safelist) { return $false }
    foreach ($entry in $safelist) {
        if ($Value -match $entry) { return $true }
    }
    return $false
}

function Get-EncodedPayloads {
    param([string]$Text)
    $decodedList = [System.Collections.Generic.List[string]]::new()
    if (-not $Text) { return $decodedList }

    # Matches truncated/full PowerShell encoded-command switches with optional whitespace/quotes
    $matchesFound = [regex]::Matches(
        $Text,
        '(?i)(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+["'']?([A-Za-z0-9+/=\s]{8,})["'']?'
    )
    foreach ($m in $matchesFound) {
        $b64 = ($m.Groups[1].Value -replace '\s+', '')
        # Normalize padding if needed
        $mod = $b64.Length % 4
        if ($mod -ne 0) { $b64 = $b64.PadRight($b64.Length + (4 - $mod), '=') }
        try {
            $bytes = [System.Convert]::FromBase64String($b64)
            $utf16 = [System.Text.Encoding]::Unicode.GetString($bytes)
            if ($utf16 -match '[\w\-\./\\]') {
                $decodedList.Add($utf16)
            }
        } catch {
            # Ignore non-Base64 fragments
        }
    }
    return $decodedList
}

function Get-EventDataValue {
    param(
        [xml]$XmlEvent,
        [string]$Name
    )
    $nodes = @($XmlEvent.Event.EventData.Data | Where-Object { $_.Name -eq $Name })
    if ($nodes.Count -gt 0) {
        return [string]$nodes[0].'#text'
    }
    return $null
}

$targetIds = @(4688, 1, 4625, 4104)

if ($File) {
    if (-not (Test-Path $File)) {
        Write-Error "File not found: $File"
        return
    }
    $events = Get-WinEvent -Path $File -ErrorAction SilentlyContinue | Where-Object { $targetIds -contains $_.Id }
} else {
    $filter = @{ LogName = $Log; Id = $targetIds }
    $events = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue
}

$results = [System.Collections.Generic.List[psobject]]::new()

foreach ($event in $events) {
    $eventId = $event.Id
    $eventXml = [xml]$event.ToXml()
    $matchedRules = [System.Collections.Generic.List[string]]::new()
    $decodedPayloads = @()
    $details = $null
    $alert = $null

    switch ($eventId) {
        { $_ -in 4688, 1 } {
            $cmdLine = Get-EventDataValue -XmlEvent $eventXml -Name "CommandLine"
            if (-not $cmdLine) { $cmdLine = $event.Message }
            $details = $cmdLine
            if (Test-Safelisted -Value $cmdLine) { continue }

            foreach ($pattern in $regexes) {
                if ($cmdLine -match $pattern) { $matchedRules.Add($pattern) }
            }
            $decodedPayloads = Get-EncodedPayloads -Text $cmdLine
            foreach ($decoded in $decodedPayloads) {
                foreach ($pattern in $regexes) {
                    if ($decoded -match $pattern) { $matchedRules.Add("Decoded:$pattern") }
                }
            }
            if ($matchedRules.Count -gt 0 -or $decodedPayloads.Count -gt 0) {
                $alert = "Suspicious Process Creation"
            }
        }
        4625 {
            $targetUser = Get-EventDataValue -XmlEvent $eventXml -Name "TargetUserName"
            $details = $targetUser
            if (Test-Safelisted -Value $targetUser) { continue }
            if ($IncludeAll4625) {
                $alert = "Failed Logon Observed"
            }
        }
        4104 {
            $scriptBlock = Get-EventDataValue -XmlEvent $eventXml -Name "ScriptBlockText"
            if (-not $scriptBlock) { $scriptBlock = $event.Message }
            $details = $scriptBlock
            if (Test-Safelisted -Value $scriptBlock) { continue }

            foreach ($pattern in $regexes) {
                if ($scriptBlock -match $pattern) { $matchedRules.Add($pattern) }
            }
            $decodedPayloads = Get-EncodedPayloads -Text $scriptBlock
            if ($matchedRules.Count -gt 0 -or $decodedPayloads.Count -gt 0) {
                $alert = "Suspicious PowerShell Script Block"
            }
        }
    }

    if ($alert) {
        $results.Add([PSCustomObject]@{
            Time            = $event.TimeCreated
            EventID         = $eventId
            Log             = $event.LogName
            Alert           = $alert
            MatchedPatterns = ($matchedRules | Select-Object -Unique) -join " ; "
            DecodedPayloads = ($decodedPayloads | Select-Object -Unique) -join " | "
            Details         = $details
        })
    }
}

return $results
