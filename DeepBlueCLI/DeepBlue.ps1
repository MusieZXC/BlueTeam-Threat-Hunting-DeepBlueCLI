<#
.SYNOPSIS
    DeepBlueCLI - Threat Hunting via Windows Event Logs
    Synced with the latest DeepBlue.py / DeepBlueHash-collector hardening
    and merged with 1102/7036, 4720/4728/4732, Sysmon 8, and AppLocker/EMET 8004/8007 detections.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$File,

    [Parameter(Position = 1)]
    [string[]]$Log = @(
        "Security",
        "System",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-AppLocker/EXE and DLL"
    ),

    [switch]$IncludeAll4625,

    [ValidateRange(1, 100000)]
    [int]$Threshold4625 = 1,

    [string]$InnerSafelistPath
)

# Resolve script directory reliably across scripts, dot-sourcing, and interactive hosts
$scriptDir = if ($PSScriptRoot) {
    $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Definition) {
    Split-Path -Parent $MyInvocation.MyCommand.Definition
} else {
    (Get-Location).Path
}

$regexFile = Join-Path $scriptDir "regexes.txt"
$safelistFile = Join-Path $scriptDir "safelist.txt"

# Fallback patterns aligned with the three earlier detection groups
$defaultPatterns = @(
    "Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|iwr|curl|wget",
    "(?:^|\s)-(?:e|enc|encodedcommand)\s+|FromBase64String|IO\.Compression",
    "lsadump::sam|sekurlsa::logonpasswords|Invoke-Mimikatz|PsExec|wmic\s+process\s+call\s+create"
)

# Load and validate regex lists, skipping malformed entries with line-level warnings
function Import-RegexList {
    param(
        [string]$Path,
        [string[]]$Fallback = @()
    )
    $raw = @()
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $raw = @(Get-Content -LiteralPath $Path -Encoding UTF8 | Where-Object { $_ -and -not $_.Trim().StartsWith("#") })
    } else {
        $raw = @($Fallback)
    }

    $valid = [System.Collections.Generic.List[string]]::new()
    $lineNo = 0
    foreach ($pat in $raw) {
        $lineNo++
        try {
            [void][regex]::new($pat, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $valid.Add($pat)
        } catch {
            Write-Warning "Skipping invalid regex in '$Path' (line $lineNo): $($_.Exception.Message)"
        }
    }
    return @($valid)
}

# Check whether any candidate value matches a safelist regex
function Test-Safelisted {
    param(
        [string[]]$Values,
        [string[]]$Patterns
    )
    if (-not $Patterns -or $Patterns.Count -eq 0) { return $false }
    foreach ($val in $Values) {
        if ([string]::IsNullOrEmpty($val)) { continue }
        foreach ($rx in $Patterns) {
            if ($val -match $rx) { return $true }
        }
    }
    return $false
}

# Function: Base64 auto-decoding helper supporting truncated flags, padding normalization, and UTF-16LE/UTF-8
function Get-EncodedPayloads {
    param([string]$Text)
    $decodedList = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrEmpty($Text)) { return @($decodedList) }

    # Matches truncated/full PowerShell encoded-command switches with optional whitespace/quotes
    $rx = '(?i)(?:^|\s)[-/](?:e|ec|enc|encodedcommand)\s+["'']?([A-Za-z0-9+/=\s]{8,})["'']?'
    foreach ($m in [regex]::Matches($Text, $rx)) {
        $b64 = ($m.Groups[1].Value -replace '\s+', '')
        if ($b64 -notmatch '^[A-Za-z0-9+/=]+$') { continue }
        $rem = $b64.Length % 4
        if ($rem -eq 1) { continue }
        # Normalize padding if needed
        if ($rem -ne 0) { $b64 = $b64.PadRight($b64.Length + (4 - $rem), '=') }

        try {
            $bytes = [System.Convert]::FromBase64String($b64)
        } catch {
            # Ignore non-Base64 fragments
            continue
        }

        foreach ($enc in @([System.Text.Encoding]::Unicode, [System.Text.Encoding]::UTF8)) {
            try {
                $decoded = $enc.GetString($bytes).Trim([char]0, ' ', "`r", "`n", "`t")
                if ($decoded -and ($decoded -match '[\w\-\./\\]')) {
                    $decodedList.Add($decoded)
                    break
                }
            } catch {
                # Try next encoding
            }
        }
    }
    return @($decodedList | Select-Object -Unique)
}

# Normalize XML EventData and UserData lookups for single, repeated, or missing nodes
function Get-EventDataValue {
    param(
        [xml]$XmlEvent,
        [string]$Name
    )
    $nodes = @($XmlEvent.Event.EventData.Data)
    if ($nodes.Count -gt 0) {
        $match = @($nodes | Where-Object { $_.Name -eq $Name } | Select-Object -First 1)
        if ($match.Count -gt 0 -and $null -ne $match[0].'#text') {
            return [string]$match[0].'#text'
        }
    }
    $userNodes = @($XmlEvent.Event.UserData.ChildNodes.ChildNodes)
    if ($userNodes.Count -gt 0) {
        $uMatch = @($userNodes | Where-Object { $_.LocalName -eq $Name } | Select-Object -First 1)
        if ($uMatch.Count -gt 0 -and $null -ne $uMatch[0].'#text') {
            return [string]$uMatch[0].'#text'
        }
    }
    return $null
}

# Emit PSCustomObject with consistent schema for pipeline processing (JSON, CSV, Table)
function New-FindingRecord {
    param(
        [object]$EventObj,
        [string]$Alert,
        [string]$Severity,
        [string]$MatchedPatterns = "",
        [string]$DecodedPayloads = "",
        [string]$Details = "",
        [string]$ScriptBlockId = $null,
        [bool]$Reassembled = $false
    )
    [PSCustomObject]@{
        Time            = $EventObj.TimeCreated
        EventID         = $EventObj.Id
        Log             = $EventObj.LogName
        Severity        = $Severity
        Alert           = $Alert
        ScriptBlockId   = $ScriptBlockId
        Reassembled     = $Reassembled
        MatchedPatterns = $MatchedPatterns
        DecodedPayloads = $DecodedPayloads
        Details         = $Details
    }
}

# Evaluate PowerShell Script Block (4104) with split outer/inner safelists and decoded-payload matching
function Invoke-ScriptBlockEval {
    param(
        [string]$ScriptText,
        [object]$EventObj,
        [string]$ScriptBlockId,
        [bool]$Reassembled
    )
    $decodedPayloads = @(Get-EncodedPayloads -Text $ScriptText)
    $matchedRules = [System.Collections.Generic.List[string]]::new()
    $alert = $null
    $severity = "High"

    if (Test-Safelisted -Values @($ScriptText) -Patterns $safelist) {
        $filteredPayloads = @($decodedPayloads | Where-Object { -not (Test-Safelisted -Values @($_) -Patterns $innerSafelist) })
        foreach ($p in $filteredPayloads) {
            foreach ($pat in $regexes) {
                if ($p -match $pat) { $matchedRules.Add("Decoded:$pat") }
            }
        }
        if ($matchedRules.Count -eq 0) { return $null }
        $decodedPayloads = $filteredPayloads
        $alert = "Suspicious Decoded Payload in Safelisted Script Block"
        $severity = "Critical"
    } else {
        if (Test-Safelisted -Values $decodedPayloads -Patterns $safelist) { return $null }
        foreach ($pat in $regexes) {
            if ($ScriptText -match $pat) { $matchedRules.Add($pat) }
        }
        foreach ($p in $decodedPayloads) {
            foreach ($pat in $regexes) {
                if ($p -match $pat) { $matchedRules.Add("Decoded:$pat") }
            }
        }
        if ($matchedRules.Count -eq 0 -and $decodedPayloads.Count -eq 0) { return $null }
        $alert = "Suspicious PowerShell Script Block"
    }

    New-FindingRecord `
        -EventObj $EventObj `
        -Alert $alert `
        -Severity $severity `
        -ScriptBlockId $ScriptBlockId `
        -Reassembled $Reassembled `
        -MatchedPatterns ((@($matchedRules) | Select-Object -Unique) -join " ; ") `
        -DecodedPayloads ($decodedPayloads -join " | ") `
        -Details $ScriptText
}

# Load detection rules and safelists from file
$regexes = Import-RegexList -Path $regexFile -Fallback $defaultPatterns
$safelist = Import-RegexList -Path $safelistFile
$innerSafelist = if ($InnerSafelistPath) { Import-RegexList -Path $InnerSafelistPath } else { @() }

# Target event IDs: core hunting (4688, 1, 4625, 4104) + extended tampering, identity, injection, and AppLocker rules
$targetIds = @(4688, 1, 4625, 4104, 1102, 7036, 4720, 4728, 4732, 8, 8004, 8007)

# Collect events from EVTX file or live logs
$events = [System.Collections.Generic.List[object]]::new()
if ($File) {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
        Write-Error "File not found: $File"
        return
    }
    foreach ($ev in (Get-WinEvent -Path $File -ErrorAction SilentlyContinue | Where-Object { $_.Id -in $targetIds })) {
        $events.Add($ev)
    }
} else {
    foreach ($logName in $Log) {
        $filter = @{ LogName = $logName; Id = $targetIds }
        $logEvents = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue
        if ($logEvents) {
            foreach ($ev in $logEvents) { $events.Add($ev) }
        }
    }
}

$results = [System.Collections.Generic.List[psobject]]::new()
$failedCounts = @{}
$scriptChunks = @{}

foreach ($event in $events) {
    $eventId = $event.Id
    $eventXml = [xml]$event.ToXml()

    switch ($eventId) {
        # Parse Security Event ID 4688 (Process Creation) & Sysmon Event ID 1
        { $_ -in 4688, 1 } {
            $cmdLine = Get-EventDataValue -XmlEvent $eventXml -Name "CommandLine"
            $image = Get-EventDataValue -XmlEvent $eventXml -Name "Image"
            if (-not $image) { $image = Get-EventDataValue -XmlEvent $eventXml -Name "NewProcessName" }
            if (-not $cmdLine) { $cmdLine = $event.Message }

            $decodedPayloads = @(Get-EncodedPayloads -Text $cmdLine)
            $matchedRules = [System.Collections.Generic.List[string]]::new()
            $alert = $null
            $severity = "High"

            if (Test-Safelisted -Values @($cmdLine, $image) -Patterns $safelist) {
                $decodedPayloads = @($decodedPayloads | Where-Object { -not (Test-Safelisted -Values @($_) -Patterns $innerSafelist) })
                foreach ($p in $decodedPayloads) {
                    foreach ($pat in $regexes) {
                        if ($p -match $pat) { $matchedRules.Add("Decoded:$pat") }
                    }
                }
                if ($matchedRules.Count -gt 0) {
                    $alert = "Suspicious Decoded Payload in Safelisted Process"
                    $severity = "Critical"
                }
            } else {
                if (Test-Safelisted -Values $decodedPayloads -Patterns $safelist) { continue }
                # Check regex rules against command line and decoded Base64 payloads
                foreach ($pat in $regexes) {
                    if ($cmdLine -match $pat) { $matchedRules.Add($pat) }
                }
                foreach ($p in $decodedPayloads) {
                    foreach ($pat in $regexes) {
                        if ($p -match $pat) { $matchedRules.Add("Decoded:$pat") }
                    }
                }
                if ($matchedRules.Count -gt 0 -or $decodedPayloads.Count -gt 0) {
                    $alert = "Suspicious Process Creation"
                }
            }

            if ($alert) {
                $results.Add((New-FindingRecord `
                    -EventObj $event `
                    -Alert $alert `
                    -Severity $severity `
                    -MatchedPatterns ((@($matchedRules) | Select-Object -Unique) -join " ; ") `
                    -DecodedPayloads ($decodedPayloads -join " | ") `
                    -Details ($(if ($cmdLine) { $cmdLine } else { $image }))))
            }
        }

        # Parse Security Event ID 4625 (Failed Logon / Password Spraying / Guessing) with safelist and threshold
        4625 {
            $targetUser = Get-EventDataValue -XmlEvent $eventXml -Name "TargetUserName"
            $ipAddr = Get-EventDataValue -XmlEvent $eventXml -Name "IpAddress"
            $hostName = Get-EventDataValue -XmlEvent $eventXml -Name "WorkstationName"

            if (Test-Safelisted -Values @($targetUser, $ipAddr, $hostName) -Patterns $safelist) { continue }
            if ($IncludeAll4625) {
                $key = "$targetUser|$ipAddr|$hostName"
                $failedCounts[$key] = ([int]$failedCounts[$key]) + 1
                $count = $failedCounts[$key]
                if ($count -ge $Threshold4625) {
                    $results.Add((New-FindingRecord `
                        -EventObj $event `
                        -Alert ($(if ($Threshold4625 -gt 1) { "Failed Logon Threshold Exceeded" } else { "Failed Logon Observed" })) `
                        -Severity "Low" `
                        -Details "user=$targetUser ip=$ipAddr host=$hostName count=$count"))
                }
            }
        }

        # Parse PowerShell Script Block Logging (Event ID 4104) with multi-part chunk reassembly
        4104 {
            $scriptBlock = Get-EventDataValue -XmlEvent $eventXml -Name "ScriptBlockText"
            if (-not $scriptBlock) { $scriptBlock = $event.Message }
            $sbId = Get-EventDataValue -XmlEvent $eventXml -Name "ScriptBlockId"
            $msgNum = Get-EventDataValue -XmlEvent $eventXml -Name "MessageNumber"
            $msgTotal = Get-EventDataValue -XmlEvent $eventXml -Name "MessageTotal"

            if ($sbId -and $msgNum -and $msgTotal) {
                $n = [int]$msgNum
                $total = [int]$msgTotal
                if ($total -gt 1) {
                    if (-not $scriptChunks.ContainsKey($sbId)) {
                        $scriptChunks[$sbId] = @{ Parts = @{}; Total = $total; Event = $event }
                    }
                    $scriptChunks[$sbId].Parts[$n] = [string]$scriptBlock
                    if ($scriptChunks[$sbId].Parts.Count -eq $total) {
                        $assembled = -join ($scriptChunks[$sbId].Parts.Keys | Sort-Object | ForEach-Object { $scriptChunks[$sbId].Parts[$_] })
                        $entry = $scriptChunks[$sbId]
                        $scriptChunks.Remove($sbId)
                        $finding = Invoke-ScriptBlockEval -ScriptText $assembled -EventObj $entry.Event -ScriptBlockId $sbId -Reassembled $true
                        if ($finding) { $results.Add($finding) }
                    }
                    continue
                }
            }

            $finding = Invoke-ScriptBlockEval -ScriptText ([string]$scriptBlock) -EventObj $event -ScriptBlockId $sbId -Reassembled $false
            if ($finding) { $results.Add($finding) }
        }

        # 1a. Event Log Tampering (Security Event ID 1102 - Audit log cleared)
        1102 {
            $details = "Audit log cleared"
            if (-not (Test-Safelisted -Values @($details) -Patterns $safelist)) {
                $results.Add((New-FindingRecord `
                    -EventObj $event `
                    -Alert "CRITICAL: Event Log Service Cleared or Stopped (Event Log Manipulation)" `
                    -Severity "Critical" `
                    -MatchedPatterns "EventID:1102" `
                    -Details $details))
            }
        }

        # 1b. Event Log Tampering (System Event ID 7036 - Service state change)
        7036 {
            $msg = [string]$event.Message
            if ($msg -match "Windows Event Log|EventLog") {
                if (-not (Test-Safelisted -Values @($msg) -Patterns $safelist)) {
                    $results.Add((New-FindingRecord `
                        -EventObj $event `
                        -Alert "CRITICAL: Event Log Service Cleared or Stopped (Event Log Manipulation)" `
                        -Severity "High" `
                        -MatchedPatterns "EventID:7036:EventLog" `
                        -Details $msg))
                }
            }
        }

        # 2. Account Creation & Privileged Group Auditing (Security 4720, 4728, 4732)
        { $_ -in 4720, 4728, 4732 } {
            $targetUser = Get-EventDataValue -XmlEvent $eventXml -Name "TargetUserName"
            $groupName = Get-EventDataValue -XmlEvent $eventXml -Name "TargetGroupName"
            if (Test-Safelisted -Values @($targetUser, $groupName) -Patterns $safelist) { continue }

            if ($eventId -eq 4720) {
                $alert = "User Account Created: $targetUser"
                $details = "user=$targetUser"
            } else {
                $alert = "User $targetUser Added to Privileged Group: $groupName"
                $details = "user=$targetUser group=$groupName"
            }

            $results.Add((New-FindingRecord `
                -EventObj $event `
                -Alert $alert `
                -Severity "Medium" `
                -MatchedPatterns "EventID:$eventId" `
                -Details $details))
        }

        # 3. Sysmon Remote Thread Creation (Sysmon Event ID 8)
        8 {
            $sourceImage = Get-EventDataValue -XmlEvent $eventXml -Name "SourceImage"
            $targetImage = Get-EventDataValue -XmlEvent $eventXml -Name "TargetImage"
            $details = "$sourceImage -> $targetImage"
            if (Test-Safelisted -Values @($sourceImage, $targetImage, $details) -Patterns $safelist) { continue }

            $results.Add((New-FindingRecord `
                -EventObj $event `
                -Alert "Suspicious Remote Thread Injection: $details" `
                -Severity "High" `
                -MatchedPatterns "Sysmon:8" `
                -Details $details))
        }

        # 4. AppLocker / EMET Block Events (Event IDs 8004, 8007)
        { $_ -in 8004, 8007 } {
            $ruleName = Get-EventDataValue -XmlEvent $eventXml -Name "RuleName"
            if (-not $ruleName) { $ruleName = Get-EventDataValue -XmlEvent $eventXml -Name "Fqbn" }
            $details = if ($ruleName) { $ruleName } else { [string]$event.Message }
            if (Test-Safelisted -Values @($ruleName, $details) -Patterns $safelist) { continue }

            $results.Add((New-FindingRecord `
                -EventObj $event `
                -Alert "AppLocker Execution Blocked by Rule: $details" `
                -Severity "Medium" `
                -MatchedPatterns "EventID:$eventId" `
                -Details $details))
        }
    }
}

# Flush any incomplete multi-part 4104 chunks at EOF
foreach ($sbId in @($scriptChunks.Keys)) {
    $entry = $scriptChunks[$sbId]
    $assembled = -join ($entry.Parts.Keys | Sort-Object | ForEach-Object { $entry.Parts[$_] })
    $finding = Invoke-ScriptBlockEval -ScriptText $assembled -EventObj $entry.Event -ScriptBlockId $sbId -Reassembled $false
    if ($finding) {
        $finding | Add-Member -NotePropertyName "IncompleteChunks" -NotePropertyValue "$($entry.Parts.Count)/$($entry.Total)" -Force
        $results.Add($finding)
    }
}

# Return custom objects (supports piping to ConvertTo-Json, ConvertTo-Csv, Format-Table, etc.)
return $results
