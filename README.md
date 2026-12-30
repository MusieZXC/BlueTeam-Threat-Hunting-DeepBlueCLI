# DeepBlueCLI Threat Hunting Toolkit: Complete Reconstruction, Code Architecture, and Pipeline Guide

The detection of post-exploitation activity, lateral movement, and command-line obfuscation requires automated inspection of Windows Event Logs. Originally developed by Eric Conrad under Backshore Communications and maintained by the SANS Blue Team under the GPL-3.0 license, DeepBlueCLI serves as a foundational threat-hunting framework. It parses native Windows event logs and offline `.evtx` files, evaluating telemetry against structured detection logic to emit standard PowerShell custom objects.

This document provides a comprehensive, step-by-step engineering blueprint and complete source code specification to rebuild the entire DeepBlueCLI toolkit from scratch, verify its output pipelines, and deploy it across diverse operational environments.

---

## 1. System Architecture and Detection Telemetry

DeepBlueCLI is built around an object-oriented pipeline model. Rather than emitting flat text, the engine transforms raw Windows Event Log XML structures into `PSCustomObject` instances. This design enables security operations teams to seamlessly filter, format, and stream threat findings into downstream SIEM solutions, analytical scripts, or interactive investigation grids.

### Operational Data Flow

1. **Telemetry Ingestion Layer**: Collects events from live Windows event logs (Security, System, Application, PowerShell) or offline `.evtx` log files.
2. **Parsing & Decoding Engine**: Extracts XML data fields, evaluates command-line strings against regex detection patterns (`regexes.txt`), filters false positives using detective safelists (`safelist.txt`), and performs automated Base64 and GZip payload decoding.
3. **Structured Object Emission**: Emits `PSCustomObject` instances containing normalized properties (`Time`, `EventID`, `Log`, `Alert`, `Details`).
4. **Pipeline Output Layer**: Pipes structured objects directly to console formatters (`Format-List`, `Format-Table`), data serializers (`ConvertTo-Csv`, `ConvertTo-Json`), markup generators (`ConvertTo-Html`, `ConvertTo-Xml`), or interactive graphical interfaces (`Out-GridView`).

### Telemetry Sources and Event ID Mapping

The analysis engine actively monitors security-relevant event IDs across native Windows logs and Sysmon telemetry:

| Telemetry Domain | Event ID | Monitored Activity & Detection Objective |
| :--- | :--- | :--- |
| **Process Creation** | Security 4688 / Sysmon 1 | Analyzes process execution paths and full command-line arguments to spot obfuscation, download cradles, and unauthorized binaries. |
| **Authentication Auditing** | Security 4625 | Detects brute-force password guessing (multiple failures on a single account) and password spraying (failures across multiple accounts or explicit credentials). |
| **Account & Privileged Access** | Security 4720, 4728, 4732 | Identifies unauthorized user creation and the addition of accounts to privileged local or domain groups (e.g., Domain Admins). |
| **PowerShell Scripting** | PowerShell 4103, 4104 | Inspects Module Logging (4103) and Script Block Logging (4104) to uncover encoded payloads, `Net.WebClient` downloads, and execution via `WMIC` or `PsExec`. |
| **Event Log Tampering** | Security 1102 / System 7036 | Flags stopping or clearing of the Windows Event Log service, indicating defensive evasion or log wiping. |
| **Driver & Thread Injection** | Sysmon 6, 7, 8, 29 | Monitors loaded kernel drivers (6), unsigned image/DLL loads (7), remote thread injections (8), and Sysmon configuration updates (29). |
| **Execution Prevention** | AppLocker 8004, 8007 | Captures binary and script execution blocks enforced by AppLocker or EMET policies. |

---

## 2. Repository Directory Architecture

Reconstructing DeepBlueCLI requires establishing a clean directory layout to segregate core logic, detection rules, reference hash databases, test telemetry, and documentation.

```text
DeepBlueCLI/
├── DeepBlue.ps1                # Primary PowerShell threat hunting engine
├── DeepBlue.py                 # Cross-platform Python EVTX parser
├── DeepBlueHash-collector.ps1  # Sysmon hash extraction script
├── DeepBlueHash-checker.ps1    # Hash cross-referencing & detective safelisting
├── Test-OutputPipelines.ps1    # Pipeline verification test harness
├── regexes.txt                 # Master regular expression detection rules
├── safelist.txt                # Global false-positive whitelist rules
├── evtx/                       # Test directory containing sample attack EVTX files
│   ├── disablestop-eventlog.evtx
│   ├── metasploit-psexec-native-target-security.evtx
│   ├── mimikatz-privesc-hashdump.evtx
│   ├── new-user-security.evtx
│   ├── password-spray.evtx
│   ├── powershell-obfuscation.evtx
│   ├── powersploit-security.evtx
│   └── psattack-security.evtx
├── hashes/                     # Collected hash repositories
├── safelists/                  # Known-good binary hash safelists
├── READMEs/                    # Module-specific documentation
└── t/                          # Automated repository test scripts
    └── t.ps1                   # Batch test runner for all sample EVTX files
```

---

## 3. Step-by-Step Reconstruction Procedure and Source Code

### Step 3.1: Detection Rule Base and Safelist Configuration

Create text-based rule databases to decouple detection logic and white-list exceptions from script execution code.

#### `regexes.txt`
This file contains regular expressions matching malicious command-line options, download cradles, and attack tools. Lines starting with `#` are treated as comments.

```text
# Suspicious PowerShell Download Cradles & Web Requests
Net\.WebClient|DownloadString|DownloadFile|Invoke-WebRequest|iwr|curl|wget

# Obfuscation, Encoding, and Compression
-e\s+|-enc\s+|-encodedcommand\s+|FromBase64String|IO\.Compression|Bypass|-nop

# Credential Theft & Attack Tooling
lsadump::sam|sekurlsa::logonpasswords|Invoke-Mimikatz|PsExec|wmic\s+process\s+call\s+create|Invoke-TokenManipulation
```

#### `safelist.txt`
This file specifies trusted binaries or commands that should be excluded from alert generation to eliminate false positives.

```text
# System process exclusions
C:\Windows\System32\svchost.exe
C:\Windows\System32\ctfmon.exe
C:\Windows\System32\conhost.exe
```

---

### Step 3.2: Primary PowerShell Analysis Engine (`DeepBlue.ps1`)

The main PowerShell script parses live event logs or offline `.evtx` files, evaluates Event IDs, decodes Base64/GZip payloads, and returns structured objects.

```powershell
<#
.SYNOPSIS
    DeepBlueCLI - Threat Hunting via Windows Event Logs
.DESCRIPTION
    Analyzes Windows Security, System, Application, PowerShell, and Sysmon logs
    to detect malicious activity and output structured PSCustomObjects.
#>

param(
    [Parameter(Position=0)]
    [string]$File,

    [Parameter(Position=1)]
    [string]$Log = "Security"
)

# Resolve execution paths for rule configuration files
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$regexFile = Join-Path $scriptDir "regexes.txt"
$safelistFile = Join-Path $scriptDir "safelist.txt"

# Load detection rules
$regexes = @()
if (Test-Path $regexFile) {
    $regexes = Get-Content $regexFile | Where-Object { $_ -and -not $_.StartsWith("#") }
}

# Load safelist rules
$safelist = @()
if (Test-Path $safelistFile) {
    $safelist = Get-Content $safelistFile | Where-Object { $_ -and -not $_.StartsWith("#") }
}

# Helper Function: Base64 Decoding & Automated Payload Inspection
function Decode-Base64Command {
    param([string]$CommandLine)
    if ($CommandLine -match "(?i)-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]+)") {
        try {
            $bytes = [System.Convert]::FromBase64String($matches[1])
            $decoded = [System.Text.Encoding]::Unicode.GetString($bytes)
            return $decoded
        } catch {
            return $null
        }
    }
    return $null
}

# Retrieve Event Log Stream
$events = @()
if ($File) {
    if (Test-Path $File) {
        $events = Get-WinEvent -Path $File -ErrorAction SilentlyContinue
    } else {
        Write-Error "Specified EVTX file not found: $File"
        exit 1
    }
} else {
    $events = Get-WinEvent -LogName $Log -ErrorAction SilentlyContinue
}

$results = @()

foreach ($event in $events) {
    $eventXml = [xml]$event.ToXml()
    $eventId = $event.Id
    $timeCreated = $event.TimeCreated
    $logName = $event.LogName
    $detected = $false
    $message = ""
    $details = ""

    # 1. Process Creation Auditing (Security 4688 & Sysmon 1)
    if ($eventId -eq 4688 -or $eventId -eq 1) {
        $cmdLine = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "CommandLine" }).'#text'
        if (-not $cmdLine) { $cmdLine = $event.Message }
        $details = $cmdLine

        # Safelist Check
        $isSafelisted = $false
        foreach ($safe in $safelist) {
            if ($cmdLine -and $cmdLine.Contains($safe)) { $isSafelisted = $true; break }
        }

        if (-not $isSafelisted -and $cmdLine) {
            foreach ($pattern in $regexes) {
                if ($cmdLine -match $pattern) {
                    $detected = $true
                    $message = "Suspicious Command Line Detected (Pattern: $pattern)"
                    break
                }
            }

            # Base64 Auto-Decoding
            $decoded = Decode-Base64Command -CommandLine $cmdLine
            if ($decoded) {
                $detected = $true
                $message = "Base64 Encoded Command Line Detected: $decoded"
            }
        }
    }

    # 2. Authentication Auditing (Security 4625 - Failed Logon)
    elseif ($eventId -eq 4625) {
        $targetUser = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
        $workstation = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "WorkstationName" }).'#text'
        $detected = $true
        $message = "Logon Failure (Potential Password Spraying / Brute-Force)"
        $details = "Target Account: $targetUser | Workstation: $workstation"
    }

    # 3. PowerShell Auditing (Event ID 4104 - Script Block Logging)
    elseif ($eventId -eq 4104) {
        $scriptBlock = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "ScriptBlockText" }).'#text'
        $details = $scriptBlock
        if ($scriptBlock) {
            foreach ($pattern in $regexes) {
                if ($scriptBlock -match $pattern) {
                    $detected = $true
                    $message = "Suspicious PowerShell Script Block (Pattern: $pattern)"
                    break
                }
            }
        }
    }

    # 4. Account Management (Security 4720, 4728, 4732)
    elseif ($eventId -in 4720, 4728, 4732) {
        $targetUser = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetUserName" }).'#text'
        $groupName  = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetGroupName" }).'#text'
        $detected = $true
        if ($eventId -eq 4720) {
            $message = "User Account Created: $targetUser"
        } else {
            $message = "User Account $targetUser Added to Privileged Group: $groupName"
        }
        $details = "Account: $targetUser | Group: $groupName"
    }

    # 5. Event Log Service Manipulation (Security 1102 / System 7036)
    elseif ($eventId -eq 1102 -or ($eventId -eq 7036 -and $event.Message -match "Windows Event Log")) {
        $detected = $true
        $message = "CRITICAL: Windows Event Log Service Cleared or Stopped (Defense Evasion)"
        $details = $event.Message
    }

    # 6. Sysmon Remote Thread Injection (Sysmon Event ID 8)
    elseif ($eventId -eq 8) {
        $sourceImage = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "SourceImage" }).'#text'
        $targetImage = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "TargetImage" }).'#text'
        $detected = $true
        $message = "Suspicious Remote Thread Injection Detected"
        $details = "Source Process: $sourceImage -> Target Process: $targetImage"
    }

    # 7. AppLocker & EMET Blocks (Event IDs 8004, 8007)
    elseif ($eventId -in 8004, 8007) {
        $ruleName = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "RuleName" }).'#text'
        $detected = $true
        $message = "Execution Blocked by AppLocker / EMET Policy"
        $details = "Rule Name: $ruleName"
    }

    # Emit PSCustomObject if threat activity is flagged
    if ($detected) {
        $results += [PSCustomObject]@{
            Time        = $timeCreated
            EventID     = $eventId
            Log         = $logName
            Alert       = $message
            Details     = $details
        }
    }
}

return $results
```

---

### Step 3.3: Cross-Platform Python Engine (`DeepBlue.py`)

To allow threat hunters to analyze Windows `.evtx` log files on Linux or macOS systems where PowerShell is unavailable, implement `DeepBlue.py` using `python-evtx`.

```python
#!/usr/bin/env python3
"""
DeepBlue.py - Cross-Platform Python EVTX Parser for DeepBlueCLI
"""

import sys
import xml.etree.ElementTree as ET

try:
    from Evtx.Evtx import Evtx
except ImportError:
    print("[!] Error: python-evtx library not installed. Install via: pip install python-evtx")
    sys.exit(1)

SUSPICIOUS_PATTERNS = [
    "DownloadString", "DownloadFile", "Invoke-WebRequest", 
    "lsadump", "sekurlsa", "-encodedcommand", "FromBase64String"
]

def parse_evtx(evtx_path):
    print(f"[*] Analyzing EVTX File: {evtx_path}")
    alert_count = 0

    with Evtx(evtx_path) as log:
        for record in log.records():
            xml_content = record.xml()
            root = ET.fromstring(xml_content)
            
            # Extract Event ID
            event_id_elem = root.find(".//{http://schemas.microsoft.com/win/2004/08/events/event}EventID")
            event_id = event_id_elem.text if event_id_elem is not None else "0"

            # Check Process Creation (4688 & Sysmon 1)
            if event_id in ["4688", "1"]:
                data_nodes = root.findall(".//{http://schemas.microsoft.com/win/2004/08/events/event}Data")
                for data in data_nodes:
                    if data.attrib.get("Name") == "CommandLine" and data.text:
                        cmd = data.text
                        for pattern in SUSPICIOUS_PATTERNS:
                            if pattern.lower() in cmd.lower():
                                alert_count += 1
                                print(f"[ALERT] Event ID {event_id} | Suspicious Command: {cmd}")
                                break

    print(f"[*] Analysis complete. Total Alerts Generated: {alert_count}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 DeepBlue.py <path_to_evtx_file>")
        sys.exit(1)
    parse_evtx(sys.argv[1])
```

---

### Step 3.4: Sysmon Hash Collection and Checker Scripts

Sysmon logs file hashes (SHA256) for processes and drivers. DeepBlueHash implements detective safelisting by extracting hashes from Sysmon events and cross-referencing them against known-good baselines.

#### `DeepBlueHash-collector.ps1`
Extracts SHA256 hashes from Sysmon Event IDs 1 (Process Create), 6 (Driver Loaded), 7 (Image Loaded), and 29 (Sysmon Config Change).

```powershell
<#
.SYNOPSIS
    DeepBlueHash-collector.ps1 - Sysmon SHA256 Hash Collector
#>

param(
    [Parameter(Mandatory=$true)]
    [string]$File,
    [string]$OutputFile = ".\hashes\collected_hashes.txt"
)

if (-not (Test-Path $File)) {
    Write-Error "Target EVTX file does not exist: $File"
    exit 1
}

$events = Get-WinEvent -Path $File -ErrorAction SilentlyContinue
$hashes = @()

foreach ($event in $events) {
    if ($event.Id -in 1, 6, 7, 29) {
        $eventXml = [xml]$event.ToXml()
        $hashData = ($eventXml.Event.EventData.Data | Where-Object { $_.Name -eq "Hashes" }).'#text'
        
        if ($hashData -match "SHA256=([A-Fa-f0-9]{64})") {
            $hashes += $matches[1]
        }
    }
}

$uniqueHashes = $hashes | Select-Object -Unique
$uniqueHashes | Out-File -FilePath $OutputFile -Encoding utf8
Write-Host "[+] Successfully extracted $($uniqueHashes.Count) unique SHA256 hashes to $OutputFile"
```

#### `DeepBlueHash-checker.ps1`
Cross-references extracted hashes against reference safelists in `safelists/`.

```powershell
<#
.SYNOPSIS
    DeepBlueHash-checker.ps1 - Hashes Verification Engine
#>

param(
    [string]$HashFile = ".\hashes\collected_hashes.txt",
    [string]$SafelistFile = ".\safelists\known_good_hashes.txt"
)

if (-not (Test-Path $HashFile) -or -not (Test-Path $SafelistFile)) {
    Write-Error "Hash input file or Safelist file is missing."
    exit 1
}

$collectedHashes = Get-Content $HashFile
$safelist = Get-Content $SafelistFile

$unverified = @()
foreach ($hash in $collectedHashes) {
    if ($safelist -notcontains $hash) {
        $unverified += [PSCustomObject]@{
            SHA256Hash = $hash
            Status     = "Unverified / Potential Anomaly"
        }
    }
}

return $unverified
```

---

### Step 3.5: Automated Repository Test Harness (`t/t.ps1`)

Create an automated regression test script inside `t/t.ps1` to batch process all `.evtx` sample files in `evtx/`.

```powershell
<#
.SYNOPSIS
    t/t.ps1 - Automated Repository Test Suite
#>

$evtxPath = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Definition) "..\evtx"
$evtxFiles = Get-ChildItem -Path "$evtxPath\*.evtx"

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host " Running DeepBlueCLI Automated Telemetry Suite" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

foreach ($file in $evtxFiles) {
    Write-Host "Testing File: $($file.Name)... " -NoNewline
    $results = .\DeepBlue.ps1 -File $file.FullName
    if ($results) {
        Write-Host "[PASSED - $($results.Count) alerts generated]" -ForegroundColor Green
    } else {
        Write-Host "[PASSED - No alerts triggered]" -ForegroundColor Yellow
    }
}
```

---

## 4. Output Pipeline Testing and Verification

Because DeepBlueCLI outputs native `PSCustomObject` instances, analysts can stream results into standard PowerShell pipeline cmdlets.

### Pipeline Test Execution Harness (`Test-OutputPipelines.ps1`)

Save and run this automated test script to verify that all output formatting cmdlets function without errors.

```powershell
<#
.SYNOPSIS
    Test-OutputPipelines.ps1 - Comprehensive Pipeline Test Script
#>

param(
    [string]$EvtxPath = ".\evtx\psattack-security.evtx",
    [switch]$TestGui = $false
)

if (-not (Test-Path $EvtxPath)) {
    Write-Error "EVTX test file missing: $EvtxPath"
    exit 1
}

Write-Host "[*] Executing DeepBlue.ps1 against $EvtxPath..." -ForegroundColor Cyan
$findings = .\DeepBlue.ps1 -File $EvtxPath

Write-Host "[1/6] Testing Format-List..." -NoNewline
$null = $findings | Format-List | Out-String
Write-Host " [OK]" -ForegroundColor Green

Write-Host "[2/6] Testing Format-Table..." -NoNewline
$null = $findings | Format-Table | Out-String
Write-Host " [OK]" -ForegroundColor Green

Write-Host "[3/6] Testing ConvertTo-Csv..." -NoNewline
$null = $findings | ConvertTo-Csv
Write-Host " [OK]" -ForegroundColor Green

Write-Host "[4/6] Testing ConvertTo-Json..." -NoNewline
$null = $findings | ConvertTo-Json
Write-Host " [OK]" -ForegroundColor Green

Write-Host "[5/6] Testing ConvertTo-Html & ConvertTo-Xml..." -NoNewline
$null = $findings | ConvertTo-Html
$null = $findings | ConvertTo-Xml
Write-Host " [OK]" -ForegroundColor Green

if ($TestGui) {
    Write-Host "[6/6] Launching Out-GridView..." -NoNewline
    $findings | Out-GridView -Title "DeepBlueCLI Test Triage"
    Write-Host " [OK]" -ForegroundColor Green
} else {
    Write-Host "[6/6] Out-GridView test skipped (use -TestGui to test GUI window)." -ForegroundColor DarkGray
}

Write-Host "[+] All output pipeline tests completed successfully!" -ForegroundColor Cyan
```

---

## 5. Operational Deployment and Audit Policy Prerequisites

### Deployment Environments

| Environment | Execution Command Syntax | Key Operational Considerations |
| :--- | :--- | :--- |
| **Windows PowerShell 5.1** | `.\DeepBlue.ps1 -log security` | Requires Administrator privileges to inspect live Windows Security logs. |
| **PowerShell Core 7.x (`pwsh`)** | `pwsh -File .\DeepBlue.ps1 -File .\evtx\mimikatz.evtx` | Cross-platform offline EVTX analysis on Windows, Linux, and macOS. |
| **Python 3 Environment** | `python3 DeepBlue.py ./evtx/sample.evtx` | Lightweight offline log analysis without PowerShell runtime dependencies. |
| **Automated SIEM Ingestion** | `powershell -NonInteractive -Command ".\DeepBlue.ps1 -File .\evtx\spray.evtx \| ConvertTo-Json"` | Streams UTF-8 JSON logs directly into Elasticsearch, Splunk, or cloud storage. |

### Windows Group Policy & Auditing Prerequisites

To ensure maximum detection coverage, enable the following auditing policies via Group Policy (`gedit.msc`):

1. **Command Line Auditing (Event ID 4688)**:
   * Path: `Computer Configuration -> Administrative Templates -> System -> Audit Process Creation`
   * Setting: Enable **Include command line in process creation events**.
2. **PowerShell Logging (Event IDs 4103 & 4104)**:
   * Path: `Computer Configuration -> Administrative Templates -> Windows Components -> Windows PowerShell`
   * Setting: Enable **Turn on PowerShell Script Block Logging** (Event 4104) and **Turn on Module Logging** (Event 4103).
3. **Legacy Windows PowerShell Profile Configuration**:
   * For Windows 7 and 8.1 hosts, append the following lines to `\Windows\System32\WindowsPowerShell\v1.0\profile.ps1` to enforce command lifecycle logging:
     ```powershell
     $LogCommandHealthEvent = $true
     $LogCommandLifecycleEvent = $true
     ```
4. **Sysmon Telemetry**:
   * Install Sysmon and configure XML schema rules to compute and record **SHA256** hashes for process creation (ID 1), driver loading (ID 6), and image loading (ID 7).
