#Requires -Version 5.1
<#
.SYNOPSIS
    FortiSIEM Pro — Windows Log Collection Agent
.DESCRIPTION
    Collects Windows Event Logs and ships them to the FortiSIEM collector server.
    Supports Security, System, Application, PowerShell, Sysmon, Defender and more.
.PARAMETER Config
    Path to config.json (default: same directory as this script)
.PARAMETER Test
    Parse 10 recent events from each channel and display, then exit
.EXAMPLE
    .\fortisiem-agent.ps1
    .\fortisiem-agent.ps1 -Config C:\FortiSIEM\config.json
    .\fortisiem-agent.ps1 -Test
#>

param(
    [string]$Config = (Join-Path $PSScriptRoot "config.json"),
    [switch]$Test
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'
$Version = '1.0.0'

# ── Logging helpers ───────────────────────────────────────
function Write-AgentLog {
    param([string]$Level, [string]$Message)
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $color = switch ($Level) {
        'INFO'  { 'Cyan'   }
        'OK'    { 'Green'  }
        'WARN'  { 'Yellow' }
        'ERROR' { 'Red'    }
        default { 'White'  }
    }
    Write-Host "$ts [$Level] $Message" -ForegroundColor $color
}

# ── Event ID → Event Type mapping ────────────────────────
$EventTypeMap = @{
    # Logon/Logoff
    4624 = @{ Type='Authentication Success';    Sev='low' }
    4625 = @{ Type='Authentication Failure';    Sev='high' }
    4634 = @{ Type='Account Logoff';            Sev='info' }
    4647 = @{ Type='User Initiated Logoff';     Sev='info' }
    4648 = @{ Type='Explicit Credential Logon'; Sev='medium' }
    # Account management
    4720 = @{ Type='User Account Created';      Sev='medium' }
    4722 = @{ Type='User Account Enabled';      Sev='low' }
    4724 = @{ Type='Password Reset Attempt';    Sev='medium' }
    4725 = @{ Type='User Account Disabled';     Sev='medium' }
    4726 = @{ Type='User Account Deleted';      Sev='medium' }
    4728 = @{ Type='Member Added to Group';     Sev='medium' }
    4729 = @{ Type='Member Removed from Group'; Sev='low' }
    4732 = @{ Type='Member Added to Local Group'; Sev='medium' }
    4756 = @{ Type='Member Added to Universal Group'; Sev='medium' }
    # Privilege use / process
    4673 = @{ Type='Sensitive Privilege Use';   Sev='high' }
    4674 = @{ Type='Privilege Use Attempt';     Sev='medium' }
    4688 = @{ Type='Process Creation';          Sev='low' }
    4689 = @{ Type='Process Termination';       Sev='info' }
    # Registry modification
    4657 = @{ Type='Registry Value Modified';   Sev='medium' }
    # Object access
    4663 = @{ Type='Object Access Attempt';     Sev='low' }
    # Service installed via Service Control Manager (security audit version)
    4697 = @{ Type='Service Installed';         Sev='high' }
    # Scheduled tasks
    4698 = @{ Type='Scheduled Task Created';    Sev='medium' }
    4699 = @{ Type='Scheduled Task Deleted';    Sev='medium' }
    4700 = @{ Type='Scheduled Task Enabled';    Sev='medium' }
    4701 = @{ Type='Scheduled Task Disabled';   Sev='low' }
    # Audit policy
    4719 = @{ Type='Audit Policy Changed';      Sev='high' }
    # Log cleared
    1102 = @{ Type='Audit Log Cleared';         Sev='critical' }
    # Kerberos
    4768 = @{ Type='Kerberos TGT Requested';    Sev='info' }
    4769 = @{ Type='Kerberos Service Ticket';   Sev='info' }
    4771 = @{ Type='Kerberos Pre-Auth Failed';  Sev='high' }
    4776 = @{ Type='NTLM Authentication';       Sev='info' }
    # Firewall
    4946 = @{ Type='Firewall Rule Added';       Sev='medium' }
    4947 = @{ Type='Firewall Rule Modified';    Sev='medium' }
    4948 = @{ Type='Firewall Rule Deleted';     Sev='medium' }
    # Network connection (if firewall logging enabled)
    5156 = @{ Type='Network Connection Allowed'; Sev='info' }
    5157 = @{ Type='Network Connection Blocked'; Sev='medium' }
    # Service install (T1543.003)
    7045 = @{ Type='New Service Installed';     Sev='high' }
    7036 = @{ Type='Service State Changed';     Sev='info' }
    # Shutdown/startup
    6005 = @{ Type='System Startup';            Sev='info' }
    6006 = @{ Type='System Shutdown';           Sev='info' }
    6008 = @{ Type='Unexpected System Shutdown'; Sev='high' }
    1074 = @{ Type='System Restart Initiated';  Sev='low' }
    # Defender
    1116 = @{ Type='Malware Detected';          Sev='critical' }
    1117 = @{ Type='Malware Action Taken';      Sev='high' }
    1006 = @{ Type='AV Scan Found Malware';     Sev='critical' }
    5001 = @{ Type='AV Real-time Protection Off'; Sev='critical' }
    # PowerShell
    4103 = @{ Type='PowerShell Module Logging'; Sev='medium' }
    4104 = @{ Type='PowerShell Script Block';   Sev='medium' }
    # WMI activity (persistence / lateral movement)
    5857 = @{ Type='WMI Activity';              Sev='medium' }
    5858 = @{ Type='WMI Query Error';           Sev='medium' }
    5859 = @{ Type='WMI Filter Subscription';   Sev='high' }
    5860 = @{ Type='WMI Temporary Subscription'; Sev='medium' }
    5861 = @{ Type='WMI Permanent Subscription'; Sev='critical' }
    # AppLocker
    8003 = @{ Type='AppLocker Execution Blocked'; Sev='high' }
    8004 = @{ Type='AppLocker Execution Blocked'; Sev='high' }
    8006 = @{ Type='AppLocker Script Blocked';    Sev='high' }
    8007 = @{ Type='AppLocker Script Blocked';    Sev='high' }
    # BITS client (suspicious background downloads)
    3    = @{ Type='BITS Job Created';            Sev='low' }
    59   = @{ Type='BITS Job Transfer';           Sev='low' }
    60   = @{ Type='BITS Job Completed';          Sev='low' }
}

# MITRE ATT&CK mapping
$MitreMap = @{
    4625 = 'T1110'; 4648 = 'T1078'; 4698 = 'T1053';
    4700 = 'T1053'; 7045 = 'T1543'; 4688 = 'T1059';
    4104 = 'T1059.001'; 1102 = 'T1070.001'; 4726 = 'T1136';
    4720 = 'T1136'; 1116 = 'T1204'; 5157 = 'T1041';
    4673 = 'T1134'; 4674 = 'T1134'; 4697 = 'T1543.003';
    4657 = 'T1112'; 5861 = 'T1546.003'; 5859 = 'T1546.003';
    8003 = 'T1562.001'; 8004 = 'T1562.001';
    59   = 'T1197'; 60 = 'T1197'
}

# Level → Severity
$LevelSevMap = @{
    LogAlways   = 'info'; Verbose  = 'info'; Informational = 'info'
    Warning     = 'medium'; Error = 'high';  Critical      = 'critical'
}

# ── Config loading ────────────────────────────────────────
function Load-Config {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        Write-AgentLog ERROR "Config not found: $Path"
        exit 1
    }
    try {
        $raw = Get-Content $Path -Raw
        # Strip JS-style // comments (not standard JSON but convenient)
        $raw = $raw -replace '(?m)^\s*//.*$', ''
        return $raw | ConvertFrom-Json
    } catch {
        Write-AgentLog ERROR "Failed to parse config: $_"
        exit 1
    }
}

# ── Ensure agent ID is persisted ──────────────────────────
function Ensure-AgentId {
    param($Cfg, [string]$Path)
    if ([string]::IsNullOrEmpty($Cfg.agent.id)) {
        $id   = [System.Guid]::NewGuid().ToString().Substring(0,8) + '-' + $env:COMPUTERNAME.ToLower()
        $name = if ([string]::IsNullOrEmpty($Cfg.agent.name)) { $env:COMPUTERNAME } else { $Cfg.agent.name }
        $Cfg.agent | Add-Member -NotePropertyName id   -NotePropertyValue $id   -Force
        $Cfg.agent | Add-Member -NotePropertyName name -NotePropertyValue $name -Force
        $Cfg | ConvertTo-Json -Depth 10 | Set-Content $Path -Encoding UTF8
        Write-AgentLog INFO "Generated agent ID: $id"
    }
    return $Cfg
}

# ── Event parser ──────────────────────────────────────────
function Parse-Event {
    param($Ev, [string]$Channel, [string]$Tag)

    $id     = [int]$Ev.Id
    $ts     = $Ev.TimeCreated.ToUniversalTime().ToString("o")
    $msg    = $Ev.Message
    if (-not $msg) { $msg = "Event $id from $Channel" }
    # Truncate very long messages
    if ($msg.Length -gt 2000) { $msg = $msg.Substring(0, 2000) + "..." }

    $mapped = $EventTypeMap[$id]
    $evType = if ($mapped) { $mapped.Type } else { "Windows Event $id" }
    $sev    = if ($mapped) { $mapped.Sev  } else {
        $LevelSevMap[$Ev.LevelDisplayName] ?? 'info'
    }

    $event = [ordered]@{
        timestamp   = $ts
        event_id    = $id
        event_type  = $evType
        severity    = $sev
        message     = ($msg -replace "`r`n", " " -replace "`n", " ")
        host        = $env:COMPUTERNAME
        log_source  = $Channel
        raw_log     = "EventID=$id Channel=$Channel Level=$($Ev.LevelDisplayName)"
    }

    # Extract structured properties
    try {
        $props = $Ev.Properties
        switch ($id) {
            # Logon events
            { $_ -in 4624,4625,4634,4647,4648 } {
                if ($props.Count -ge 5) {
                    $event['user']      = [string]$props[5].Value
                    $event['domain']    = [string]$props[6].Value
                    $event['source_ip'] = [string]$props[18].Value -replace '::ffff:', ''
                    $event['logon_type']= if ($props.Count -gt 8) { [string]$props[8].Value } else { '' }
                }
            }
            # Account management
            { $_ -in 4720,4722,4724,4725,4726,4728,4729,4732,4756 } {
                if ($props.Count -ge 2) {
                    $event['target_user'] = [string]$props[0].Value
                    $event['user']        = [string]$props[4].Value
                }
            }
            # Process creation
            4688 {
                if ($props.Count -ge 6) {
                    $event['user']    = [string]$props[1].Value
                    $event['process'] = [string]$props[5].Value
                    $event['parent']  = [string]$props[13].Value
                    $cmdline = [string]$props[8].Value
                    if ($cmdline.Length -gt 0) { $event['message'] = $cmdline.Substring(0, [Math]::Min($cmdline.Length, 500)) }
                }
            }
            # New service
            7045 {
                if ($props.Count -ge 1) {
                    $event['process'] = [string]$props[0].Value
                    $event['message'] = "New service: $([string]$props[0].Value) ($([string]$props[1].Value))"
                }
            }
            # Firewall
            5156, 5157 {
                if ($props.Count -ge 7) {
                    $event['process']    = [string]$props[1].Value
                    $event['source_ip']  = [string]$props[3].Value
                    $event['source_port']= [string]$props[4].Value
                    $event['dest_ip']    = [string]$props[5].Value
                    $event['dest_port']  = [string]$props[6].Value
                    $event['protocol']   = [string]$props[7].Value
                }
            }
            # Service installed (security audit version)
            4697 {
                if ($props.Count -ge 1) {
                    $event['process'] = [string]$props[0].Value
                    $event['message'] = "Service installed: $([string]$props[0].Value)"
                }
            }
            # WMI permanent subscription (high-risk persistence)
            5861 {
                $event['severity'] = 'critical'
                $event['message']  = "WMI Permanent Subscription created — potential persistence: $($msg.Substring(0,[Math]::Min($msg.Length,300)))"
                $event['tags']     = @('wmi', 'persistence', 'T1546.003')
            }
            # WMI filter subscription
            5859 {
                $event['severity'] = 'high'
                $event['tags']     = @('wmi', 'T1546.003')
            }
            # AppLocker block — extract blocked process from message
            8003, 8004, 8006, 8007 {
                $blockedPath = if ($msg -match '%OSDRIVE%\\[^\s]+|C:\\[^\s]+\.(?:exe|dll|ps1|vbs|js|bat)') { $Matches[0] } else { '' }
                if ($blockedPath) { $event['process'] = $blockedPath }
                $event['message'] = "AppLocker blocked: $blockedPath — $($msg.Substring(0,[Math]::Min($msg.Length,300)))"
            }
            # BITS suspicious download
            59, 60 {
                $url = if ($msg -match 'https?://\S+') { $Matches[0] } else { '' }
                if ($url) {
                    $event['message'] = "BITS transfer: $url"
                    # Flag external downloads as medium severity
                    if ($url -notmatch '\.microsoft\.com|\.windowsupdate\.com') { $event['severity'] = 'medium' }
                }
            }
            # PowerShell script block
            4104 {
                if ($props.Count -ge 2) {
                    $script = [string]$props[2].Value
                    $event['message'] = "PS: $($script.Substring(0, [Math]::Min($script.Length, 500)))"
                    # Flag suspicious patterns
                    if ($script -match 'invoke-expression|iex\b|downloadstring|encodedcommand|hidden|bypass|mimikatz|sekurlsa') {
                        $event['severity'] = 'critical'
                        $event['tags']     = @('suspicious_powershell', 'T1059.001')
                    }
                }
            }
        }
    } catch {}

    # MITRE tagging
    $mitre = $MitreMap[$id]
    if ($mitre) {
        if (-not $event['tags']) { $event['tags'] = @() }
        $event['tags'] += $mitre
    }
    if ($Tag) {
        if (-not $event['tags']) { $event['tags'] = @() }
        $event['tags'] += $Tag
    }

    return $event
}

# ── HTTP sender ───────────────────────────────────────────
class Sender {
    [string]$Url
    [string]$ApiKey
    [string]$AgentId
    [int]$Timeout
    [int]$ConsecutiveErrors

    Sender([object]$Cfg) {
        $this.Url    = $Cfg.server.url.TrimEnd('/')
        $this.ApiKey = $Cfg.server.api_key
        $this.AgentId= $Cfg.agent.id
        $this.Timeout= $Cfg.server.timeout
        $this.ConsecutiveErrors = 0
    }

    [hashtable] Headers() {
        return @{
            'Content-Type' = 'application/json'
            'X-API-Key'    = $this.ApiKey
            'X-Agent-ID'   = $this.AgentId
        }
    }

    [bool] Register([object]$Info) {
        try {
            $body = $Info | ConvertTo-Json -Depth 5
            $resp = Invoke-RestMethod -Uri "$($this.Url)/api/register" `
                -Method Post -Body $body -Headers $this.Headers() `
                -TimeoutSec $this.Timeout -ErrorAction Stop
            Write-AgentLog OK "Registered with SIEM: $($resp | ConvertTo-Json -Compress)"
            return $true
        } catch {
            Write-AgentLog ERROR "Registration failed: $_"
            return $false
        }
    }

    [bool] SendBatch([array]$Events, [float]$Eps) {
        if ($Events.Count -eq 0) { return $true }
        try {
            $payload = @{ logs = $Events; eps = [Math]::Round($Eps, 1) } | ConvertTo-Json -Depth 10 -Compress
            Invoke-RestMethod -Uri "$($this.Url)/api/logs" `
                -Method Post -Body $payload -Headers $this.Headers() `
                -TimeoutSec $this.Timeout -ErrorAction Stop | Out-Null
            $this.ConsecutiveErrors = 0
            return $true
        } catch {
            $this.ConsecutiveErrors++
            if ($this.ConsecutiveErrors -le 3 -or ($this.ConsecutiveErrors % 10 -eq 0)) {
                Write-AgentLog ERROR "Send failed ($($this.ConsecutiveErrors)x): $_"
            }
            return $false
        }
    }

    [void] Heartbeat([float]$Eps) {
        try {
            $body = @{ eps = [Math]::Round($Eps, 1) } | ConvertTo-Json -Compress
            Invoke-RestMethod -Uri "$($this.Url)/api/heartbeat" `
                -Method Post -Body $body -Headers $this.Headers() `
                -TimeoutSec 5 | Out-Null
        } catch {}
    }
}

# ── Channel reader with bookmark ─────────────────────────
class ChannelReader {
    [string]$Channel
    [int[]]$EventIds
    [string]$MinLevel
    [string]$Tag
    [datetime]$LastRead

    ChannelReader([object]$SrcCfg) {
        $this.Channel   = $SrcCfg.channel
        $this.EventIds  = if ($SrcCfg.event_ids) { [int[]]$SrcCfg.event_ids } else { @() }
        $this.MinLevel  = if ($SrcCfg.PSObject.Properties['min_level']) { $SrcCfg.min_level } else { '' }
        $this.Tag       = if ($SrcCfg.PSObject.Properties['tag']) { $SrcCfg.tag } else { '' }
        # Start from 60s ago on first run to catch very recent events
        $this.LastRead  = (Get-Date).AddSeconds(-60)
    }

    [bool] ChannelExists() {
        try {
            Get-WinEvent -ListLog $this.Channel -ErrorAction Stop | Out-Null
            return $true
        } catch { return $false }
    }

    [System.Collections.Generic.List[object]] ReadNew() {
        $results = [System.Collections.Generic.List[object]]::new()
        try {
            $query = "*[System[TimeCreated[@SystemTime>'$($this.LastRead.ToUniversalTime().ToString("o"))']]]"

            if ($this.EventIds.Count -gt 0) {
                $idFilter = ($this.EventIds | ForEach-Object { "(EventID=$_)" }) -join ' or '
                $query    = "*[System[($idFilter) and TimeCreated[@SystemTime>'$($this.LastRead.ToUniversalTime().ToString("o"))']]]"
            }

            $evs = Get-WinEvent -LogName $this.Channel -FilterXPath $query -ErrorAction SilentlyContinue
            if ($evs) {
                # Newest first from Get-WinEvent — process oldest first
                [array]::Reverse($evs)
                foreach ($ev in $evs) {
                    $parsed = Parse-Event $ev $this.Channel $this.Tag
                    $results.Add($parsed)
                }
                $this.LastRead = $evs[-1].TimeCreated
            }
        } catch {
            if ($_ -notmatch 'No events') {
                Write-AgentLog WARN "Read error on $($this.Channel): $_"
            }
        }
        return $results
    }
}

# ── Main agent loop ───────────────────────────────────────
function Start-Agent {
    param($Cfg)

    Write-AgentLog INFO "FortiSIEM Windows Agent v$Version"
    Write-AgentLog INFO "  Agent ID : $($Cfg.agent.id)"
    Write-AgentLog INFO "  Server   : $($Cfg.server.url)"
    Write-AgentLog INFO "  Hostname : $env:COMPUTERNAME"

    $sender  = [Sender]::new($Cfg)
    $readers = [System.Collections.Generic.List[ChannelReader]]::new()

    # Register
    $regInfo = @{
        id          = $Cfg.agent.id
        name        = if ($Cfg.agent.name) { $Cfg.agent.name } else { $env:COMPUTERNAME }
        hostname    = $env:COMPUTERNAME
        ip          = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                        Where-Object { $_.IPAddress -notmatch '^(127|169)' } |
                        Select-Object -First 1).IPAddress
        os          = 'windows'
        os_version  = [System.Environment]::OSVersion.VersionString
        org         = $Cfg.agent.org
        version     = $Version
        log_sources = @($Cfg.event_logs | Where-Object { $_.enabled } | ForEach-Object { $_.id })
    }

    for ($i = 0; $i -lt 10; $i++) {
        if ($sender.Register($regInfo)) { break }
        Write-AgentLog WARN "Registration attempt $($i+1)/10 failed. Retrying in 10s..."
        Start-Sleep 10
    }

    # Init channel readers
    foreach ($src in $Cfg.event_logs) {
        if (-not $src.enabled) { continue }
        $reader = [ChannelReader]::new($src)
        if ($reader.ChannelExists()) {
            $readers.Add($reader)
            Write-AgentLog INFO "  Channel: $($src.channel) ($(if($src.event_ids.Count -gt 0){"$($src.event_ids.Count) event IDs"}else{'all events'}))"
        } else {
            Write-AgentLog WARN "  Channel not found: $($src.channel) — skipping"
        }
    }

    $interval  = [int]$Cfg.agent.interval
    $batchSize = [int]$Cfg.agent.batch_size
    $hbInt     = [int]$Cfg.agent.heartbeat_interval
    $queue     = [System.Collections.Generic.Queue[object]]::new()
    $lastHb    = Get-Date
    $totalSent = 0
    $winEvts   = 0
    $winStart  = Get-Date

    Write-AgentLog INFO "Polling every ${interval}s, batch size $batchSize"
    Write-AgentLog INFO "─── Agent running. Press Ctrl+C to stop. ───"

    while ($true) {
        # Poll channels
        foreach ($reader in $readers) {
            $new = $reader.ReadNew()
            foreach ($ev in $new) {
                $queue.Enqueue($ev)
                $winEvts++
            }
        }

        # Flush batch
        if ($queue.Count -gt 0) {
            $batch = [System.Collections.Generic.List[object]]::new()
            while ($queue.Count -gt 0 -and $batch.Count -lt $batchSize) {
                $batch.Add($queue.Dequeue())
            }
            $elapsed = ((Get-Date) - $winStart).TotalSeconds
            $eps = if ($elapsed -gt 0) { $winEvts / $elapsed } else { 0 }

            if ($sender.SendBatch($batch.ToArray(), $eps)) {
                $totalSent += $batch.Count
                Write-AgentLog INFO "Sent $($batch.Count) events | queued=$($queue.Count) | total=$totalSent | eps=$([Math]::Round($eps,1))"
            }
            if ($elapsed -gt 30) { $winEvts = 0; $winStart = Get-Date }
        }

        # Heartbeat
        if (((Get-Date) - $lastHb).TotalSeconds -ge $hbInt) {
            $elapsed = ((Get-Date) - $winStart).TotalSeconds
            $eps = if ($elapsed -gt 0) { $winEvts / $elapsed } else { 0 }
            $sender.Heartbeat($eps)
            $lastHb = Get-Date
        }

        Start-Sleep $interval
    }
}

# ── Entry point ───────────────────────────────────────────
$cfg = Load-Config $Config
$cfg = Ensure-AgentId $cfg $Config

if ($Test) {
    Write-AgentLog INFO "Test mode — reading 10 recent events per channel"
    foreach ($src in $cfg.event_logs) {
        if (-not $src.enabled) { continue }
        Write-Host "`n── Channel: $($src.channel) ──" -ForegroundColor Cyan
        try {
            $evs = Get-WinEvent -LogName $src.channel -MaxEvents 10 -ErrorAction SilentlyContinue
            foreach ($ev in $evs) {
                $parsed = Parse-Event $ev $src.channel ($src.tag ?? '')
                $parsed | ConvertTo-Json -Depth 5 | Write-Host
            }
        } catch { Write-AgentLog WARN "Cannot read $($src.channel): $_" }
    }
    exit 0
}

try {
    Start-Agent $cfg
} catch [System.Management.Automation.PipelineStoppedException] {
    Write-AgentLog INFO "Agent stopped by user"
} catch {
    Write-AgentLog ERROR "Fatal error: $_"
    exit 1
}
