#Requires -RunAsAdministrator
#Requires -Version 5.1
<#
.SYNOPSIS
    FortiSIEM Pro — Windows Agent Installer
.DESCRIPTION
    Installs the FortiSIEM agent as a Windows Scheduled Task or Service.
    Run as Administrator in PowerShell.
.PARAMETER ServerUrl
    URL of the FortiSIEM collector server (e.g. http://192.168.1.100:8765)
.PARAMETER ApiKey
    API key configured on the server (default: fortisiem-changeme)
.PARAMETER InstallDir
    Installation directory (default: C:\FortiSIEM)
.PARAMETER Mode
    Installation mode: Task or Service (default: Task)
.PARAMETER Uninstall
    Remove the agent and all its components
.EXAMPLE
    .\install.ps1 -ServerUrl http://192.168.1.100:8765 -ApiKey my-secret-key
    .\install.ps1 -Uninstall
#>
param(
    [string]$ServerUrl  = "",
    [string]$ApiKey     = "fortisiem-changeme",
    [string]$InstallDir = "C:\FortiSIEM",
    [ValidateSet('Task','Service')]
    [string]$Mode       = "Task",
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$Version    = '1.0.0'
$TaskName   = 'FortiSIEM-Agent'
$ServiceName= 'FortiSIEMAgent'
$ScriptDir  = Split-Path $MyInvocation.MyCommand.Path -Parent

function Write-Banner {
    Clear-Host
    Write-Host @"
  ___          _   _ ____ ___ _____ __  __
 |  _|___  ___| |_(_) ___|_ _| ____|  \/  |
 | |/ _ \/ _ \ __| \___ \| ||  _| | |\/| |
 | | (_) |  __/ |_| |___) | || |___| |  | |
 |_|\___/ \___|\__|_|____/___|_____|_|  |_|
      Windows Agent Installer v$Version
"@ -ForegroundColor Cyan
    Write-Host ""
}

function Write-Step { param([string]$Msg) Write-Host "  [ ] $Msg" -ForegroundColor Yellow }
function Write-OK   { param([string]$Msg) Write-Host "  [+] $Msg" -ForegroundColor Green }
function Write-Fail { param([string]$Msg) Write-Host "  [!] $Msg" -ForegroundColor Red }
function Write-Info { param([string]$Msg) Write-Host "      $Msg" -ForegroundColor Gray }

# ── Uninstall ─────────────────────────────────────────────
if ($Uninstall) {
    Write-Banner
    Write-Host "Uninstalling FortiSIEM Agent..." -ForegroundColor Yellow

    # Remove scheduled task
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-OK "Scheduled task removed"
    }

    # Remove service (NSSM)
    $nssm = "$InstallDir\nssm.exe"
    if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -and (Test-Path $nssm)) {
        & $nssm stop $ServiceName | Out-Null
        & $nssm remove $ServiceName confirm | Out-Null
        Write-OK "Service removed"
    }

    # Remove files
    if (Test-Path $InstallDir) {
        Remove-Item $InstallDir -Recurse -Force
        Write-OK "Install directory removed: $InstallDir"
    }

    Write-Host "`nUninstall complete." -ForegroundColor Green
    exit 0
}

Write-Banner

# ── Prompt for server URL ─────────────────────────────────
if ([string]::IsNullOrEmpty($ServerUrl)) {
    $ServerUrl = Read-Host "FortiSIEM Server URL (e.g. http://192.168.1.100:8765)"
}
if ([string]::IsNullOrEmpty($ServerUrl)) {
    Write-Fail "Server URL is required"
    exit 1
}
if ($ApiKey -eq "fortisiem-changeme") {
    $input = Read-Host "API Key [fortisiem-changeme]"
    if (-not [string]::IsNullOrEmpty($input)) { $ApiKey = $input }
}

# ── Create install directory ──────────────────────────────
Write-Step "Creating install directory: $InstallDir"
New-Item -ItemType Directory -Path $InstallDir      -Force | Out-Null
New-Item -ItemType Directory -Path "$InstallDir\data" -Force | Out-Null
Write-OK "Directory ready"

# ── Copy agent files ──────────────────────────────────────
Write-Step "Copying agent files..."
Copy-Item "$ScriptDir\fortisiem-agent.ps1" "$InstallDir\fortisiem-agent.ps1" -Force
Write-OK "Agent script copied"

# ── Generate config ───────────────────────────────────────
Write-Step "Writing configuration..."
$agentId = [System.Guid]::NewGuid().ToString().Substring(0,8) + '-' + $env:COMPUTERNAME.ToLower()
$hostname = $env:COMPUTERNAME

# Detect running services to enable relevant channels
$defenderRunning = (Get-Service 'WinDefend' -ErrorAction SilentlyContinue)?.Status -eq 'Running'
$sysmonRunning   = (Get-Service 'Sysmon*' -ErrorAction SilentlyContinue)?.Status -eq 'Running'

$config = @{
    server = @{
        url     = $ServerUrl
        api_key = $ApiKey
        tls     = $false
        timeout = 10
    }
    agent = @{
        id                  = $agentId
        name                = $hostname
        org                 = "Default"
        interval            = 5
        batch_size          = 200
        heartbeat_interval  = 30
    }
    event_logs = @(
        @{ id="security";    enabled=$true; channel="Security";
           event_ids=@(4624,4625,4634,4648,4720,4722,4724,4725,4726,4728,4729,4688,4689,4698,4699,4700,4719,1102,4768,4769,4771,4776,4946,4947,4948,5156,5157,7045); tag="security" }
        @{ id="system";      enabled=$true; channel="System";
           event_ids=@(7036,7045,1074,6005,6006,6008); tag="system" }
        @{ id="application"; enabled=$true; channel="Application"; event_ids=@(); min_level="Warning"; tag="application" }
        @{ id="powershell";  enabled=$true; channel="Microsoft-Windows-PowerShell/Operational";
           event_ids=@(4103,4104,4105,4106); tag="powershell" }
        @{ id="defender";    enabled=[bool]$defenderRunning; channel="Microsoft-Windows-Windows Defender/Operational";
           event_ids=@(1006,1007,1116,1117,5001,5010); tag="antivirus" }
        @{ id="sysmon";      enabled=[bool]$sysmonRunning; channel="Microsoft-Windows-Sysmon/Operational";
           event_ids=@(); tag="sysmon" }
        @{ id="wmi";         enabled=$false; channel="Microsoft-Windows-WMI-Activity/Operational";
           event_ids=@(5857,5858,5859,5860,5861); tag="wmi" }
    )
    filters = @{
        min_severity     = "info"
        exclude_patterns = @()
        include_patterns = @()
    }
}

$config | ConvertTo-Json -Depth 10 | Set-Content "$InstallDir\config.json" -Encoding UTF8
Write-OK "Config written: $InstallDir\config.json"

# ── Set execution policy for script ───────────────────────
Write-Step "Configuring PowerShell execution policy..."
try {
    Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force
    Write-OK "ExecutionPolicy set to RemoteSigned"
} catch {
    Write-Info "Could not set execution policy: $_ (may already be set)"
}

# ── Install as Scheduled Task or Service ─────────────────
if ($Mode -eq 'Task') {
    Write-Step "Installing as Scheduled Task..."

    # Remove existing task if present
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

    $action  = New-ScheduledTaskAction `
        -Execute 'powershell.exe' `
        -Argument "-NonInteractive -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\fortisiem-agent.ps1`" -Config `"$InstallDir\config.json`""

    $trigger = New-ScheduledTaskTrigger -AtStartup

    $settings = New-ScheduledTaskSettingsSet `
        -ExecutionTimeLimit ([System.TimeSpan]::Zero) `
        -RestartCount 5 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew `
        -StartWhenAvailable

    $principal = New-ScheduledTaskPrincipal `
        -UserId "SYSTEM" `
        -LogonType ServiceAccount `
        -RunLevel Highest

    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action   $action `
        -Trigger  $trigger `
        -Settings $settings `
        -Principal $principal `
        -Description "FortiSIEM Log Collection Agent v$Version" `
        -Force | Out-Null

    # Start immediately
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep 3

    $state = (Get-ScheduledTask -TaskName $TaskName).State
    if ($state -eq 'Running') {
        Write-OK "Scheduled Task '$TaskName' is running"
    } else {
        Write-Fail "Task state: $state (check Task Scheduler for details)"
    }

} else {
    # Service mode via NSSM
    Write-Step "Installing as Windows Service (NSSM)..."
    $nssmUrl = "https://nssm.cc/release/nssm-2.24.zip"
    Write-Info "Note: NSSM is required for service mode."
    Write-Info "Download from: $nssmUrl"
    Write-Info "Place nssm.exe in $InstallDir\ and re-run with -Mode Service"

    $nssm = "$InstallDir\nssm.exe"
    if (-not (Test-Path $nssm)) {
        Write-Fail "nssm.exe not found at $nssm"
        Write-Info "Falling back to Scheduled Task mode..."
        $Mode = 'Task'
    } else {
        & $nssm install $ServiceName powershell.exe
        & $nssm set $ServiceName AppParameters "-NonInteractive -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\fortisiem-agent.ps1`" -Config `"$InstallDir\config.json`""
        & $nssm set $ServiceName DisplayName "FortiSIEM Log Collection Agent"
        & $nssm set $ServiceName Description "Collects Windows event logs and ships to FortiSIEM"
        & $nssm set $ServiceName Start SERVICE_AUTO_START
        & $nssm set $ServiceName ObjectName LocalSystem
        Start-Service $ServiceName
        Write-OK "Service '$ServiceName' installed and started"
    }
}

# ── Firewall rule (outbound to SIEM) ─────────────────────
Write-Step "Adding firewall rule for SIEM outbound..."
try {
    $port = ([System.Uri]$ServerUrl).Port
    New-NetFirewallRule -DisplayName "FortiSIEM Agent Outbound" `
        -Direction Outbound -Protocol TCP -RemotePort $port `
        -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null
    Write-OK "Firewall rule added (port $port outbound)"
} catch {
    Write-Info "Firewall rule skipped: $_"
}

# ── Quick verification ────────────────────────────────────
Write-Host ""
Write-Step "Running parser self-test..."
try {
    & powershell.exe -NonInteractive -NoProfile -ExecutionPolicy Bypass `
        -File "$InstallDir\fortisiem-agent.ps1" -Config "$InstallDir\config.json" -Test 2>&1 |
        Select-Object -First 40 | ForEach-Object { Write-Info $_ }
} catch {
    Write-Info "Self-test skipped: $_"
}

# ── Summary ───────────────────────────────────────────────
Write-Host ""
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Green
Write-Host "  FortiSIEM Agent Installation Complete" -ForegroundColor Green
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━" -ForegroundColor Green
Write-Host ""
Write-Host "  Server:    $ServerUrl"         -ForegroundColor White
Write-Host "  Agent ID:  $agentId"            -ForegroundColor White
Write-Host "  Hostname:  $hostname"            -ForegroundColor White
Write-Host "  Install:   $InstallDir"          -ForegroundColor White
Write-Host "  Mode:      $Mode"                -ForegroundColor White
Write-Host ""
Write-Host "Useful commands:" -ForegroundColor Yellow
if ($Mode -eq 'Task') {
    Write-Host "  Check status:   Get-ScheduledTask -TaskName '$TaskName'"
    Write-Host "  Stop agent:     Stop-ScheduledTask -TaskName '$TaskName'"
    Write-Host "  Start agent:    Start-ScheduledTask -TaskName '$TaskName'"
    Write-Host "  View logs:      Get-EventLog -LogName Application -Source FortiSIEM -Newest 50"
} else {
    Write-Host "  Check status:   Get-Service $ServiceName"
    Write-Host "  Stop agent:     Stop-Service $ServiceName"
    Write-Host "  Start agent:    Start-Service $ServiceName"
}
Write-Host "  Edit config:    notepad $InstallDir\config.json"
Write-Host "  Uninstall:      .\install.ps1 -Uninstall"
Write-Host ""
Write-Host "  Dashboard → Admin → Collectors to see this agent" -ForegroundColor Cyan
Write-Host ""
