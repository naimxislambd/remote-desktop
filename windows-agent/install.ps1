# MyControl — Section 19: Desktop Power Management
# install.ps1 — Windows agent installer
#
# What it does:
#   1. Checks Python 3.10+ is installed.
#   2. Creates the data directory %APPDATA%\MyControl
#      (paired_devices.json, audit.log, cert.pem/key.pem, pairing_code.json).
#   3. Registers the agent to run at startup (HKCU Run key, current user):
#        MyControlAgent -> pythonw.exe "<path>\agent.py" --execute
#      No admin rights are needed for the Run key, the data dir, or for
#      shutdown/restart/sleep/hibernate/lock as the local user.
#   4. Prints the WoL setup checklist.
#
# Run from PowerShell in this folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
# To remove the startup entry later:
#   Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'MyControlAgent'

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentPath = Join-Path $ScriptDir 'agent.py'
$DataDir   = Join-Path $env:APPDATA 'MyControl'

Write-Host '== MyControl Windows agent — install ==' -ForegroundColor Cyan

# 1. Python check ----------------------------------------------------------
try {
    $py = Get-Command python -ErrorAction Stop
    $ver = & python --version 2>&1
    Write-Host "Found Python: $ver ($($py.Source))"
} catch {
    Write-Host 'ERROR: Python 3.10+ is required but `python` was not found.' -ForegroundColor Red
    Write-Host 'Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then re-run this script.'
    exit 1
}
$verNum = ($ver -replace 'Python ','').Split('.')[0..1] -join '.'
if ([version]$verNum -lt [version]'3.10') {
    Write-Host "ERROR: Python $verNum found; 3.10 or newer is required." -ForegroundColor Red
    exit 1
}

# 2. Data directory ---------------------------------------------------------
if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir | Out-Null
}
Write-Host "Data directory: $DataDir"

# 3. Run-at-startup (HKCU Run key, current user only) -----------------------
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$pythonw = Join-Path (Split-Path -Parent (Get-Command python).Source) 'pythonw.exe'
if (-not (Test-Path $pythonw)) { $pythonw = (Get-Command python).Source }
$Value = "`"$pythonw`" `"$AgentPath`" --execute"
Set-ItemProperty -Path $RunKey -Name 'MyControlAgent' -Value $Value
Write-Host "Startup entry registered: MyControlAgent"
Write-Host "  -> $Value"

# 4. First-run certificate / sanity check ------------------------------------
Write-Host ''
Write-Host 'Generating the self-signed TLS certificate (first run)…'
& python $AgentPath --dry-run --help | Out-Null
Start-Process -FilePath 'python' -ArgumentList "`"$AgentPath`" --dry-run" -WindowStyle Hidden
Start-Sleep -Seconds 3
Get-Process python -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.StartTime -gt (Get-Date).AddSeconds(-10) } |
    Stop-Process -Force -ErrorAction SilentlyContinue
if (Test-Path (Join-Path $DataDir 'cert.pem')) {
    Write-Host 'TLS certificate ready: cert.pem'
} else {
    Write-Host 'NOTE: no certificate was generated (openssl may be missing).' -ForegroundColor Yellow
    Write-Host 'The agent will fall back to plain HTTP on the LAN with a warning.'
    Write-Host 'Install OpenSSL or generate cert.pem/key.pem manually, then restart the agent.'
}

# 5. Checklist ---------------------------------------------------------------
Write-Host ''
Write-Host '== Wake-on-LAN setup checklist (do these once) ==' -ForegroundColor Cyan
Write-Host ' [ ] BIOS/UEFI: enable Wake-on-LAN ("Power On by PCI-E", "Resume by LAN")'
Write-Host ' [ ] Device Manager > Ethernet adapter > Power Management:'
Write-Host '       tick "Allow this device to wake the computer" + "Only allow a magic packet"'
Write-Host ' [ ] Same adapter > Advanced: "Wake on Magic Packet" = Enabled'
Write-Host ' [ ] Power Options > "Choose what the power buttons do": turn OFF "Turn on fast startup"'
Write-Host ' [ ] Use wired Ethernet (WoL over Wi-Fi is unreliable)'
Write-Host ' [ ] Keep the PC plugged in (NIC needs standby power)'
Write-Host ' [ ] Away from home: use the WoL gateway or a VPN (WireGuard/Tailscale).'
Write-Host '       NEVER forward UDP 9 or TCP 18741 to the internet.'
Write-Host ''
Write-Host 'Start the agent now:  python agent.py --execute'
Write-Host 'Open the GUI:         python windows_app.py'
Write-Host 'Test safely first:    python agent.py --dry-run'
Write-Host 'Done.'
