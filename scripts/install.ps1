<#
.SYNOPSIS
    StealthOS Relay Server installer for Windows.

.DESCRIPTION
    Downloads, verifies, and installs the StealthOS Relay Server as a Windows
    Service. Pre-built binaries are fetched from GitHub Releases with SHA256
    checksum verification.

.PARAMETER Version
    Specific version to install (e.g., "v0.1.0"). Defaults to "latest".

.PARAMETER Uninstall
    Remove StealthRelay completely.

.PARAMETER Update
    Update the binary while preserving keys and configuration.

.PARAMETER NoService
    Don't register a Windows Service.

.PARAMETER NoBrowser
    Don't auto-open the browser after installation.

.PARAMETER SetupLan
    Serve the claim page to your local network (0.0.0.0:9092) instead of
    127.0.0.1 only. Trusted networks only: whoever reaches the page and
    obtains the setup token can claim this server.

.PARAMETER SetupBind
    Bind the claim page to a specific address (default "127.0.0.1:9092").

.PARAMETER NoTunnel
    Turn the relay tunnel exit off (on by default).

.EXAMPLE
    # Install latest version
    .\install.ps1

    # Install specific version
    .\install.ps1 -Version v0.1.0

    # Update to latest
    .\install.ps1 -Update

    # Uninstall
    .\install.ps1 -Uninstall
#>

param(
    [string]$Version = "latest",
    [switch]$Uninstall,
    [switch]$Update,
    [switch]$NoService,
    [switch]$NoBrowser,
    [switch]$SetupLan,
    [string]$SetupBind = "",
    [switch]$NoTunnel
)

$ErrorActionPreference = "Stop"

# ── Constants ─────────────────────────────────────────────────────────────────

$Repo = "Olib-AI/StealthRelay"
$ServiceName = "StealthRelay"
$ServiceDisplayName = "StealthOS Relay Server"
$InstallDir = Join-Path $env:ProgramFiles "StealthRelay"
$DataDir = Join-Path $env:ProgramData "StealthRelay"
$KeyDir = Join-Path $DataDir "keys"
$ConfigPath = Join-Path $DataDir "config.toml"
$BinaryPath = Join-Path $InstallDir "stealth-relay.exe"
$LogPath = Join-Path $DataDir "stealth-relay.log"

# ── Helpers ───────────────────────────────────────────────────────────────────

function Write-Info    { param($Msg) Write-Host "[info]  $Msg" -ForegroundColor Cyan }
function Write-Success { param($Msg) Write-Host "[ok]    $Msg" -ForegroundColor Green }
function Write-Warn    { param($Msg) Write-Host "[warn]  $Msg" -ForegroundColor Yellow }
function Write-Fatal   { param($Msg) Write-Host "[error] $Msg" -ForegroundColor Red; exit 1 }

function Test-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ── Platform detection ────────────────────────────────────────────────────────

function Get-Architecture {
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        return "arm64"
    }
    return "amd64"
}

# ── Version resolution ────────────────────────────────────────────────────────

function Resolve-Version {
    if ($Version -eq "latest") {
        Write-Info "Fetching latest release version..."
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
            $script:Version = $release.tag_name
        }
        catch {
            Write-Fatal "Failed to fetch latest version: $_"
        }
    }
    # Release tags are vX.Y.Z; accept 0.5.5 as well as v0.5.5.
    if (-not $Version.StartsWith("v")) { $script:Version = "v$Version" }
    Write-Success "Version: $Version"
}

# ── Download and verify ──────────────────────────────────────────────────────

function Download-Binary {
    $arch = Get-Architecture
    $artifact = "stealth-relay-windows-${arch}.exe"
    $baseUrl = "https://github.com/$Repo/releases/download/$Version"
    $tmpDir = Join-Path $env:TEMP "stealth-relay-install"

    if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

    Write-Info "Downloading $artifact..."
    try {
        Invoke-WebRequest -Uri "$baseUrl/$artifact" -OutFile (Join-Path $tmpDir $artifact)
    }
    catch {
        Write-Fatal "Failed to download binary. Check that version $Version exists."
    }

    Write-Info "Downloading checksums..."
    try {
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile (Join-Path $tmpDir "SHA256SUMS.txt")
    }
    catch {
        Write-Fatal "Failed to download checksums."
    }

    Write-Info "Verifying SHA256 checksum..."
    $checksumLine = Get-Content (Join-Path $tmpDir "SHA256SUMS.txt") | Where-Object { $_ -match $artifact }
    if (-not $checksumLine) {
        Write-Fatal "Binary $artifact not found in SHA256SUMS.txt"
    }
    $expected = ($checksumLine -split '\s+')[0]
    $actual = (Get-FileHash -Path (Join-Path $tmpDir $artifact) -Algorithm SHA256).Hash.ToLower()

    if ($expected -ne $actual) {
        Write-Fatal "Checksum mismatch!`n  Expected: $expected`n  Actual:   $actual"
    }
    Write-Success "Checksum verified"

    return Join-Path $tmpDir $artifact
}

# ── Install binary ────────────────────────────────────────────────────────────

# The release a binary comes from, as vX.Y.Z. Empty when it does not run.
function Get-BinaryVersion {
    param($Path)

    try { $output = & $Path version 2>$null } catch { return "" }
    if ("$output" -match '^\S+ (\S+)') { return "v" + $Matches[1] }
    return ""
}

function Install-Binary {
    param($SourcePath)

    Write-Info "Installing binary to $BinaryPath..."
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path $SourcePath -Destination $BinaryPath -Force
    Write-Success "Binary installed"
}

# ── Setup page bind selection ─────────────────────────────────────────────────
#
# The claim page hands out ownership of this server, so it is loopback-only
# unless someone says otherwise. A home machine behind a router and a cloud VM
# with a public IP look the same from in here, so ask and default to safe.

function Get-SetupBind {
    if ($SetupBind) { return $SetupBind }
    if ($SetupLan)  { return "0.0.0.0:9092" }

    # Non-interactive install (CI, provisioning): keep the safe default.
    if (-not [Environment]::UserInteractive) {
        Write-Info "Claim page will listen on 127.0.0.1:9092 (use -SetupLan to allow LAN access)"
        return "127.0.0.1:9092"
    }

    Write-Host ""
    Write-Host "  Where should the claim page listen?" -ForegroundColor White
    Write-Host "  It shows the code that claims this server. Anyone who can reach"
    Write-Host "  the page and obtain the setup token can take ownership."
    Write-Host ""
    Write-Host "    1) 127.0.0.1 only (default) - claim from this machine"
    Write-Host "    2) This whole network - claim from a laptop or phone on the LAN."
    Write-Host "       Trusted networks only, never a machine with a public IP."
    Write-Host ""
    $answer = Read-Host "  Choice [1]"
    if ($answer -eq "2") {
        Write-Warn "Claim page will listen on 0.0.0.0:9092 - make sure this network is trusted"
        return "0.0.0.0:9092"
    }
    Write-Info "Claim page will listen on 127.0.0.1:9092"
    return "127.0.0.1:9092"
}

# ── Create directories and config ─────────────────────────────────────────────

function Initialize-Config {
    Write-Info "Creating data directories..."
    New-Item -ItemType Directory -Path $KeyDir -Force | Out-Null

    # Restrict key directory ACL to Administrators and SYSTEM only
    $acl = Get-Acl $KeyDir
    $acl.SetAccessRuleProtection($true, $false)
    $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        "BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
    $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        "NT AUTHORITY\SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
    $acl.AddAccessRule($adminRule)
    $acl.AddAccessRule($systemRule)
    Set-Acl $KeyDir $acl

    if (Test-Path $ConfigPath) {
        Write-Info "Config already exists at $ConfigPath, keeping it"
        return
    }

    # Only asked on a fresh install; an update keeps the existing config.
    $EffectiveSetupBind = Get-SetupBind

    Write-Info "Generating config at $ConfigPath..."
    $configContent = @"
# StealthOS Relay Server - Configuration
# Generated by installer on $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")

[server]
ws_bind = "0.0.0.0:9090"
# Health and metrics describe this server, so they stay on loopback.
metrics_bind = "127.0.0.1:9091"
# The setup/claim page has its own listener. Whoever reaches it and obtains
# the setup token can claim this server, so it is protected by a 256-bit
# token, locks out repeated bad tokens, and stops serving the claim code an
# hour after startup.
setup_bind = "$EffectiveSetupBind"
setup_window_secs = 3600
max_connections = 500
max_message_size = 2097152
idle_timeout = 600
handshake_timeout = 10

[pool]
max_pools = 100
max_pool_size = 16
pool_idle_timeout = 300

[crypto]
key_dir = "$($KeyDir -replace '\\', '\\')"
auto_generate_keys = true

[logging]
level = "info"
format = "pretty"

[rate_limit]
connections_per_minute = 30
messages_per_second = 500
max_failed_auth = 5
block_duration_secs = 600

# Relay tunnel exit ("VPN-like"): the claimed host, and members the host allows
# in the app, can route traffic through this server. Never to private networks,
# loopback or mail ports (see the README). -NoTunnel at install turns it off.
[tunnel]
enabled = $(if ($NoTunnel) { "false" } else { "true" })
"@

    Set-Content -Path $ConfigPath -Value $configContent -Encoding UTF8
    Write-Success "Config generated"
}

# ── Windows Service (via WinSW wrapper) ───────────────────────────────────────

$WinSWUrl = "https://github.com/winsw/winsw/releases/download/v3.0.0-alpha.11/WinSW-net461.exe"
$WinSWHash = "91bce26b4fa3a7534e7967c1804d7417737b7169014435e5b3b31924bf19f3ee"
$WinSWPath = Join-Path $InstallDir "StealthRelay.exe"
$WinSWConfig = Join-Path $InstallDir "StealthRelay.xml"

# The wrapper runs with the service's rights, so only the build this script was tested with is used.
function Install-ServiceWrapper {
    Write-Info "Downloading service wrapper..."
    $download = "$WinSWPath.new"
    try {
        Invoke-WebRequest -Uri $WinSWUrl -OutFile $download
        $actual = (Get-FileHash -Path $download -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $WinSWHash) {
            Write-Fatal "Service wrapper checksum mismatch!`n  Expected: $WinSWHash`n  Actual:   $actual"
        }
        Move-Item -Path $download -Destination $WinSWPath -Force
    } finally {
        Remove-Item -Path $download -Force -ErrorAction SilentlyContinue
    }
}

function Register-RelayService {
    Write-Info "Registering Windows Service..."

    Install-ServiceWrapper

    # Create WinSW XML config
    $xml = @"
<service>
  <id>$ServiceName</id>
  <name>$ServiceDisplayName</name>
  <description>Zero-knowledge WebSocket relay for StealthOS</description>
  <executable>$BinaryPath</executable>
  <arguments>serve --config "$ConfigPath"</arguments>
  <log mode="roll-by-size">
    <sizeThreshold>10240</sizeThreshold>
    <keepFiles>3</keepFiles>
  </log>
  <logpath>$DataDir</logpath>
  <startmode>Automatic</startmode>
  <onfailure action="restart" delay="5 sec"/>
</service>
"@
    Set-Content -Path $WinSWConfig -Value $xml -Encoding UTF8

    # Uninstall existing service if present
    $existingService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($existingService) {
        Write-Info "Removing existing service..."
        & $WinSWPath stop 2>$null | Out-Null
        & $WinSWPath uninstall 2>$null | Out-Null
        Start-Sleep -Seconds 2
    }

    # Install the service
    & $WinSWPath install
    if ($LASTEXITCODE -ne 0) {
        Write-Fatal "Failed to install service"
    }

    Write-Success "Windows Service registered"
}

function Start-RelayService {
    Write-Info "Starting service..."
    & $WinSWPath start
    if ($LASTEXITCODE -ne 0) {
        Write-Fatal "Failed to start service"
    }
    Write-Success "Service started"
}

function Stop-RelayService {
    if (Test-Path $WinSWPath) {
        & $WinSWPath stop 2>$null | Out-Null
    }
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq "Running") {
        Stop-Service -Name $ServiceName -Force
    }
}

function Restart-RelayService {
    Write-Info "Restarting service..."
    Stop-RelayService
    & $WinSWPath start | Out-Null
    return $LASTEXITCODE -eq 0
}

# ── Wait for health ──────────────────────────────────────────────────────────

function Test-Health {
    try {
        $null = Invoke-WebRequest -Uri "http://127.0.0.1:9091/health" -UseBasicParsing -TimeoutSec 2
        return $true
    }
    catch { return $false }
}

function Wait-ForHealth {
    Write-Info "Waiting for server to start..."
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-Health) {
            Write-Success "Server is running"
            return $true
        }
        Start-Sleep -Seconds 1
    }
    Write-Warn "Server may not have started yet. Check Event Viewer for details."
    return $false
}

# ── Show setup URL ────────────────────────────────────────────────────────────

function Show-SetupUrl {
    # Extract setup URL from WinSW stderr log (the relay prints it there)
    $setupUrl = ""
    $errLog = Join-Path $DataDir "StealthRelay.err.log"
    if (Test-Path $errLog) {
        $match = Select-String -Path $errLog -Pattern "http://[^ ]*setup\?token=[a-f0-9]+" | Select-Object -Last 1
        if ($match) {
            $setupUrl = $match.Matches[0].Value
            # Replace 0.0.0.0 with 127.0.0.1 for Windows compatibility
            $setupUrl = $setupUrl -replace "0\.0\.0\.0", "127.0.0.1"
        }
    }

    Write-Host ""
    Write-Host "================================================================" -ForegroundColor White
    Write-Host "  StealthOS Relay is running!" -ForegroundColor White
    Write-Host ""

    if ($setupUrl) {
        Write-Host "  Open this URL to claim your server:" -ForegroundColor White
        Write-Host ""
        Write-Host "  $setupUrl" -ForegroundColor Green
    } else {
        Write-Host "  Check the log for the setup URL:" -ForegroundColor White
        Write-Host "  Get-Content `"$errLog`" | Select-String setup" -ForegroundColor Cyan
    }

    Write-Host ""
    Write-Host "  WebSocket relay:  ws://127.0.0.1:9090 (for your tunnel or reverse proxy)" -ForegroundColor White
    Write-Host "  In StealthOS:     enter your relay's domain, not an IP address. The app" -ForegroundColor White
    Write-Host "                    needs TLS in front of the relay, for example Cloudflare Tunnel" -ForegroundColor White
    Write-Host "  Health check:     http://127.0.0.1:9091/health" -ForegroundColor White
    Write-Host "  Setup page:       http://127.0.0.1:9092/setup (token required," -ForegroundColor White
    Write-Host "                    stops serving the claim code 1h after startup)" -ForegroundColor White
    Write-Host "  Claim code:       stealth-relay.exe claim-code" -ForegroundColor White
    Write-Host "================================================================" -ForegroundColor White
    Write-Host ""

    if (-not $NoBrowser -and $setupUrl) {
        Start-Process $setupUrl
    }
}

# ── Uninstall ─────────────────────────────────────────────────────────────────

function Do-Uninstall {
    Write-Host "StealthOS Relay - Uninstall" -ForegroundColor White
    Write-Host ""

    # Stop and remove service
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Info "Stopping and removing service..."
        if (Test-Path $WinSWPath) {
            & $WinSWPath stop 2>$null | Out-Null
            & $WinSWPath uninstall 2>$null | Out-Null
        } else {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            sc.exe delete $ServiceName 2>$null | Out-Null
        }
        Start-Sleep -Seconds 2
        Write-Success "Service removed"
    }

    # Remove binary
    if (Test-Path $InstallDir) {
        Write-Info "Removing installation directory..."
        Remove-Item -Recurse -Force $InstallDir
        Write-Success "Binary removed"
    }

    # Remove config (keep keys separate)
    if (Test-Path $ConfigPath) {
        Write-Info "Removing config..."
        Remove-Item -Force $ConfigPath
        Write-Success "Config removed"
    }

    # Ask about keys
    if (Test-Path $KeyDir) {
        Write-Host ""
        Write-Warn "Key directory found at $KeyDir"
        Write-Warn "This contains your server identity and claim binding."
        Write-Warn "If you delete it, you will need to re-claim the server."
        Write-Host ""
        $confirm = Read-Host "Delete key directory? [y/N]"
        if ($confirm -match "^[Yy]$") {
            Remove-Item -Recurse -Force $DataDir
            Write-Success "Data directory removed"
        }
        else {
            Write-Info "Key directory preserved at $KeyDir"
        }
    }

    Write-Host ""
    Write-Success "StealthOS Relay has been uninstalled."
}

# ── Update ────────────────────────────────────────────────────────────────────

# Installers up to 0.6.2 wrote a limit of 64 KiB, and the relay closes the
# connection of whoever sends a photo above it. Only that exact line is changed:
# any other value is the owner's.
function Update-MessageLimit {
    if (-not (Test-Path $ConfigPath)) { return }

    $untouched = '(?m)^max_message_size = 65536(?=\r?$)'
    $config = Get-Content -Path $ConfigPath -Raw -Encoding UTF8
    if ($config -notmatch $untouched) { return }

    $config = $config -replace $untouched, 'max_message_size = 2097152'
    Set-Content -Path $ConfigPath -Value $config -Encoding UTF8 -NoNewline
    Write-Success "Message limit in $ConfigPath raised from 64 KiB to 2 MiB, from the next start of the relay"
}

# The relay keeps running until the new version is in place, and gets its old
# version back when the new one does not come up. Windows lets a running program
# be renamed, not overwritten.
function Replace-Binary {
    param($SourcePath, $Installed)

    Write-Info "Installing binary to $BinaryPath..."
    Copy-Item -Path $SourcePath -Destination "$BinaryPath.new.exe" -Force
    if (-not (Get-BinaryVersion "$BinaryPath.new.exe")) {
        Remove-Item -Force "$BinaryPath.new.exe"
        Write-Fatal "$Version does not run on this machine. The relay was not touched."
    }
    Update-MessageLimit

    # An owner may have moved the health port, so silence only counts against
    # the new version if the old one answered.
    $answered = Test-Health

    Move-Item -Path $BinaryPath -Destination "$BinaryPath.old" -Force
    Move-Item -Path "$BinaryPath.new.exe" -Destination $BinaryPath
    if (-not (Test-Path $WinSWPath)) {
        Write-Info "No service found. Restart the relay to use the new version."
        return
    }

    if (-not (Restart-RelayService) -or ($answered -and -not (Wait-ForHealth))) {
        Write-Warn "$Version does not come up, going back to $Installed..."
        Stop-RelayService
        Move-Item -Path "$BinaryPath.old" -Destination $BinaryPath -Force
        $null = Restart-RelayService
        Write-Fatal "Update failed. The relay is back on $Installed."
    }
    Remove-Item -Force "$BinaryPath.old"
}

function Do-Update {
    Write-Host "StealthOS Relay - Update" -ForegroundColor White
    Write-Host ""

    if (-not (Test-Path $BinaryPath)) {
        Write-Fatal "StealthRelay is not installed at $BinaryPath. Run without -Update to install."
    }

    Resolve-Version

    # A restart ends every pool, so there has to be something new.
    $installed = Get-BinaryVersion $BinaryPath
    if ($installed -eq $Version) {
        Update-MessageLimit
        Write-Success "Already on $Version, the relay was not restarted"
        return
    }

    $downloadPath = Download-Binary
    Replace-Binary -SourcePath $downloadPath -Installed $installed

    Write-Host ""
    Write-Success "StealthOS Relay updated to $Version"
}

# ── Main install ──────────────────────────────────────────────────────────────

function Do-Install {
    Write-Host ""
    Write-Host "StealthOS Relay - Installer" -ForegroundColor White
    Write-Host "Zero-knowledge WebSocket relay for StealthOS" -ForegroundColor Gray
    Write-Host ""

    if (Test-Path $BinaryPath) {
        Write-Warn "StealthRelay is already installed at $BinaryPath"
        Write-Warn "Use -Update to update or -Uninstall to remove first."
        exit 1
    }

    Resolve-Version
    $downloadPath = Download-Binary
    Install-Binary -SourcePath $downloadPath
    Initialize-Config

    if (-not $NoService) {
        Register-RelayService
        Start-RelayService

        if (Wait-ForHealth) {
            Show-SetupUrl
        }
    }
    else {
        Write-Host ""
        Write-Success "Installation complete (no service created)."
        Write-Host ""
        Write-Host "  Start manually with:"
        Write-Host "  & `"$BinaryPath`" serve --config `"$ConfigPath`""
        Write-Host ""
    }
}

# ── Entry point ───────────────────────────────────────────────────────────────

# Check administrator
if (-not (Test-Administrator)) {
    Write-Fatal "This script must be run as Administrator. Right-click PowerShell and select 'Run as Administrator'."
}

if ($Uninstall) {
    Do-Uninstall
}
elseif ($Update) {
    Do-Update
}
else {
    Do-Install
}
