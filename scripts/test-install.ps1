# Tests for install.ps1. The script itself never runs: its functions are loaded
# one by one, and whatever reaches the network or the service is replaced.

$ErrorActionPreference = "Stop"

$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot "install.ps1"), [ref]$tokens, [ref]$errors)
if ($errors) { $errors | ForEach-Object { Write-Host $_ }; exit 1 }
$ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false) |
    ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }

$Work = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $Work | Out-Null
$ConfigPath = Join-Path $Work "config.toml"

$script:Failed = $false
function Check {
    param([string]$What, [bool]$Ok)
    if ($Ok) { Write-Host "  ok    $What" }
    else { Write-Host "  FAIL  $What"; $script:Failed = $true }
}

# ── Message limit ─────────────────────────────────────────────────────────────

Write-Host "An update raises a message limit nobody has touched"
foreach ($newline in "`n", "`r`n") {
    $before = "[server]", "max_message_size = 65536", "idle_timeout = 600", "" -join $newline
    Set-Content -Path $ConfigPath -Value $before -Encoding UTF8 -NoNewline
    Update-MessageLimit
    $after = Get-Content -Path $ConfigPath -Raw -Encoding UTF8
    Check "only that line changes" ($after -ceq $before.Replace("65536", "2097152"))
}

foreach ($line in "max_message_size = 65535", "max_message_size = 65536 # ours", "# max_message_size = 65536") {
    Write-Host "An update keeps the line: $line"
    Set-Content -Path $ConfigPath -Value "[server]`n$line`n" -Encoding UTF8 -NoNewline
    Update-MessageLimit
    Check "the config is unchanged" ((Get-Content -Path $ConfigPath -Raw) -ceq "[server]`n$line`n")
}

# ── Update ────────────────────────────────────────────────────────────────────

$BinaryPath = Join-Path $Work "stealth-relay.exe"
$WinSWPath = Join-Path $Work "StealthRelay.exe"
$Release = Join-Path $Work "release"
$ServiceName = "StealthRelay"

function Write-Fatal { param($Msg) throw $Msg }
function Resolve-Version { $script:Version = "v0.2.0" }
function Download-Binary { $script:Calls += "download"; return $Release }
function Stop-RelayService { $script:Calls += "stop"; $script:Running = "" }
function Restart-RelayService {
    Stop-RelayService
    $script:Calls += "start"
    $script:Running = Get-BinaryVersion $BinaryPath
    return $script:Running -ne $script:DoesNotStart
}
function Test-Health { return $script:Running -and $script:Running -ne $script:DoesNotAnswer }
function Start-Sleep { }

function New-FakeRelay {
    param([string]$Path, [string]$Text)
    Set-Content -Path $Path -Value "#!/bin/sh`n$Text" -NoNewline
    chmod 755 $Path
}

# Version $Installed is running, 0.2.0 is released. Returns whether the update succeeded.
function Test-Update {
    param([string]$Installed, [string]$Released = "echo stealth-relay 0.2.0")

    New-FakeRelay $BinaryPath "echo stealth-relay $Installed"
    New-FakeRelay $Release $Released
    Set-Content -Path $WinSWPath -Value ""
    $script:Calls = @()
    $script:Running = "v$Installed"
    try { Do-Update; return $true } catch { return $false }
}
$DoesNotStart = $DoesNotAnswer = "none"

Write-Host "Without a new release the relay is left alone"
Check "the update succeeds" (Test-Update "0.2.0")
Check "nothing is downloaded or stopped" ($Calls.Count -eq 0)

Write-Host "A new release"
Check "the update succeeds" (Test-Update "0.1.0")
Check "the new version runs" ($Running -eq "v0.2.0")
Check "it was in place before the only stop" (($Calls -join " ") -eq "download stop start")
Check "nothing is left behind" (-not (Test-Path "$BinaryPath.*"))

Write-Host "A release that does not run here changes nothing"
Check "the update fails" (-not (Test-Update "0.1.0" "exit 126"))
Check "nothing stops" (($Calls -join " ") -eq "download")
Check "the old version stays" ((Get-BinaryVersion $BinaryPath) -eq "v0.1.0")
Check "nothing is left behind" (-not (Test-Path "$BinaryPath.*"))

foreach ($case in "DoesNotStart", "DoesNotAnswer") {
    Write-Host "A release that does not come up is taken back ($case)"
    $DoesNotStart = $DoesNotAnswer = "none"
    Set-Variable $case "v0.2.0"
    Check "the update fails" (-not (Test-Update "0.1.0"))
    Check "the old version runs" ($Running -eq "v0.1.0")
}

# ── Service wrapper ───────────────────────────────────────────────────────────

$WinSWUrl = "https://example.invalid/wrapper.exe"
function Invoke-WebRequest { param($Uri, $OutFile) Set-Content -Path $OutFile -Value $script:Served -NoNewline }
function Test-Wrapper {
    param([string]$Content)
    $script:Served = $Content
    Set-Content -Path $WinSWPath -Value "old" -NoNewline
    try { Install-ServiceWrapper; return $true } catch { return $false }
}
$bytes = [System.Text.Encoding]::UTF8.GetBytes("wrapper")
$WinSWHash = (Get-FileHash -InputStream ([System.IO.MemoryStream]::new($bytes)) -Algorithm SHA256).Hash.ToLower()

Write-Host "The service wrapper"
Check "the known build is installed" ((Test-Wrapper "wrapper") -and (Get-Content $WinSWPath -Raw) -eq "wrapper")
Check "another one is refused" (-not (Test-Wrapper "something else"))
Check "the one in place stays" ((Get-Content $WinSWPath -Raw) -eq "old")
Check "nothing is left behind" (-not (Test-Path "$WinSWPath.new"))

Remove-Item -Recurse -Force $Work
Write-Host ""
if ($script:Failed) { Write-Host "install.ps1: some tests failed"; exit 1 }
Write-Host "install.ps1: all tests passed"
