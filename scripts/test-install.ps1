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

Remove-Item -Recurse -Force $Work
Write-Host ""
if ($script:Failed) { Write-Host "install.ps1: some tests failed"; exit 1 }
Write-Host "install.ps1: all tests passed"
