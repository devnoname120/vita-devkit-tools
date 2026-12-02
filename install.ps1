<#
.SYNOPSIS
    Install uv and Python dependencies for vita-devkit-tools on Windows.
.DESCRIPTION
    Installs uv (if missing), syncs the project environment including bundled
    libusb-1.0 (via libusb-package) and tzdata, and optionally installs global
    CLI shims via `uv tool install --editable .`.
.PARAMETER Tool
    Also install global CLI shims (vita-devkit, vita-console, vita-ctrl, etc.) on PATH.
.PARAMETER Python
    Pin a specific Python version for uv (for example: -Python 3.13).
#>
[CmdletBinding()]
param(
    [switch]$Tool,
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==> Setting up vita-devkit-tools on Windows ($env:PROCESSOR_ARCHITECTURE)"

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Host "==> Installing uv..."
    Invoke-RestMethod https://astral.sh/uv/install.ps1 | Invoke-Expression
    $uvBin = Join-Path $env:USERPROFILE ".local\bin"
    if (Test-Path $uvBin) {
        $env:PATH = "$uvBin;$env:PATH"
    }
}

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    Write-Error "uv was installed but is not on PATH. Open a new terminal and re-run .\install.ps1."
    exit 1
}

Write-Host "==> Using $(uv --version)"

$syncArgs = @("sync")
if ($Python -ne "") {
    $syncArgs += @("--python", $Python)
}

Write-Host "==> Syncing Python environment via uv..."
Push-Location $Root
try {
    if ((Test-Path (Join-Path $Root ".git")) -and (Get-Command git -ErrorAction SilentlyContinue)) {
        $coreToml = Join-Path $Root "third_party/psp2_core_parse/pyproject.toml"
        $gpuToml = Join-Path $Root "third_party/psp2_gpucrash_parse/pyproject.toml"
        if (-not (Test-Path $coreToml) -or -not (Test-Path $gpuToml)) {
            Write-Host "==> Initializing git submodules (psp2_core_parse, psp2_gpucrash_parse)..."
            & git submodule update --init --recursive
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }

    & uv @syncArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if ($Tool) {
        $toolArgs = @("tool", "install", "--force", "--editable", $Root)
        if ($Python -ne "") {
            $toolArgs += @("--python", $Python)
        }
        Write-Host "==> Installing global CLI shims via uv tool install..."
        & uv @toolArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    Write-Host "==> Running environment check..."
    & uv run vita-devkit doctor
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
}

Write-Host @"

Done! Quick examples:
  uv run vita-devkit list
  uv run vita-devkit doctor --usb
  uv run vita-console --state
  uv run vita-ctrl help
  uv run devkit/devkit_console.py --state

Windows USB driver note (for direct USB without Sony Target Manager):
  Use Zadig (https://zadig.akeo.ie) to bind WinUSB to:
    - 054C:0432  (DevKit CP mini-USB)
    - 054C:04CD  (Vita debug USB / UDC)
  libusb-1.0.dll is already bundled automatically via libusb-package.
"@
