# ==============================================================================
# Proxsynth MCP - Application and MCP Runner for Windows (PowerShell)
# ==============================================================================

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet("dashboard", "mcp", "all", "config", "test", "install", "update", "up", "doctor", "connect")]
    [string]$Mode = "dashboard",
    [int]$Port = 0,
    [int]$ProxyPort = 0,
    [switch]$Update,
    [switch]$NoWorker,
    [switch]$Reload,
    [string]$Transport = "",
    [string]$ToolMode = "",
    [string]$Project = "",
    [string]$Output = "",
    [string]$HostAddr = "",
    [switch]$Install,
    [switch]$Print,
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs = @()
)

$VenvPython = Join-Path $PSScriptRoot "venv\Scripts\python.exe"
$CliPython = $VenvPython

# Unified cross-OS CLI dispatch (up | doctor | connect)
if ($Mode.ToLower() -in @("up", "doctor", "connect")) {
    $modeL = $Mode.ToLower()
    if ($modeL -eq "doctor" -and -not (Test-Path $CliPython)) {
        $pyCmd = Get-Command python -ErrorAction SilentlyContinue
        if ($pyCmd) { $CliPython = $pyCmd.Source }
    }
    if (-not (Test-Path $CliPython)) {
        Write-Host "[*] Proxsynth virtual environment not detected. Running installer..." -ForegroundColor Cyan
        & (Join-Path $PSScriptRoot "install.ps1")
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[!] Installation failed. Aborting." -ForegroundColor Red
            exit 1
        }
        $CliPython = $VenvPython
    }
    $cliArgs = @($modeL)
    if ($modeL -eq "doctor") {
        foreach ($a in $ExtraArgs) { $cliArgs += $a }
    } elseif ($modeL -eq "up") {
        if ($Port -gt 0) { $cliArgs += @("--port", [string]$Port) }
        if ($ProxyPort -gt 0) { $cliArgs += @("--proxy-port", [string]$ProxyPort) }
        if ($NoWorker) { $cliArgs += "--no-worker" }
        if ($Reload) { $cliArgs += "--reload" }
        foreach ($a in $ExtraArgs) { $cliArgs += $a }
    } else {
        # connect: pass harness + any extra flags through unchanged, plus typed options
        foreach ($a in $ExtraArgs) { $cliArgs += $a }
        if ($Transport -ne "") { $cliArgs += @("--transport", $Transport) }
        if ($ToolMode -ne "") { $cliArgs += @("--mode", $ToolMode) }
        if ($Project -ne "") { $cliArgs += @("--project", $Project) }
        if ($Output -ne "") { $cliArgs += @("--output", $Output) }
        if ($HostAddr -ne "") { $cliArgs += @("--host", $HostAddr) }
        if ($Port -gt 0) { $cliArgs += @("--port", [string]$Port) }
        if ($Install) { $cliArgs += "--install" }
        elseif ($Print) { $cliArgs += "--print" }
    }
    & $CliPython (Join-Path $PSScriptRoot "proxsynth_cli.py") @cliArgs
    exit $LASTEXITCODE
}

# If venv not found, auto-trigger installer
if (-not (Test-Path $VenvPython)) {
    Write-Host "[*] Proxsynth virtual environment not detected. Running installer..." -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot "install.ps1")
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[!] Installation failed. Aborting." -ForegroundColor Red
        exit 1
    }
}

function Invoke-ProxsynthUpdate {
    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host "  PROXSYNTH - In-Place Auto-Update Routine (Zero Re-Clone)" -ForegroundColor Cyan
    Write-Host "========================================================================" -ForegroundColor Cyan

    # 1. Pull Git repository
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $CurrentBranch = & git branch --show-current 2>$null
        if (-not $CurrentBranch) { $CurrentBranch = "main" }
        Write-Host "[*] Pulling latest commits from origin/$CurrentBranch..." -ForegroundColor Cyan
        & git pull --ff-only origin $CurrentBranch
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[!] Fast-forward pull failed. Attempting standard git pull..." -ForegroundColor Yellow
            & git pull origin $CurrentBranch
        }
    } else {
        Write-Host "[!] Git command not found in PATH. Skipping git pull." -ForegroundColor Yellow
    }

    # 2. Sync python dependencies
    Write-Host "[*] Synchronizing Python dependencies..." -ForegroundColor Cyan
    & $VenvPython -m pip install -r (Join-Path $PSScriptRoot "requirements.txt") --quiet

    # 3. Code integrity compilation gate
    Write-Host "[*] Validating code integrity..." -ForegroundColor Cyan
    & $VenvPython -m py_compile (Join-Path $PSScriptRoot "backend\app.py") (Join-Path $PSScriptRoot "mcp_server.py")

    $Commit = & git rev-parse --short HEAD 2>$null
    Write-Host "[+] Proxsynth successfully updated to commit #$Commit" -ForegroundColor Green
    Write-Host "========================================================================" -ForegroundColor Cyan
}

if ($Update -or ($Mode.ToLower() -eq "update")) {
    Invoke-ProxsynthUpdate
    if ($Mode.ToLower() -eq "update") {
        exit 0
    }
}

if ($Mode.ToLower() -in @("dashboard", "all")) {
    $isInteractive = -not [Console]::IsInputRedirected

    if ($Port -le 0) {
        if ($isInteractive) {
            $inputPort = Read-Host "Enter Dashboard Port [default: 8000]"
            if ([string]::IsNullOrWhiteSpace($inputPort)) {
                $Port = 8000
            } else {
                $Port = [int]$inputPort
            }
        } else {
            $Port = 8000
        }
    }

    if ($ProxyPort -le 0) {
        if ($isInteractive) {
            $inputProxy = Read-Host "Enter Forward Proxy Port [default: 8088]"
            if ([string]::IsNullOrWhiteSpace($inputProxy)) {
                $ProxyPort = 8088
            } else {
                $ProxyPort = [int]$inputProxy
            }
        } else {
            $ProxyPort = 8088
        }
    }

    $env:PROXSYNTH_DASHBOARD_PORT = [string]$Port
    $env:PROXSYNTH_PROXY_PORT = [string]$ProxyPort
}

switch ($Mode.ToLower()) {
    "dashboard" {
        Write-Host "========================================================================" -ForegroundColor Cyan
        Write-Host "  Starting Proxsynth Web Dashboard" -ForegroundColor Cyan
        Write-Host "  URL: http://127.0.0.1:$Port" -ForegroundColor Green
        Write-Host "  Forward Proxy: 127.0.0.1:$ProxyPort" -ForegroundColor Green
        Write-Host "========================================================================" -ForegroundColor Cyan
        & $VenvPython -m uvicorn backend.app:app --host 127.0.0.1 --port $Port --reload
    }
    "mcp" {
        # Pure silent execution for JSON-RPC MCP stdio compatibility
        & $VenvPython (Join-Path $PSScriptRoot "mcp_server.py")
    }
    "config" {
        Write-Host "[*] Configuring AI Agent integrations (OpenCode, Claude, Cursor, Windsurf)..." -ForegroundColor Cyan
        & $VenvPython (Join-Path $PSScriptRoot "scripts\configure_agent.py") --install all
    }
    "test" {
        Write-Host "[*] Running Proxsynth Acceptance Gate Self-Test..." -ForegroundColor Cyan
        & $VenvPython (Join-Path $PSScriptRoot "scripts\self_test.py")
    }
    "all" {
        Write-Host "[*] Starting Proxsynth Dashboard on port $Port in background process..." -ForegroundColor Cyan
        Start-Process -FilePath $VenvPython -ArgumentList "-m uvicorn backend.app:app --host 127.0.0.1 --port $Port --reload" -WindowStyle Normal
        Write-Host "[*] Starting Proxsynth MCP Server in foreground..." -ForegroundColor Cyan
        & $VenvPython (Join-Path $PSScriptRoot "mcp_server.py")
    }
    "install" {
        & (Join-Path $PSScriptRoot "install.ps1")
    }
}
