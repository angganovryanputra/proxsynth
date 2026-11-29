@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

:: Check if virtual environment exists; if not, trigger installer
if not exist "venv\Scripts\python.exe" (
    echo [*] Proxsynth environment not detected. Running automated installer...
    call install.bat
    if %errorlevel% neq 0 (
        echo [!] Installation failed. Aborting.
        exit /b 1
    )
)

:: Handle command line arguments
set "MODE=%~1"
set "PORT=%~2"
set "PROXY_PORT=%~3"
if "%MODE%"=="" set "MODE=dashboard"

if /i "%MODE%"=="dashboard" goto :setup_ports
if /i "%MODE%"=="all" goto :setup_ports
goto :dispatch_mode

:setup_ports
if "%PORT%"=="" (
    set /p "PORT=Enter Dashboard Port [default: 8000]: "
    if "!PORT!"=="" set "PORT=8000"
)
if "%PROXY_PORT%"=="" (
    set /p "PROXY_PORT=Enter Forward Proxy Port [default: 8088]: "
    if "!PROXY_PORT!"=="" set "PROXY_PORT=8088"
)
set "PROXSYNTH_DASHBOARD_PORT=!PORT!"
set "PROXSYNTH_PROXY_PORT=!PROXY_PORT!"
goto :dispatch_mode

:dispatch_mode
if /i "%MODE%"=="update" (
    echo ========================================================================
    echo   PROXSYNTH - In-Place Auto-Update Routine ^(Zero Re-Clone^)
    echo ========================================================================
    set "BRANCH=main"
    for /f "tokens=*" %%b in ('git rev-parse --abbrev-ref HEAD 2^>nul') do set "BRANCH=%%b"
    if "!BRANCH!"=="HEAD" set "BRANCH=main"
    git pull --ff-only origin !BRANCH! || git pull origin !BRANCH!
    venv\Scripts\python.exe -m pip install -r requirements.txt --quiet
    venv\Scripts\python.exe -m py_compile backend\app.py mcp_server.py
    for %%f in (mcp_core\*.py mcp_core\tools\*.py) do venv\Scripts\python.exe -m py_compile "%%f"
    for /f "tokens=*" %%c in ('git rev-parse --short HEAD 2^>nul') do set "COMMIT=%%c"
    echo [+] Proxsynth successfully updated to commit #!COMMIT!
    echo ========================================================================
    exit /b 0
)

if /i "%MODE%"=="dashboard" (
    echo ========================================================================
    echo   Starting Proxsynth Web Dashboard
    echo   URL: http://127.0.0.1:!PORT!
    echo   Forward Proxy: 127.0.0.1:!PROXY_PORT!
    echo ========================================================================
    venv\Scripts\python.exe -m uvicorn backend.app:app --host 127.0.0.1 --port !PORT! --reload
    exit /b %errorlevel%
)

if /i "%MODE%"=="mcp" (
    :: In MCP mode, DO NOT print banner/echo to stdout (preserves JSON-RPC protocol)
    venv\Scripts\python.exe mcp_server.py
    exit /b %errorlevel%
)

if /i "%MODE%"=="config" (
    echo [*] Configuring AI Agent integrations for OpenCode, Claude, Cursor, Windsurf...
    venv\Scripts\python.exe scripts\configure_agent.py --install all
    exit /b %errorlevel%
)

if /i "%MODE%"=="test" (
    echo [*] Running Proxsynth Acceptance Gate Self-Test...
    venv\Scripts\python.exe scripts\self_test.py
    exit /b %errorlevel%
)

if /i "%MODE%"=="all" (
    echo [*] Starting Proxsynth Dashboard on port !PORT! in background window...
    start "Proxsynth Dashboard Port !PORT!" venv\Scripts\python.exe -m uvicorn backend.app:app --host 127.0.0.1 --port !PORT! --reload
    echo [*] Starting Proxsynth MCP Server in foreground...
    venv\Scripts\python.exe mcp_server.py
    exit /b %errorlevel%
)

if /i "%MODE%"=="install" (
    call install.bat
    exit /b %errorlevel%
)

echo [!] Unknown option: %MODE%
echo Usage:
echo   run.bat [dashboard ^| mcp ^| all ^| config ^| test ^| install] [port] [proxy_port]
exit /b 1
