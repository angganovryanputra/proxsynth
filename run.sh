#!/usr/bin/env bash
# ==============================================================================
# Proxsynth MCP - Unified Application & MCP Server Runner (Linux / WSL2)
# ==============================================================================

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Resolve virtual environment directory (avoid colliding with Windows venv/ on shared /mnt/d/ workspaces)
if [ -f "venv/Scripts/python.exe" ] || [ -d "venv/Scripts" ] || { [ -d "venv" ] && [ ! -f "venv/bin/activate" ]; }; then
    VENV_DIR=".venv-wsl"
else
    VENV_DIR="venv"
fi

# Check if virtual environment exists; if not, trigger automated installer
if [ ! -f "$VENV_DIR/bin/activate" ]; then
    echo "[*] Proxsynth virtual environment not detected in ./$VENV_DIR. Running automated installer..."
    bash install.sh
fi

source "$VENV_DIR/bin/activate"

RELOAD_FLAG=""
if [ "${PROXSYNTH_RELOAD:-0}" = "1" ]; then
    RELOAD_FLAG="--reload"
fi

perform_update() {
    echo "========================================================================"
    echo "  PROXSYNTH - In-Place Auto-Update Routine (Zero Re-Clone)"
    echo "========================================================================"
    if command -v git >/dev/null 2>&1; then
        BRANCH="$(git branch --show-current 2>/dev/null || echo "main")"
        [ -z "$BRANCH" ] && BRANCH="main"
        echo "[*] Pulling latest commits from origin/$BRANCH..."
        git pull --ff-only origin "$BRANCH" || git pull origin "$BRANCH"
    else
        echo "[!] Git command not found in PATH. Skipping git pull."
    fi
    echo "[*] Synchronizing Python dependencies..."
    pip install -r requirements.txt --quiet
    echo "[*] Validating code integrity..."
    python3 -m py_compile backend/app.py mcp_server.py
    COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo "local")"
    echo "[+] Proxsynth successfully updated to commit #$COMMIT"
    echo "========================================================================"
}

DO_UPDATE=false
if [ "$1" = "--update" ] || [ "$1" = "-u" ] || [ "$1" = "update" ]; then
    DO_UPDATE=true
    shift || true
fi

if [ "$DO_UPDATE" = true ]; then
    perform_update
    if [ -z "$1" ]; then
        exit 0
    fi
fi

MODE="${1:-dashboard}"

case "$MODE" in
    dashboard)
        echo "========================================================================"
        echo "  Starting Proxsynth Web Dashboard"
        echo "  URL: http://127.0.0.1:8000 (Localhost / WSL2)"
        echo "========================================================================"
        exec uvicorn backend.app:app --host 0.0.0.0 --port 8000 $RELOAD_FLAG
        ;;
    mcp)
        # In MCP mode, DO NOT print anything to stdout to preserve JSON-RPC protocol
        exec python3 mcp_server.py
        ;;
    config)
        echo "[*] Configuring AI Agent integrations (OpenCode, Claude, Cursor, Windsurf)..."
        exec python3 scripts/configure_agent.py --install all
        ;;
    test)
        echo "[*] Running Proxsynth Acceptance Gate Self-Test..."
        exec python3 scripts/self_test.py
        ;;
    all)
        echo "[*] Starting Proxsynth Dashboard in background..." >&2
        uvicorn backend.app:app --host 0.0.0.0 --port 8000 $RELOAD_FLAG &
        FASTAPI_PID=$!
        
        # Cleanly kill background uvicorn and all child workers on script exit / interrupt
        trap 'kill "$FASTAPI_PID" 2>/dev/null || true; pkill -P "$FASTAPI_PID" 2>/dev/null || true' EXIT INT TERM
        
        echo "[*] Proxsynth Dashboard running (PID: $FASTAPI_PID) on http://127.0.0.1:8000" >&2
        echo "[*] Starting Proxsynth MCP Server in foreground..." >&2
        python3 mcp_server.py
        ;;
    install)
        bash install.sh
        ;;
    *)
        echo "[!] Unknown mode: $MODE"
        echo "Usage:"
        echo "  ./run.sh [dashboard | mcp | all | config | test | install]"
        exit 1
        ;;
esac
