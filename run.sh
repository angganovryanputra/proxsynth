#!/usr/bin/env bash
# ==============================================================================
# Proxsynth MCP - Unified Application & MCP Server Runner (Linux / WSL2)
# ==============================================================================

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

resolve_cli_python() {
    for cand in "$SCRIPT_DIR/.venv-wsl/bin/python3" "$SCRIPT_DIR/venv/bin/python3"; do
        if [ -x "$cand" ]; then
            echo "$cand"
            return 0
        fi
    done
    if command -v python3 >/dev/null 2>&1; then
        command -v python3
    else
        echo "python3"
    fi
}

# Unified cross-OS CLI dispatch (up | doctor | connect) before venv auto-install
if [ "${1:-}" = "up" ] || [ "${1:-}" = "doctor" ] || [ "${1:-}" = "connect" ]; then
    CLI_CMD="$1"
    shift
    PYTHON_BIN="$(resolve_cli_python)"
    exec "$PYTHON_BIN" "$SCRIPT_DIR/proxsynth_cli.py" "$CLI_CMD" "$@"
fi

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
CUSTOM_PORT=""
CUSTOM_PROXY_PORT=""
MODE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --port|-p)
            CUSTOM_PORT="$2"
            shift 2
            ;;
        --proxy-port|-P)
            CUSTOM_PROXY_PORT="$2"
            shift 2
            ;;
        --update|-u|update)
            DO_UPDATE=true
            shift
            ;;
        dashboard|mcp|all|config|test|install)
            MODE="$1"
            shift
            ;;
        *)
            if [ -z "$MODE" ]; then
                MODE="$1"
            elif [ -z "$CUSTOM_PORT" ] && [[ "$1" =~ ^[0-9]+$ ]]; then
                CUSTOM_PORT="$1"
            elif [ -z "$CUSTOM_PROXY_PORT" ] && [[ "$1" =~ ^[0-9]+$ ]]; then
                CUSTOM_PROXY_PORT="$1"
            fi
            shift
            ;;
    esac
done

if [ "$DO_UPDATE" = true ]; then
    perform_update
    if [ -z "$MODE" ]; then
        exit 0
    fi
fi

MODE="${MODE:-dashboard}"

if [ "$MODE" = "dashboard" ] || [ "$MODE" = "all" ]; then
    if [ -z "$CUSTOM_PORT" ]; then
        if [ -t 0 ]; then
            read -r -p "Enter Dashboard Port [default: 8000]: " USER_PORT
            PORT="${USER_PORT:-8000}"
        else
            PORT="8000"
        fi
    else
        PORT="$CUSTOM_PORT"
    fi

    if [ -z "$CUSTOM_PROXY_PORT" ]; then
        if [ -t 0 ]; then
            read -r -p "Enter Forward Proxy Port [default: 8088]: " USER_PROXY_PORT
            PROXY_PORT="${USER_PROXY_PORT:-8088}"
        else
            PROXY_PORT="8088"
        fi
    else
        PROXY_PORT="$CUSTOM_PROXY_PORT"
    fi

    export PROXSYNTH_DASHBOARD_PORT="$PORT"
    export PROXSYNTH_PROXY_PORT="$PROXY_PORT"
fi

case "$MODE" in
    dashboard)
        echo "========================================================================"
        echo "  Starting Proxsynth Web Dashboard"
        echo "  URL: http://127.0.0.1:$PORT (Localhost / WSL2)"
        echo "  Forward Proxy: 127.0.0.1:$PROXY_PORT"
        echo "========================================================================"
        exec uvicorn backend.app:app --host 0.0.0.0 --port "$PORT" $RELOAD_FLAG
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
        echo "[*] Starting Proxsynth Dashboard in background on port $PORT..." >&2
        uvicorn backend.app:app --host 0.0.0.0 --port "$PORT" $RELOAD_FLAG &
        FASTAPI_PID=$!
        
        # Cleanly kill background uvicorn and all child workers on script exit / interrupt
        trap 'kill "$FASTAPI_PID" 2>/dev/null || true; pkill -P "$FASTAPI_PID" 2>/dev/null || true' EXIT INT TERM
        
        echo "[*] Proxsynth Dashboard running (PID: $FASTAPI_PID) on http://127.0.0.1:$PORT" >&2
        echo "[*] Starting Proxsynth MCP Server in foreground..." >&2
        python3 mcp_server.py
        ;;
    install)
        bash install.sh
        ;;
    *)
        echo "[!] Unknown mode: $MODE"
        echo "Usage:"
        echo "  ./run.sh [up | doctor | connect <harness> | dashboard | mcp | all | config | test | install] [port] [proxy_port]"
        echo "  ./run.sh --port 9000 --proxy-port 9088"
        exit 1
        ;;
esac
