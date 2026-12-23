"""
PROXSYNTH MCP - Automated Agent Configuration & Installer Helper
Generates dynamic, cross-platform MCP client configurations for:
- Claude Code (~/.claude.json) & Claude Desktop (claude_desktop_config.json)
- OpenCode (opencode.json / ~/.opencode/mcp.json / ~/.config/opencode/opencode.json)
- Cursor (.cursor/mcp.json & ~/.cursor/mcp.json)
- Windsurf (~/.codeium/windsurf/mcp_config.json)
- Hermes Agent, Oh-My-Pi (omp), DeepSeek / generic FastMCP clients
- Antigravity compatibility path

Defaults: tool_mode=hexagon, transport=http (CLI); build_mcp_config() defaults to
stdio so existing unit tests / callers inspecting env vars remain compatible.
"""

import os
import sys
import json
import shutil
import argparse
from typing import Dict, Any, List, Optional

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TOOL_MODES = ("hexagon", "power", "ultra", "full")


def normalize_tool_mode(tool_mode: Optional[str]) -> str:
    m = (tool_mode or "hexagon").strip().lower()
    return m if m in TOOL_MODES else "hexagon"


def get_venv_python() -> str:
    """Resolves absolute path to the active virtual environment Python executable."""
    if os.name == "nt":
        venv_py = os.path.join(REPO_DIR, "venv", "Scripts", "python.exe")
        if os.path.isfile(venv_py):
            return os.path.abspath(venv_py)
        return sys.executable
    # POSIX / WSL: prefer shared-workspace WSL venv created by run.sh
    candidates = [
        os.path.join(REPO_DIR, ".venv-wsl", "bin", "python3"),
        os.path.join(REPO_DIR, ".venv-wsl", "bin", "python"),
        os.path.join(REPO_DIR, "venv", "bin", "python3"),
        os.path.join(REPO_DIR, "venv", "bin", "python"),
    ]
    for venv_py in candidates:
        if os.path.isfile(venv_py):
            return os.path.abspath(venv_py)
    return sys.executable


def get_mcp_server_script() -> str:
    """Resolves absolute path to mcp_server.py."""
    return os.path.abspath(os.path.join(REPO_DIR, "mcp_server.py"))


def resolve_api_key(api_key: Optional[str] = None) -> str:
    if api_key is not None:
        return str(api_key).strip()
    return (os.getenv("PROXSYNTH_API_KEY", "") or "").strip()


def _server_entry(tool_mode: str, project: str, transport: str, host: str, port: int,
                  api_key: Optional[str], backend_url: Optional[str]) -> Dict[str, Any]:
    mode = normalize_tool_mode(tool_mode)
    tr = (transport or "http").strip().lower()
    if tr in ("http", "streamable", "streamable-http", "remote"):
        h = (host or "127.0.0.1").strip() or "127.0.0.1"
        p = int(port or 8000)
        entry: Dict[str, Any] = {
            "type": "http",
            "url": f"http://{h}:{p}/mcp",
        }
        key = resolve_api_key(api_key)
        if key:
            entry["headers"] = {"X-Proxsynth-Key": key}
        return entry
    # stdio transport
    py_exec = get_venv_python().replace("\\", "/")
    server_script = get_mcp_server_script().replace("\\", "/")
    p = int(port or 8000)
    env_vars = {
        "PROXSYNTH_TOOL_MODE": mode,
        "PROXSYNTH_BACKEND_URL": (backend_url or f"http://127.0.0.1:{p}").rstrip("/"),
        "PROXSYNTH_PROJECT": project or "default",
        "PYTHONIOENCODING": "utf-8",
    }
    return {
        "command": py_exec,
        "args": [server_script],
        "env": env_vars,
    }


def build_mcp_config(
    tool_mode: str = "hexagon",
    project: str = "default",
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8000,
    api_key: Optional[str] = None,
    backend_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Generates standard MCP client config dictionary (default tool_mode=hexagon, transport=stdio)."""
    entry = _server_entry(tool_mode, project, transport, host, port, api_key, backend_url)
    return {"mcpServers": {"proxsynth": entry}}


def build_claude_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                        host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                        backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_cursor_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                        host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                        backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_windsurf_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                          host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                          backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_hermes_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                        host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                        backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_oh_my_pi_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                          host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                          backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_omp_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                     host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                     backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_oh_my_pi_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_deepseek_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                          host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                          backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_generic_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                         host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                         backend_url: Optional[str] = None) -> Dict[str, Any]:
    return build_mcp_config(tool_mode, project, transport, host, port, api_key, backend_url)


def build_opencode_config(tool_mode: str = "hexagon", project: str = "default", transport: str = "http",
                          host: str = "127.0.0.1", port: int = 8000, api_key: Optional[str] = None,
                          backend_url: Optional[str] = None) -> Dict[str, Any]:
    """Generates OpenCode specific configuration dictionary supporting dual schemas."""
    entry = _server_entry(tool_mode, project, transport, host, port, api_key, backend_url)
    return {
        "mcp": {
            "servers": {
                "proxsynth": entry
            }
        },
        # Also include standard mcpServers key for universal compatibility
        "mcpServers": {
            "proxsynth": entry
        }
    }


HARNESS_BUILDERS = {
    "claude": build_claude_config,
    "claude-code": build_claude_config,
    "claude-desktop": build_claude_config,
    "opencode": build_opencode_config,
    "cursor": build_cursor_config,
    "windsurf": build_windsurf_config,
    "hermes": build_hermes_config,
    "oh-my-pi": build_oh_my_pi_config,
    "omp": build_omp_config,
    "deepseek": build_deepseek_config,
    "generic": build_generic_config,
    "antigravity": build_claude_config,
}


def build_config_for_harness(harness: str, tool_mode: str = "hexagon", project: str = "default",
                             transport: str = "http", host: str = "127.0.0.1", port: int = 8000,
                             api_key: Optional[str] = None, backend_url: Optional[str] = None) -> Dict[str, Any]:
    key = (harness or "generic").strip().lower()
    builder = HARNESS_BUILDERS.get(key)
    if builder is None:
        raise ValueError(f"Unsupported agent harness: {harness}")
    return builder(tool_mode=tool_mode, project=project, transport=transport, host=host,
                   port=port, api_key=api_key, backend_url=backend_url)


# Common alias
get_harness_config = build_config_for_harness


def get_agent_config_paths() -> Dict[str, Any]:
    """Resolves standard configuration file paths for common AI agents."""
    home = os.path.expanduser("~")
    appdata = os.getenv("APPDATA", os.path.join(home, "AppData", "Roaming"))
    config_home = os.getenv("XDG_CONFIG_HOME", os.path.join(home, ".config"))

    paths: Dict[str, Any] = {
        "repo_mcp": os.path.join(REPO_DIR, "mcp_config.json"),
        "repo_opencode": os.path.join(REPO_DIR, "opencode.json"),
        "repo_cursor": os.path.join(REPO_DIR, ".cursor", "mcp.json"),
        "opencode_user": [
            os.path.join(home, ".opencode", "mcp.json"),
            os.path.join(config_home, "opencode", "opencode.json"),
            os.path.join(appdata, "opencode", "opencode.json"),
        ],
        "claude_code": [
            os.path.join(home, ".claude.json"),
            os.path.join(home, ".claude", "mcp.json"),
        ],
        "cursor_user": os.path.join(home, ".cursor", "mcp.json"),
        "windsurf_user": os.path.join(home, ".codeium", "windsurf", "mcp_config.json"),
        "antigravity_user": os.path.join(home, ".gemini", "antigravity", "mcp_config.json"),
        "hermes_user": [
            os.path.join(home, ".hermes", "mcp.json"),
            os.path.join(config_home, "hermes", "mcp.json"),
        ],
        "oh_my_pi_user": [
            os.path.join(home, ".oh-my-pi", "mcp.json"),
            os.path.join(config_home, "oh-my-pi", "mcp.json"),
        ],
        "deepseek_user": [
            os.path.join(home, ".deepseek", "mcp.json"),
            os.path.join(config_home, "deepseek", "mcp.json"),
        ],
        "generic_user": [
            os.path.join(home, ".mcp", "mcp_config.json"),
        ],
    }

    if os.name == "nt":
        paths["claude_desktop"] = os.path.join(appdata, "Claude", "claude_desktop_config.json")
    elif sys.platform == "darwin":
        paths["claude_desktop"] = os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    else:
        paths["claude_desktop"] = os.path.join(config_home, "Claude", "claude_desktop_config.json")

    return paths


def merge_mcp_config(target_file: str, new_config: Dict[str, Any]) -> bool:
    """Safely merges Proxsynth configuration into an existing JSON file without overwriting other servers."""
    existing_data: Dict[str, Any] = {}
    if os.path.isfile(target_file):
        try:
            with open(target_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    existing_data = loaded
                else:
                    print(f"[-] Warning: {target_file} root is not a dictionary; resetting to blank.")
                    existing_data = {}
        except Exception as e:
            bak_file = target_file + ".bak"
            try:
                shutil.copyfile(target_file, bak_file)
                print(f"[!] Warning: Could not parse {target_file} ({e}). Backed up original to {bak_file}")
            except Exception:
                pass
            existing_data = {}

    if not isinstance(existing_data, dict):
        existing_data = {}

    if "mcpServers" in new_config:
        if "mcpServers" not in existing_data or not isinstance(existing_data["mcpServers"], dict):
            existing_data["mcpServers"] = {}
        existing_data["mcpServers"]["proxsynth"] = new_config["mcpServers"]["proxsynth"]

    if "mcp" in new_config and isinstance(new_config["mcp"], dict):
        if "mcp" not in existing_data or not isinstance(existing_data["mcp"], dict):
            existing_data["mcp"] = {}
        if "servers" not in existing_data["mcp"] or not isinstance(existing_data["mcp"]["servers"], dict):
            existing_data["mcp"]["servers"] = {}
        existing_data["mcp"]["servers"]["proxsynth"] = new_config["mcp"]["servers"]["proxsynth"]

    os.makedirs(os.path.dirname(os.path.abspath(target_file)), exist_ok=True)
    with open(target_file, "w", encoding="utf-8") as f:
        json.dump(existing_data, f, indent=2)
    return True


def apply_config_to_targets(targets: Any, config: Dict[str, Any], agent_name: str) -> None:
    """Helper to apply configuration to a target path or list of candidate paths."""
    if isinstance(targets, str):
        target_list = [targets]
    elif isinstance(targets, list):
        target_list = targets
    else:
        return

    found_existing = False
    for target in target_list:
        if os.path.isfile(target):
            try:
                merge_mcp_config(target, config)
                print(f"[+] Installed Proxsynth into {agent_name} config: {target}")
                found_existing = True
            except Exception as ex:
                print(f"[-] Notice: Could not update {agent_name} ({target}): {ex}")

    if not found_existing and target_list:
        primary_target = target_list[0]
        try:
            merge_mcp_config(primary_target, config)
            print(f"[+] Installed Proxsynth into {agent_name} config: {primary_target}")
        except Exception as ex:
            print(f"[-] Notice: Could not create {agent_name} ({primary_target}): {ex}")


def main():
    parser = argparse.ArgumentParser(description="Proxsynth Automated Agent MCP Configurator")
    parser.add_argument("--tool-mode", "--mode", dest="tool_mode", choices=list(TOOL_MODES), default="hexagon",
                        help="MCP registry mode (default: hexagon = 8 super-tools)")
    parser.add_argument("--project", default="default", help="Default target project workspace")
    parser.add_argument("--transport", choices=["http", "stdio"], default="http",
                        help="MCP transport to configure (default: http /mcp)")
    parser.add_argument("--host", default="127.0.0.1", help="Dashboard/MCP host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Dashboard/MCP port (default: 8000)")
    parser.add_argument("--api-key", default=None, help="Optional Proxsynth API key for HTTP headers")
    output_arg = parser.add_argument("--output", default=None, help="Optional output file for hermes/oh-my-pi/omp/deepseek config block")
    install_arg = parser.add_argument(
        "--install",
        choices=["all", "repo", "opencode", "claude", "claude-code", "claude-desktop", "cursor",
                 "windsurf", "antigravity", "hermes", "oh-my-pi", "omp", "deepseek", "generic"],
        default="repo",
        help="Target agent config to install/update",
    )
    print_arg = parser.add_argument(
        "--print",
        choices=["claude", "claude-code", "claude-desktop", "opencode", "cursor", "windsurf",
                 "antigravity", "hermes", "oh-my-pi", "omp", "deepseek", "generic"],
        help="Prints configuration JSON to stdout and exits",
    )
    args = parser.parse_args()

    common = dict(tool_mode=args.tool_mode, project=args.project, transport=args.transport,
                  host=args.host, port=args.port, api_key=args.api_key)

    if args.print:
        cfg = build_config_for_harness(args.print, **common)
        print(json.dumps(cfg, indent=2))
        return

    paths = get_agent_config_paths()
    resolved_key = resolve_api_key(args.api_key)

    # Repository-level generated files must NEVER embed real API keys.
    repo_common = dict(common)
    repo_common["api_key"] = ""
    mcp_cfg_repo = build_mcp_config(**repo_common)
    opencode_cfg_repo = build_opencode_config(**repo_common)

    def _print_harness_block(harness_name: str) -> None:
        cfg = build_config_for_harness(harness_name, **common)
        if args.output:
            target = args.output
            merge_mcp_config(target, cfg)
            print(f"[+] Wrote {harness_name} Proxsynth MCP config: {target}")
        else:
            print(json.dumps(cfg, indent=2))

    if args.install == "hermes":
        _print_harness_block("hermes")
        return
    if args.install in ("oh-my-pi", "omp"):
        _print_harness_block("oh-my-pi")
        return
    if args.install in ("deepseek", "generic"):
        _print_harness_block(args.install if args.install == "deepseek" else "generic")
        return

    if args.output:
        cfg = build_config_for_harness("generic", **common)
        merge_mcp_config(args.output, cfg)
        print(f"[+] Wrote Proxsynth MCP config: {args.output}")
        return

    # 1. Generate dynamic local repository files (safe: no API key embedded)
    if args.install in ("all", "repo"):
        repo_mcp_file = paths["repo_mcp"]
        repo_opencode_file = paths["repo_opencode"]
        repo_cursor_file = paths["repo_cursor"]
        with open(repo_mcp_file, "w", encoding="utf-8") as f:
            json.dump(mcp_cfg_repo, f, indent=2)
        print(f"[+] Generated repository MCP config: {repo_mcp_file}")
        with open(repo_opencode_file, "w", encoding="utf-8") as f:
            json.dump(opencode_cfg_repo, f, indent=2)
        print(f"[+] Generated OpenCode config: {repo_opencode_file}")
        os.makedirs(os.path.dirname(repo_cursor_file), exist_ok=True)
        with open(repo_cursor_file, "w", encoding="utf-8") as f:
            json.dump(mcp_cfg_repo, f, indent=2)
        print(f"[+] Generated Workspace Cursor config: {repo_cursor_file}")

    cfg_claude = build_claude_config(**common)
    cfg_opencode = build_opencode_config(**common)
    cfg_cursor = build_cursor_config(**common)
    cfg_windsurf = build_windsurf_config(**common)

    if args.install in ("all", "opencode"):
        apply_config_to_targets(paths["opencode_user"], cfg_opencode, "OpenCode")

    if args.install in ("all", "claude", "claude-code", "claude-desktop"):
        if args.install in ("all", "claude", "claude-desktop") and "claude_desktop" in paths:
            apply_config_to_targets(paths["claude_desktop"], cfg_claude, "Claude Desktop")
        if args.install in ("all", "claude", "claude-code"):
            apply_config_to_targets(paths["claude_code"], cfg_claude, "Claude Code")

    if args.install in ("all", "cursor"):
        apply_config_to_targets(paths["cursor_user"], cfg_cursor, "Cursor")

    if args.install in ("all", "windsurf"):
        apply_config_to_targets(paths["windsurf_user"], cfg_windsurf, "Windsurf")

    if args.install in ("all", "antigravity"):
        apply_config_to_targets(paths["antigravity_user"], cfg_claude, "Antigravity")

    if args.install == "all" and resolved_key:
        print("[!] Note: API keys were written only to user-level agent configs, never repository files.")

    print("\n[SUCCESS] Configuration completed. Proxsynth is ready for AI Agents.")


if __name__ == "__main__":
    main()
