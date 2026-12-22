#!/bin/sh
# Preflight provisioner executed at container build/start when PROXSYNTH_TOOL_AUTOPROVISION=1.
# Capability package names come from backend/tool_catalog.py (allowlist); this script only
# verifies required binaries exist and reports gaps to stdout for the host provisioner.
set -e

echo "[proxsynth-kali-worker] capability preflight"
for bin in nmap nxc ldapsearch snmpwalk showmount dig tshark binwalk unsquashfs checksec adb apktool jadx frida certipy bloodhound-python; do
  if command -v "$bin" >/dev/null 2>&1; then
    echo "ready: $bin"
  elif [ -x "/root/.local/bin/$bin" ]; then
    echo "ready: $bin (pipx)"
  else
    echo "missing: $bin"
  fi
done

if [ "$#" -gt 0 ]; then
  exec "$@"
fi
