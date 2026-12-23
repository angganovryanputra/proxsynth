# Proxsynth Kali Worker (tool-first execution backend)
# Build:   docker build -f docker/kali-worker.Dockerfile -t proxsynth-kali-worker docker/
# Run:     docker compose -f docker/docker-compose.yml up -d
# Profiles: --build-arg PROXYNTH_PROFILES=network,ad,mobile,firmware,ot (default: all)
FROM kalilinux/kali-rolling:latest

ARG PROXYNTH_PROFILES=network,ad,mobile,firmware,ot
ARG DEBIAN_FRONTEND=noninteractive
ENV DEBIAN_FRONTEND=noninteractive PIP_NO_INPUT=1

# Pin critical versions in docker/versions.lock; build args can override here.
# Core fast-start toolset always baked in (no secrets, no user data)
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    ca-certificates curl jq python3 python3-pip pipx file unzip zip tar cpio \
    nmap dnsutils tshark httpx-toolkit testssl.sh \
    && rm -rf /var/lib/apt/lists/*

COPY provision_entrypoint.sh /usr/local/bin/provision_entrypoint.sh
RUN chmod +x /usr/local/bin/provision_entrypoint.sh

# Per-profile packages (minbase + --no-install-recommends)
RUN set -e; \
    pkgs=""; \
    echo "$PROXYNTH_PROFILES" | grep -q "network" && pkgs="$pkgs nmap masscan ldap-utils enum4linux-ng snmp nfs-common dnsutils testssl.sh smbclient smbmap netexec"; \
    echo "$PROXYNTH_PROFILES" | grep -q "ad" && pkgs="$pkgs impacket-scripts bloodhound.py certipy-ad ldap-utils netexec enum4linux-ng"; \
    echo "$PROXYNTH_PROFILES" | grep -q "mobile" && pkgs="$pkgs apktool jadx aapt adb frida-tools libplist-utils"; \
    echo "$PROXYNTH_PROFILES" | grep -q "firmware" && pkgs="$pkgs binwalk squashfs-tools checksec qemu-user-static gcc"; \
    echo "$PROXYNTH_PROFILES" | grep -q "ot" && pkgs="$pkgs tshark python3-pymodbus python3-snap7 python3-scapy"; \
    if [ -n "$pkgs" ]; then \
      apt-get update -qq; \
      apt-get install -y --no-install-recommends $pkgs || true; \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Python tools always live in isolated pipx venvs (never pip --system).
RUN set -e; \
    for p in bloodhound certipy-ad frida-tools ubi_reader jefferson cve-bin-tool pymodbus python-snap7; do \
      pipx install --force "$p" || true; \
    done

ENV PATH="/root/.local/bin:${PATH}"
ENV PROXSYNTH_TOOL_AUTOPROVISION=1
ENV PROXSYNTH_DOCKER_WORKDIR=/work
WORKDIR /work

ENTRYPOINT ["/usr/local/bin/provision_entrypoint.sh"]
CMD ["sleep", "infinity"]
