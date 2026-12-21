#!/usr/bin/env bash
# ==============================================================================
# TipsTopNetwork TipUI - One-Click Installer for Ubuntu 22.04+
# Management menu after install:  tip-ui
# Panel fork:  https://github.com/armin7270/AnyTls-go-Manager
# Update (one line, data preserved):
#   rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/armin7270/AnyTls-go-Manager.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh
# Cores:       https://github.com/anytls/anytls-go (anytls-server binary)
#              https://github.com/HyNetworks/hysteria (hysteria binary, Hysteria2)
# ==============================================================================

set -e

# Capture script directory and caller directory immediately before any cd
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
CALLER_DIR="$(pwd)"
# Panel source repository (fork). Override with $1 or GITHUB_REPO env.
GITHUB_REPO="${1:-${GITHUB_REPO:-armin7270/AnyTls-go-Manager}}"
CLEAN_REPO=$(echo "$GITHUB_REPO" | sed -E 's#^https?://github.com/##' | sed -E 's#\.git$##')

CYAN='\033[0;36m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m' # No Color

clear || true
echo -e "${CYAN}${BOLD}"
echo "================================================================"
echo "       TipsTopNetwork TipUI - Automated Installer              "
echo "             Supported OS: Ubuntu 22.04 / 24.04 LTS            "
echo "================================================================"
echo -e "${NC}"

# Check root
if [ "$(id -u)" != "0" ]; then
    echo -e "${RED}[Error] This script must be run as root or with sudo!${NC}"
    exit 1
fi

INSTALL_DIR="/opt/anytls-panel"
# 1.2.41 recovery guard: the old installer stopped anytls-panel, then ran
# npm ci + build under `set -e`. On a 1GB server any failure there (OOM,
# network, closed terminal) exited the script with the panel left stopped
# and Caddy answering 502. Now the build happens in staging BEFORE the
# panel is stopped, and this trap restarts the old panel if anything
# still fails after the stop.
PANEL_STOPPED_BY_INSTALLER=false
PANEL_RESTARTED=false
installer_recovery() {
    local status=$?
    if [ "$status" -ne 0 ] && [ "$PANEL_STOPPED_BY_INSTALLER" = true ] && [ "$PANEL_RESTARTED" != true ]; then
        echo -e "${RED}[Recovery] Installer failed (exit $status) after stopping the panel; restarting anytls-panel...${NC}" >&2
        systemctl restart anytls-panel 2>/dev/null || systemctl start anytls-panel 2>/dev/null || true
        echo -e "${YELLOW}[Recovery] Check: systemctl status anytls-panel && journalctl -u anytls-panel -n 50 --no-pager${NC}" >&2
    fi
}
trap installer_recovery EXIT
UPDATE_COMMAND="rm -rf /tmp/anytls-update && git clone --depth 1 https://github.com/${CLEAN_REPO}.git /tmp/anytls-update && bash /tmp/anytls-update/install.sh"

pkg_version() {
    if [ -f "$1/package.json" ]; then
        grep -m1 '"version"' "$1/package.json" | sed -E 's/.*"version"[^"]*"([^"]+)".*/\1/'
    fi
}
PREV_VERSION="$(pkg_version "$INSTALL_DIR")"

# Resolve the source to install FROM. Running this installer from inside
# /opt/anytls-panel (or piping it via curl) must never "update" the panel
# with its own old code: in those cases we clone the fork fresh and
# install from the clone. If the clone fails we stop with the correct
# command and leave the running panel untouched.
SOURCE_DIR=""
SCRIPT_IS_FILE=false
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_IS_FILE=true
fi
if [ "$SCRIPT_IS_FILE" = true ] && [ "$SCRIPT_DIR" != "$INSTALL_DIR" ] && [ -f "$SCRIPT_DIR/package.json" ]; then
    SOURCE_DIR="$SCRIPT_DIR"
elif [ "$CALLER_DIR" != "$INSTALL_DIR" ] && [ -f "$CALLER_DIR/package.json" ] && [ "$SCRIPT_IS_FILE" = true ] && [ "$SCRIPT_DIR" != "$INSTALL_DIR" ]; then
    SOURCE_DIR="$CALLER_DIR"
fi
FRESH_CLONE_DIR=""
if [ -z "$SOURCE_DIR" ]; then
    echo -e "${YELLOW}Installer is running from the install directory (or via pipe); fetching a fresh clone of the fork so the update is real...${NC}"
    if ! command -v git &> /dev/null; then
        apt-get update -y -q && apt-get install -y -q git curl ca-certificates
    fi
    FRESH_CLONE_DIR="$(mktemp -d /tmp/anytls-fresh.XXXXXX)"
    if ! git clone --depth 1 "https://github.com/${CLEAN_REPO}.git" "$FRESH_CLONE_DIR/repo"; then
        echo -e "${RED}[Error] Could not clone https://github.com/${CLEAN_REPO}.git${NC}"
        echo -e "${RED}Nothing was changed. Check network/git, then run the update command:${NC}"
        echo "  ${UPDATE_COMMAND}"
        exit 1
    fi
    SOURCE_DIR="$FRESH_CLONE_DIR/repo"
fi
SOURCE_VERSION="$(pkg_version "$SOURCE_DIR")"
echo -e "${YELLOW}Install source:${NC} ${BOLD}${SOURCE_DIR}${NC} (version ${SOURCE_VERSION:-?})"
if [ -n "$PREV_VERSION" ]; then
    echo -e "${YELLOW}Currently installed:${NC} ${BOLD}${PREV_VERSION}${NC}"
    # Never install older code as an "update".
    OLDER=$(SOURCE_VERSION="$SOURCE_VERSION" PREV_VERSION="$PREV_VERSION" node -e '
const a=(process.env.SOURCE_VERSION||"0").split(".").map(Number);
const b=(process.env.PREV_VERSION||"0").split(".").map(Number);
for(let i=0;i<3;i++){if((a[i]||0)<(b[i]||0)){console.log("yes");process.exit(0)}if((a[i]||0)>(b[i]||0))break}
console.log("no")' 2>/dev/null || echo no)
    if [ "$OLDER" = "yes" ] && [ "${TIP_ALLOW_DOWNGRADE:-}" != "1" ]; then
        echo -e "${RED}[Error] Source version ${SOURCE_VERSION} is OLDER than installed ${PREV_VERSION}; refusing to downgrade.${NC}"
        echo "  ${UPDATE_COMMAND}"
        exit 1
    fi
fi
echo ""

# Detect Architecture
UNAME_M="$(uname -m)"
case "$UNAME_M" in
    x86_64|amd64)
        ARCH="amd64"
        # SHA-256 of anytls_0.0.13_linux_amd64.zip (GitHub release digest,
        # verified 2026-12-17). The release has no separate checksum file.
        EXPECTED_SHA256="7e80fc099ea54a71110d256dd60648c47c63c70a3c499eb1f6d7aaa4edb7016f"
        # SHA-256 of hysteria-linux-amd64 v2.14.1 (official HyNetworks/hysteria
        # release app/v2.14.1, verified 2026-12-18).
        HYSTERIA_SHA256="365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"
        XRAY_ASSET="Xray-linux-64.zip"
        XRAY_SHA256="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
        # SHA-256 of sing-box-1.14.9-linux-amd64.tar.gz (official SagerNet/sing-box release digest, verified 2026-12-18).
        SINGBOX_SHA256="24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33"
        ;;
    aarch64|arm64)
        ARCH="arm64"
        # SHA-256 of anytls_0.0.13_linux_arm64.zip (GitHub release digest,
        # verified 2026-12-17).
        EXPECTED_SHA256="88cb762c3c8eb56b46a2d8d6feab9c0858655192143fc164874229499246a956"
        # SHA-256 of hysteria-linux-arm64 v2.14.1 (official release app/v2.14.1).
        HYSTERIA_SHA256="01dc94b66fbe0b59e8ccfcc9884bf86436f705aa85d5ad91b41e4392edc2ac18"
        XRAY_ASSET="Xray-linux-arm64-v8a.zip"
        XRAY_SHA256="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"
        # SHA-256 of sing-box-1.14.9-linux-arm64.tar.gz (official release digest).
        SINGBOX_SHA256="4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505"
        ;;
    *)
        echo -e "${RED}[Error] Unsupported CPU architecture: ${UNAME_M}${NC}"
        echo "Supported architectures: x86_64 (amd64) and aarch64 (arm64)"
        exit 1
        ;;
esac

echo -e "${YELLOW}Detected CPU Architecture:${NC} ${BOLD}linux/${ARCH} (${UNAME_M})${NC}"

# Detect Server IP
SERVER_IP=$(curl -s -4 --max-time 10 https://api.ipify.org || curl -s -4 --max-time 10 https://icanhazip.com || curl -s -4 --max-time 10 https://ifconfig.me || hostname -I | awk '{print $1}')
SERVER_IP=${SERVER_IP:-"127.0.0.1"}

echo -e "${YELLOW}Detected Public Server IP:${NC} ${BOLD}${SERVER_IP}${NC}"
echo ""

EXISTING_DATA=false
LEGACY_DATA_FILE=""
if [ -f "$INSTALL_DIR/data/config.json" ]; then
    EXISTING_DATA=true
    echo -e "${YELLOW}Existing panel data found in ${INSTALL_DIR}/data - it will be preserved.${NC}"
    echo ""
elif command -v systemctl &> /dev/null; then
    # Older/manual installs may keep data under the service WorkingDirectory.
    # The unit is the authoritative pointer; never guess-scan the filesystem.
    LEGACY_WD=$(systemctl show anytls-panel -p WorkingDirectory --value 2>/dev/null || true)
    if [ -n "$LEGACY_WD" ] && [ "$LEGACY_WD" != "$INSTALL_DIR" ] && [ -f "$LEGACY_WD/data/config.json" ]; then
        LEGACY_DATA_FILE="$LEGACY_WD/data/config.json"
        EXISTING_DATA=true
        echo -e "${YELLOW}Existing panel data found at ${LEGACY_DATA_FILE} (service WorkingDirectory).${NC}"
        echo -e "${YELLOW}It will be backed up and migrated to ${INSTALL_DIR}/data/config.json.${NC}"
        echo ""
    fi
fi

# Ask for Panel Port / admin. Existing installs keep their current
# port/username as defaults; TIP_NONINTERACTIVE=1 skips all prompts
# (used by the panel updater and the tip-ui menu).
EXISTING_PORT=""
EXISTING_USER=""
if [ -f "$INSTALL_DIR/data/config.json" ]; then
    EXISTING_PORT=$(grep -o '"panelPort": *[0-9]*' "$INSTALL_DIR/data/config.json" | head -n 1 | awk '{print $2}' || true)
    EXISTING_USER=$(grep -o '"username": *"[^"]*"' "$INSTALL_DIR/data/config.json" | head -n 1 | cut -d'"' -f4 || true)
fi
ask() {
    # ask VAR "prompt" "default"  (reads from the terminal even under curl|bash)
    local var="$1" prompt="$2" def="$3" val=""
    if [ "${TIP_NONINTERACTIVE:-}" = "1" ]; then
        printf -v "$var" '%s' "$def"; return 0
    fi
    if [ -r /dev/tty ]; then
        read -r -p "$prompt" val < /dev/tty || true
    else
        read -r -p "$prompt" val || true
    fi
    printf -v "$var" '%s' "${val:-$def}"
}
ask_secret() {
    local var="$1" prompt="$2" val=""
    if [ -r /dev/tty ]; then
        read -r -s -p "$prompt" val < /dev/tty || true
    else
        read -r -s -p "$prompt" val || true
    fi
    echo ""
    printf -v "$var" '%s' "$val"
}

PANEL_PORT="${TIP_PANEL_PORT:-}"
if [ -z "$PANEL_PORT" ]; then
    ask PANEL_PORT "Enter Panel Port [default: ${EXISTING_PORT:-3000}]: " "${EXISTING_PORT:-3000}"
fi
if ! [[ "$PANEL_PORT" =~ ^[0-9]+$ ]] || [ "$PANEL_PORT" -lt 1 ] || [ "$PANEL_PORT" -gt 65535 ]; then
    echo -e "${RED}[Error] Invalid panel port: ${PANEL_PORT}${NC}"
    exit 1
fi

ADMIN_USER="${TIP_ADMIN_USER:-}"
if [ -z "$ADMIN_USER" ]; then
    ask ADMIN_USER "Enter Admin Username [default: ${EXISTING_USER:-admin}]: " "${EXISTING_USER:-admin}"
fi

# Ask for Admin Password (minimum 10 characters; forced change on first login)
if [ "$EXISTING_DATA" = true ]; then
    ADMIN_PASS=""
    echo -e "${YELLOW}Existing admin credentials will be kept (password prompt skipped).${NC}"
elif [ -n "${TIP_ADMIN_PASSWORD:-}" ]; then
    ADMIN_PASS="$TIP_ADMIN_PASSWORD"
elif [ "${TIP_NONINTERACTIVE:-}" = "1" ]; then
    ADMIN_PASS=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 16)
    echo -e "${GREEN}Auto-generated strong password:${NC} ${BOLD}${ADMIN_PASS}${NC}"
else
    while true; do
        ask_secret ADMIN_PASS "Enter Admin Password (min 10 chars) [press Enter to auto-generate]: "
        if [ -z "$ADMIN_PASS" ]; then
            ADMIN_PASS=$(head /dev/urandom | tr -dc A-Za-z0-9 | head -c 16)
            echo -e "${GREEN}Auto-generated strong password:${NC} ${BOLD}${ADMIN_PASS}${NC}"
            break
        fi
        if [ "${#ADMIN_PASS}" -lt 10 ]; then
            echo -e "${RED}Password must be at least 10 characters. Try again.${NC}"
            continue
        fi
        break
    done
fi

echo ""
echo -e "${CYAN}Step 1/5: Updating system packages and installing dependencies...${NC}"
apt-get update -y -q
# nftables is required for real per-config traffic accounting.
# iproute2 powers the kernel AmneziaWG engine (interface tipawg0);
# the panel creates NAT/forwarding in its own nftables table
# (inet tipui_awg) when the first AmneziaWG user exists. Plain
# WireGuard was removed in 1.2.29 (blocked on Iranian paths).
apt-get install -y -q curl wget git ufw tar build-essential unzip nftables openssh-server iproute2
# IPv4 forwarding for AmneziaWG NAT: persisted + applied, idempotent.
# (No interface or NAT rule is created here; unused installs stay clean.)
mkdir -p /etc/sysctl.d
printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/99-tipui-amneziawg.conf
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || echo -e "${YELLOW}[Warning] Could not enable net.ipv4.ip_forward now; AmneziaWG NAT needs it (persisted in /etc/sysctl.d/99-tipui-amneziawg.conf).${NC}"
# Network tuning for every engine (1.2.20): BBR+fq for TCP protocols
# (AnyTLS/Reality/Trojan/SSH/WS/gRPC/VMess/ShadowTLS), big UDP socket
# buffers for QUIC/UDP (Hysteria2/TUIC/AWG), TCP Fast Open,
# larger accept/backlog queues. Persisted + applied, idempotent,
# best-effort: a kernel without BBR keeps its current congestion
# control and the install continues. tip-ui BBR menu can still toggle.
modprobe tcp_bbr >/dev/null 2>&1 || true
{
    printf 'net.core.default_qdisc=fq\n'
    if sysctl net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        printf 'net.ipv4.tcp_congestion_control=bbr\n'
    fi
    printf 'net.core.rmem_max=26214400\n'
    printf 'net.core.wmem_max=26214400\n'
    printf 'net.ipv4.udp_rmem_min=16384\n'
    printf 'net.ipv4.udp_wmem_min=16384\n'
    printf 'net.ipv4.tcp_fastopen=3\n'
    printf 'net.core.somaxconn=8192\n'
    printf 'net.core.netdev_max_backlog=8192\n'
    printf 'net.ipv4.tcp_mtu_probing=1\n'
} > /etc/sysctl.d/99-tipui-network.conf
sysctl -p /etc/sysctl.d/99-tipui-network.conf >/dev/null 2>&1 || echo -e "${YELLOW}[Warning] Network tuning sysctl not fully applied now (persisted in /etc/sysctl.d/99-tipui-network.conf).${NC}"
echo -e "${GREEN}Network tuning: congestion=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo '?') qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo '?')${NC}"
# AmneziaWG engine (1.2.12, interface tipawg0): best-effort install of
# amneziawg-tools + the kernel module from the OFFICIAL Amnezia PPA
# (ppa:amnezia/ppa) on Ubuntu. Every step is non-fatal: when the PPA,
# DKMS build or module load fails, the panel still installs and starts,
# and its diagnostics report honestly that awg/the module is missing.
# No interface or NAT rule is created here.
AWG_OK=false
if command -v awg >/dev/null 2>&1 && modprobe amneziawg >/dev/null 2>&1; then
    AWG_OK=true
else
    OS_ID=""
    if [ -r /etc/os-release ]; then
        OS_ID="$(. /etc/os-release 2>/dev/null; echo "${ID:-}")"
    fi
    if [ "$OS_ID" = "ubuntu" ]; then
        echo -e "${CYAN}Installing AmneziaWG (official PPA ppa:amnezia/ppa, best effort)...${NC}"
        if ! command -v add-apt-repository >/dev/null 2>&1; then
            apt-get install -y -q software-properties-common || true
        fi
        if command -v add-apt-repository >/dev/null 2>&1; then
            add-apt-repository -y ppa:amnezia/ppa >/dev/null 2>&1 || echo -e "${YELLOW}[Warning] Could not add ppa:amnezia/ppa; AmneziaWG tools/module will be missing until installed manually.${NC}"
            apt-get update -y -q || true
            apt-get install -y -q "linux-headers-$(uname -r)" || true
            apt-get install -y -q amneziawg-tools amneziawg-dkms || echo -e "${YELLOW}[Warning] amneziawg-tools/amneziawg-dkms install failed (PPA/DKMS/headers); the panel will still start and report AmneziaWG as not installed.${NC}"
        else
            echo -e "${YELLOW}[Warning] add-apt-repository unavailable; skipping AmneziaWG install. The panel will report it honestly.${NC}"
        fi
    else
        echo -e "${YELLOW}[Warning] AmneziaWG auto-install only supports Ubuntu (official PPA ppa:amnezia/ppa); detected '${OS_ID:-unknown}'. Install amneziawg-tools + the amneziawg kernel module manually if you want the AmneziaWG engine.${NC}"
    fi
    if command -v awg >/dev/null 2>&1 && modprobe amneziawg >/dev/null 2>&1; then
        AWG_OK=true
    fi
fi
if [ "$AWG_OK" = "true" ]; then
    echo -e "${GREEN}AmneziaWG ready: $(awg --version 2>/dev/null | head -n 1), kernel module loaded.${NC}"
else
    echo -e "${YELLOW}[Warning] AmneziaWG is NOT ready (awg tool and/or amneziawg kernel module missing). The panel starts normally; AmneziaWG users cannot connect until the tools + module are installed (Ubuntu: ppa:amnezia/ppa) and the UDP port is open in the provider firewall. The panel diagnostics report this honestly.${NC}"
fi

echo -e "${CYAN}Step 2/5: Installing Node.js (v20 LTS)...${NC}"
if ! command -v node &> /dev/null || [ "$(node -v | cut -d'.' -f1 | tr -d 'v')" -lt 18 ]; then
    curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
    apt-get install -y nodejs
fi
echo -e "${GREEN}Node.js version:${NC} $(node -v) / npm: $(npm -v)"

echo -e "${CYAN}Step 3/5: Installing AnyTLS Server binary (anytls-go)...${NC}"
mkdir -p /usr/local/bin
INSTALLED_ANYTLS=false

# anytls-go v0.0.13 is the latest official release (verified 2026-12-17).
RELEASE_TAG="v0.0.13"
RELEASE_VER="0.0.13"
RELEASE_URL="https://github.com/anytls/anytls-go/releases/download/${RELEASE_TAG}/anytls_${RELEASE_VER}_linux_${ARCH}.zip"

echo "Downloading AnyTLS server package for linux/${ARCH}..."
echo "Source: ${RELEASE_URL}"

if curl -fsSL "$RELEASE_URL" -o /tmp/anytls-prebuilt.zip; then
    # Verify integrity against the known GitHub release digest. A mismatch
    # aborts the install: never run an unverified binary.
    echo "Verifying SHA-256 checksum..."
    if ! echo "${EXPECTED_SHA256}  /tmp/anytls-prebuilt.zip" | sha256sum -c -; then
        echo -e "${RED}[Error] SHA-256 checksum mismatch for anytls_${RELEASE_VER}_linux_${ARCH}.zip!${NC}"
        echo -e "${RED}Aborting installation. The downloaded file may be corrupted or tampered with.${NC}"
        rm -f /tmp/anytls-prebuilt.zip
        exit 1
    fi
    echo -e "${GREEN}Checksum verified.${NC}"

    mkdir -p /tmp/anytls-unzip
    unzip -q -o /tmp/anytls-prebuilt.zip -d /tmp/anytls-unzip
    if [ -f "/tmp/anytls-unzip/anytls-server" ]; then
        # Back up the previous binary for rollback before replacing it.
        BACKUP_STAMP=$(date +%Y%m%d%H%M%S)
        if [ -f /usr/local/bin/anytls-server ]; then
            cp -a /usr/local/bin/anytls-server "/usr/local/bin/anytls-server.bak-${BACKUP_STAMP}"
            echo "Previous anytls-server backed up to /usr/local/bin/anytls-server.bak-${BACKUP_STAMP}"
        fi
        if [ -f /usr/local/bin/anytls-client ]; then
            cp -a /usr/local/bin/anytls-client "/usr/local/bin/anytls-client.bak-${BACKUP_STAMP}"
        fi
        mv -f /tmp/anytls-unzip/anytls-server /usr/local/bin/anytls-server
        chmod +x /usr/local/bin/anytls-server
        if [ -f "/tmp/anytls-unzip/anytls-client" ]; then
            mv -f /tmp/anytls-unzip/anytls-client /usr/local/bin/anytls-client
            chmod +x /usr/local/bin/anytls-client
        fi
        INSTALLED_ANYTLS=true
        # anytls-go has no -version flag; record the pinned version so
        # panel diagnostics never report "unknown" (1.2.20).
        printf '%s\n' "${RELEASE_TAG}" > /usr/local/bin/anytls-server.version
        echo -e "${GREEN}Official AnyTLS ${RELEASE_TAG} (${ARCH}) installed to /usr/local/bin/anytls-server${NC}"
    fi
    rm -rf /tmp/anytls-prebuilt.zip /tmp/anytls-unzip
fi

# Fallback: compile from source only when the download itself failed
# (never on checksum mismatch, which aborts above).
if [ "$INSTALLED_ANYTLS" = false ]; then
    echo "Pre-built binary download was unsuccessful. Compiling anytls-go from official source repository..."
    if ! command -v go &> /dev/null; then
        echo "Installing Go 1.24.0 for linux/${ARCH}..."
        GO_TAR="go1.24.0.linux-${ARCH}.tar.gz"
        wget -q "https://go.dev/dl/${GO_TAR}" -O "/tmp/${GO_TAR}"
        rm -rf /usr/local/go && tar -C /usr/local -xzf "/tmp/${GO_TAR}"
        rm -f "/tmp/${GO_TAR}"
        export PATH=/usr/local/go/bin:$PATH
        if ! grep -q "/usr/local/go/bin" /etc/profile; then
            echo 'export PATH=$PATH:/usr/local/go/bin' >> /etc/profile
        fi
    fi
    export PATH=/usr/local/go/bin:$PATH

    ANYTLS_BUILD_DIR="/tmp/anytls-build"
    rm -rf "$ANYTLS_BUILD_DIR"
    git clone --depth 1 https://github.com/anytls/anytls-go "$ANYTLS_BUILD_DIR"

    (
        cd "$ANYTLS_BUILD_DIR"
        go build -o /usr/local/bin/anytls-server ./cmd/server
        go build -o /usr/local/bin/anytls-client ./cmd/client
        chmod +x /usr/local/bin/anytls-server /usr/local/bin/anytls-client
    )
    rm -rf "$ANYTLS_BUILD_DIR"
    echo -e "${GREEN}AnyTLS Server binary compiled and installed to /usr/local/bin/anytls-server${NC}"
fi

# Hysteria2 core (1.1.0 multi-protocol branch, step 1): official
# HyNetworks/hysteria binary, pinned + checksum-verified like anytls-go.
# A failed download keeps any existing hysteria binary and warns loudly;
# a checksum mismatch aborts (never run an unverified binary).
HYSTERIA_TAG="app/v2.14.1"
HYSTERIA_URL="https://github.com/HyNetworks/hysteria/releases/download/${HYSTERIA_TAG}/hysteria-linux-${ARCH}"
echo "Downloading Hysteria2 core v2.14.1 for linux/${ARCH}..."
echo "Source: ${HYSTERIA_URL}"
if curl -fsSL "$HYSTERIA_URL" -o /tmp/hysteria-prebuilt; then
    echo "Verifying Hysteria2 SHA-256 checksum..."
    if ! echo "${HYSTERIA_SHA256}  /tmp/hysteria-prebuilt" | sha256sum -c -; then
        echo -e "${RED}[Error] SHA-256 checksum mismatch for hysteria-linux-${ARCH} v2.14.1!${NC}"
        echo -e "${RED}Aborting installation. The downloaded file may be corrupted or tampered with.${NC}"
        rm -f /tmp/hysteria-prebuilt
        exit 1
    fi
    echo -e "${GREEN}Hysteria2 checksum verified.${NC}"
    if [ -f /usr/local/bin/hysteria ]; then
        cp -a /usr/local/bin/hysteria "/usr/local/bin/hysteria.bak-$(date +%Y%m%d%H%M%S)"
    fi
    mv -f /tmp/hysteria-prebuilt /usr/local/bin/hysteria
    chmod +x /usr/local/bin/hysteria
    echo -e "${GREEN}Official Hysteria2 v2.14.1 (${ARCH}) installed to /usr/local/bin/hysteria${NC}"
else
    rm -f /tmp/hysteria-prebuilt
    if [ -x /usr/local/bin/hysteria ]; then
        echo -e "${YELLOW}[Warning] Hysteria2 download failed; keeping the existing /usr/local/bin/hysteria.${NC}"
    else
        echo -e "${YELLOW}[Warning] Hysteria2 download failed; AnyTLS still works, Hysteria2 configs need the binary. Re-run the update to retry.${NC}"
    fi
fi

# Xray core (1.1.6, VLESS Reality): official XTLS/Xray-core release zip,
# pinned + checksum-verified. Failed download keeps any existing binary.
XRAY_TAG="v26.11.9"
XRAY_URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_TAG}/${XRAY_ASSET}"
echo "Downloading Xray core ${XRAY_TAG} for linux/${ARCH}..."
echo "Source: ${XRAY_URL}"
if curl -fsSL "$XRAY_URL" -o /tmp/xray-prebuilt.zip; then
    echo "Verifying Xray SHA-256 checksum..."
    if ! echo "${XRAY_SHA256}  /tmp/xray-prebuilt.zip" | sha256sum -c -; then
        echo -e "${RED}[Error] SHA-256 checksum mismatch for ${XRAY_ASSET} ${XRAY_TAG}!${NC}"
        rm -f /tmp/xray-prebuilt.zip
        exit 1
    fi
    rm -rf /tmp/xray-extract && mkdir -p /tmp/xray-extract
    unzip -o -q /tmp/xray-prebuilt.zip xray geoip.dat geosite.dat -d /tmp/xray-extract
    if [ -f /usr/local/bin/xray ]; then
        cp -a /usr/local/bin/xray "/usr/local/bin/xray.bak-$(date +%Y%m%d%H%M%S)"
    fi
    mv -f /tmp/xray-extract/xray /usr/local/bin/xray
    chmod +x /usr/local/bin/xray
    mkdir -p /usr/local/share/xray
    mv -f /tmp/xray-extract/geoip.dat /tmp/xray-extract/geosite.dat /usr/local/share/xray/ 2>/dev/null || true
    rm -rf /tmp/xray-extract /tmp/xray-prebuilt.zip
    echo -e "${GREEN}Official Xray ${XRAY_TAG} (${ARCH}) installed to /usr/local/bin/xray${NC}"
else
    rm -f /tmp/xray-prebuilt.zip
    if [ -x /usr/local/bin/xray ]; then
        echo -e "${YELLOW}[Warning] Xray download failed; keeping the existing /usr/local/bin/xray.${NC}"
    else
        echo -e "${YELLOW}[Warning] Xray download failed; VLESS Reality configs need the binary. Re-run the update to retry.${NC}"
    fi
fi

# sing-box core (1.1.9 Trojan + Shadowsocks 2022, 1.2.1 TUIC): official
# SagerNet/sing-box release tarball, pinned + checksum-verified.
SINGBOX_TAG="v1.14.9"
SINGBOX_ASSET="sing-box-1.14.9-linux-${ARCH}.tar.gz"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/${SINGBOX_TAG}/${SINGBOX_ASSET}"
echo "Downloading sing-box core ${SINGBOX_TAG} for linux/${ARCH}..."
echo "Source: ${SINGBOX_URL}"
if curl -fsSL "$SINGBOX_URL" -o /tmp/singbox-prebuilt.tar.gz; then
    echo "Verifying sing-box SHA-256 checksum..."
    if ! echo "${SINGBOX_SHA256}  /tmp/singbox-prebuilt.tar.gz" | sha256sum -c -; then
        echo -e "${RED}[Error] SHA-256 checksum mismatch for ${SINGBOX_ASSET} ${SINGBOX_TAG}!${NC}"
        rm -f /tmp/singbox-prebuilt.tar.gz
        exit 1
    fi
    rm -rf /tmp/singbox-extract && mkdir -p /tmp/singbox-extract
    tar -xzf /tmp/singbox-prebuilt.tar.gz -C /tmp/singbox-extract --strip-components=1 sing-box-1.14.9-linux-${ARCH}/sing-box
    if [ -f /usr/local/bin/sing-box ]; then
        cp -a /usr/local/bin/sing-box "/usr/local/bin/sing-box.bak-$(date +%Y%m%d%H%M%S)"
    fi
    mv -f /tmp/singbox-extract/sing-box /usr/local/bin/sing-box
    chmod +x /usr/local/bin/sing-box
    rm -rf /tmp/singbox-extract /tmp/singbox-prebuilt.tar.gz
    echo -e "${GREEN}Official sing-box ${SINGBOX_TAG} (${ARCH}) installed to /usr/local/bin/sing-box${NC}"
else
    rm -f /tmp/singbox-prebuilt.tar.gz
    if [ -x /usr/local/bin/sing-box ]; then
        echo -e "${YELLOW}[Warning] sing-box download failed; keeping the existing /usr/local/bin/sing-box.${NC}"
    else
        echo -e "${YELLOW}[Warning] sing-box download failed; Trojan/SS2022/TUIC configs need the binary. Re-run the update to retry.${NC}"
    fi
fi

# Location outbounds (1.2.13): Tor + Psiphon sidecars. Both installs are
# best-effort and NON-FATAL: a failure warns loudly, the panel still
# installs/starts, and the outbound status reports the binary as missing.
# Tor comes from the OFFICIAL Tor Project apt repository; the packaged
# tor@default instance is disabled because the panel spawns its own
# per-country instances (local SOCKS5 only, ExitNodes pinned).
TOR_OK=false
echo -e "${CYAN}Installing Tor (official Tor Project repository, best effort)...${NC}"
TOR_CODENAME=""
if [ -r /etc/os-release ]; then
    TOR_CODENAME="$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")"
fi
if [ -n "$TOR_CODENAME" ]; then
    apt-get install -y -q apt-transport-https gpg >/dev/null 2>&1 || true
    if wget -qO- https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc 2>/dev/null | gpg --dearmor > /usr/share/keyrings/tor-archive-keyring.gpg 2>/dev/null; then
        printf 'deb [signed-by=/usr/share/keyrings/tor-archive-keyring.gpg] https://deb.torproject.org/torproject.org %s main\n' "$TOR_CODENAME" > /etc/apt/sources.list.d/tor.list
        apt-get update -y -q >/dev/null 2>&1 || true
        if apt-get install -y -q tor deb.torproject.org-keyring; then
            TOR_OK=true
        else
            echo -e "${RED}[Warning] Tor install from deb.torproject.org failed (codename '${TOR_CODENAME}'). The panel will start and report Tor as not installed; Tor outbounds stay down until Tor is installed.${NC}"
        fi
    else
        echo -e "${RED}[Warning] Could not fetch the Tor Project signing key; skipping Tor install. The panel will report Tor as not installed.${NC}"
    fi
else
    echo -e "${RED}[Warning] Could not detect the distro codename; skipping Tor install from deb.torproject.org. The panel will report Tor as not installed.${NC}"
fi
if command -v tor >/dev/null 2>&1; then
    TOR_OK=true
    # The panel manages its own instances; never run the packaged one.
    systemctl disable --now tor@default.service >/dev/null 2>&1 || true
    systemctl stop tor@default.service >/dev/null 2>&1 || true
    echo -e "${GREEN}Tor ready: $(tor --version 2>/dev/null | head -n 1) (tor@default disabled; panel spawns per-country instances)${NC}"
else
    echo -e "${RED}[Warning] Tor is NOT installed. The panel starts normally; Tor location outbounds report 'binary not installed' until Tor is installed from deb.torproject.org.${NC}"
fi

# Psiphon (1.2.13): official psiphon-tunnel-core, pinned + SHA-256.
# amd64 uses the official prebuilt ConsoleClient from
# Psiphon-Labs/psiphon-tunnel-core-binaries at a pinned commit.
# arm64 has no official prebuilt ConsoleClient, so it is built from the
# official source at the pinned v2.0.44 tag (commit verified) with a
# pinned, checksum-verified Go toolchain in a temp dir. Any failure is
# non-fatal with a loud warning; an existing binary is kept.
PSIPHON_OK=false
PSIPHON_BIN="/usr/local/bin/psiphon-tunnel-core"
echo -e "${CYAN}Installing Psiphon tunnel core (official, pinned, best effort)...${NC}"
if [ "$ARCH" = "amd64" ]; then
    PSIPHON_COMMIT="5ef8dc79dc7cb19b0db998bbe6c595e856f49439"
    PSIPHON_URL="https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/${PSIPHON_COMMIT}/linux/psiphon-tunnel-core-x86_64"
    # SHA-256 of linux/psiphon-tunnel-core-x86_64 at that commit (verified 2026-12-18).
    PSIPHON_SHA256="1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb"
    if curl -fsSL "$PSIPHON_URL" -o /tmp/psiphon-prebuilt; then
        if echo "${PSIPHON_SHA256}  /tmp/psiphon-prebuilt" | sha256sum -c - >/dev/null 2>&1; then
            if [ -f "$PSIPHON_BIN" ]; then cp -a "$PSIPHON_BIN" "${PSIPHON_BIN}.bak-$(date +%Y%m%d%H%M%S)"; fi
            mv -f /tmp/psiphon-prebuilt "$PSIPHON_BIN"
            chmod +x "$PSIPHON_BIN"
            PSIPHON_OK=true
            echo -e "${GREEN}Official Psiphon tunnel core (amd64, pinned ${PSIPHON_COMMIT}) installed to ${PSIPHON_BIN}${NC}"
        else
            rm -f /tmp/psiphon-prebuilt
            echo -e "${RED}[Warning] Psiphon SHA-256 checksum mismatch; refusing the download. The panel will report Psiphon as not installed (existing binary kept).${NC}"
        fi
    else
        rm -f /tmp/psiphon-prebuilt
        echo -e "${RED}[Warning] Psiphon download failed. The panel will start and report Psiphon as not installed (existing binary kept).${NC}"
    fi
else
    PSIPHON_TAG="v2.0.44"
    PSIPHON_SRC_COMMIT="97c7eb11de4e7f5ebb3cfe7ee4c823764ca6aa21"
    GO_TARBALL="go1.27.5.linux-arm64.tar.gz"
    GO_SHA256="6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb"
    PSIPHON_BUILD_DIR="$(mktemp -d /tmp/psiphon-build.XXXXXX)"
    if curl -fsSL "https://go.dev/dl/${GO_TARBALL}" -o "${PSIPHON_BUILD_DIR}/${GO_TARBALL}" \
        && echo "${GO_SHA256}  ${PSIPHON_BUILD_DIR}/${GO_TARBALL}" | sha256sum -c - >/dev/null 2>&1 \
        && tar -xzf "${PSIPHON_BUILD_DIR}/${GO_TARBALL}" -C "$PSIPHON_BUILD_DIR" \
        && git clone --depth 1 --branch "$PSIPHON_TAG" https://github.com/Psiphon-Labs/psiphon-tunnel-core.git "${PSIPHON_BUILD_DIR}/src" >/dev/null 2>&1 \
        && [ "$(git -C "${PSIPHON_BUILD_DIR}/src" rev-parse HEAD)" = "$PSIPHON_SRC_COMMIT" ]; then
        echo "Building Psiphon ConsoleClient ${PSIPHON_TAG} for linux/arm64 (official source, pinned commit)..."
        if (cd "${PSIPHON_BUILD_DIR}/src" && CGO_ENABLED=0 GOTOOLCHAIN=local GOPATH="${PSIPHON_BUILD_DIR}/gopath" GOCACHE="${PSIPHON_BUILD_DIR}/gocache" "${PSIPHON_BUILD_DIR}/go/bin/go" build -trimpath -o "${PSIPHON_BUILD_DIR}/psiphon-tunnel-core" ./ConsoleClient); then
            if [ -f "$PSIPHON_BIN" ]; then cp -a "$PSIPHON_BIN" "${PSIPHON_BIN}.bak-$(date +%Y%m%d%H%M%S)"; fi
            mv -f "${PSIPHON_BUILD_DIR}/psiphon-tunnel-core" "$PSIPHON_BIN"
            chmod +x "$PSIPHON_BIN"
            PSIPHON_OK=true
            echo -e "${GREEN}Psiphon tunnel core ${PSIPHON_TAG} (arm64, built from official pinned source) installed to ${PSIPHON_BIN}${NC}"
        else
            echo -e "${RED}[Warning] Psiphon arm64 build failed. The panel will start and report Psiphon as not installed (existing binary kept).${NC}"
        fi
    else
        echo -e "${RED}[Warning] Psiphon arm64 source/toolchain download or verification failed. The panel will start and report Psiphon as not installed (existing binary kept).${NC}"
    fi
    rm -rf "$PSIPHON_BUILD_DIR"
fi
if [ "$PSIPHON_OK" != "true" ] && [ -x "$PSIPHON_BIN" ]; then
    echo -e "${YELLOW}[Warning] Keeping the existing ${PSIPHON_BIN}.${NC}"
    PSIPHON_OK=true
fi
if [ "$PSIPHON_OK" != "true" ]; then
    echo -e "${RED}[Warning] Psiphon is NOT installed. The panel starts normally; Psiphon location outbounds report 'binary not installed' until the update succeeds.${NC}"
fi

# 1.2.41: build in the staging source FIRST, while the running panel is
# still up. If npm/build fails here (OOM/network), the script exits and
# the old panel keeps serving; nothing has been stopped or overwritten.
STAGED_BUILD=false
if [ "$SOURCE_DIR" != "$INSTALL_DIR" ] && [ -f "$SOURCE_DIR/package.json" ]; then
    echo -e "${CYAN}Building panel in staging (running panel stays up until the build succeeds)...${NC}"
    (
        cd "$SOURCE_DIR"
        if [ -f package-lock.json ]; then
            npm ci --no-audit --no-fund
        else
            npm install --no-audit --no-fund
        fi
        NODE_OPTIONS="--max-old-space-size=640" VITE_STANDALONE=true npm run build
    )
    if [ ! -f "$SOURCE_DIR/dist/server.cjs" ]; then
        echo -e "${RED}[Error] Staging build produced no dist/server.cjs; aborting with the running panel untouched.${NC}"
        exit 1
    fi
    STAGED_BUILD=true
    echo -e "${GREEN}Staging build OK.${NC}"
fi

# Setup Panel Directory. Existing data is always preserved: it is backed up
# before copying new code over the install directory and restored after.
echo -e "${CYAN}Step 4/5: Setting up TipUI in ${INSTALL_DIR}...${NC}"
mkdir -p "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR/data"
chmod 700 "$INSTALL_DIR/data"

DATA_BACKUP_DIR=""
if [ "$EXISTING_DATA" = true ]; then
    DATA_BACKUP_DIR="/opt/anytls-panel-backups/pre-install-$(date +%Y%m%d%H%M%S)"
    mkdir -p "$DATA_BACKUP_DIR"
    chmod 700 "$DATA_BACKUP_DIR"
    if [ -n "$LEGACY_DATA_FILE" ]; then
        mkdir -p "$DATA_BACKUP_DIR/legacy-data"
        cp -a "$(dirname "$LEGACY_DATA_FILE")/." "$DATA_BACKUP_DIR/legacy-data/"
        cp -a "$LEGACY_DATA_FILE" "$INSTALL_DIR/data/config.json"
        chmod 600 "$INSTALL_DIR/data/config.json"
        echo "Legacy data backed up to ${DATA_BACKUP_DIR}/legacy-data and migrated to ${INSTALL_DIR}/data/config.json"
    else
        cp -a "$INSTALL_DIR/data" "$DATA_BACKUP_DIR/data"
        echo "Existing data backed up to ${DATA_BACKUP_DIR}/data"
    fi
    if [ -f /etc/systemd/system/anytls-panel.service ]; then
        cp -a /etc/systemd/system/anytls-panel.service "$DATA_BACKUP_DIR/anytls-panel.service"
    fi
    if [ -f "$INSTALL_DIR/.env" ]; then
        cp -a "$INSTALL_DIR/.env" "$DATA_BACKUP_DIR/.env"
    fi

    # Validate the data we are about to preserve. A corrupt file must abort
    # the update untouched (backup above), never be silently overwritten.
    if ! node -e '
const fs = require("fs");
const data = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (!data || typeof data !== "object" || !Array.isArray(data.configs) ||
    !data.admin || typeof data.admin.username !== "string") {
  console.error("config.json structure is invalid");
  process.exit(1);
}
console.log(`Existing data validated: ${data.configs.length} config(s), panelPort=${data.panelPort || "?"}`);
' "$INSTALL_DIR/data/config.json"; then
        echo -e "${RED}[Error] Existing ${INSTALL_DIR}/data/config.json is not valid JSON/structure.${NC}"
        echo -e "${RED}Update aborted before replacing anything. Backup: ${DATA_BACKUP_DIR}${NC}"
        echo -e "${RED}Fix or restore the data file, then run the installer again.${NC}"
        exit 1
    fi

    # Stop the old panel before replacing its files so its watchdog cannot
    # rewrite data or respawn tunnels mid-update. Same unit name is reused
    # and restarted at the end; nothing is uninstalled or deleted.
    if command -v systemctl &> /dev/null && systemctl is-active --quiet anytls-panel 2>/dev/null; then
        echo "Stopping running anytls-panel service for the update (it will be restarted)..."
        systemctl stop anytls-panel || true
        PANEL_STOPPED_BY_INSTALLER=true
    fi
fi

# Copy the resolved source (fresh clone or a real checkout, never the
# install directory itself) over the install dir, preserving data/.
copy_panel_files() {
    local src="$1"
    (cd "$src" && tar --exclude=./data --exclude=./node_modules --exclude=./.git -cf - .) \
        | (cd "$INSTALL_DIR" && tar -xf -)
}
echo "Copying panel files from $SOURCE_DIR to $INSTALL_DIR..."
copy_panel_files "$SOURCE_DIR"
# Swap in the staged node_modules (local copy only, no network after stop).
if [ "$STAGED_BUILD" = true ] && [ -d "$SOURCE_DIR/node_modules" ]; then
    rm -rf "$INSTALL_DIR/node_modules.new"
    cp -a "$SOURCE_DIR/node_modules" "$INSTALL_DIR/node_modules.new"
    rm -rf "$INSTALL_DIR/node_modules"
    mv "$INSTALL_DIR/node_modules.new" "$INSTALL_DIR/node_modules"
fi
[ -n "$FRESH_CLONE_DIR" ] && rm -rf "$FRESH_CLONE_DIR" || true

if [ ! -f "$INSTALL_DIR/package.json" ]; then
    echo -e "${RED}[Error] package.json could not be prepared in $INSTALL_DIR!${NC}"
    echo "Clone the panel first: git clone https://github.com/${CLEAN_REPO}.git ${INSTALL_DIR}"
    exit 1
fi

# Restore preserved data if the copy step touched it.
if [ -n "$DATA_BACKUP_DIR" ] && [ -f "$DATA_BACKUP_DIR/data/config.json" ] && [ ! -f "$INSTALL_DIR/data/config.json" ]; then
    cp -a "$DATA_BACKUP_DIR/data/." "$INSTALL_DIR/data/"
    echo "Existing data restored."
fi
mkdir -p "$INSTALL_DIR/data"
chmod 700 "$INSTALL_DIR/data"

cd "$INSTALL_DIR"
if [ "$STAGED_BUILD" = true ]; then
    echo "Dependencies already staged and swapped in; skipping npm in install dir."
else
    echo "Installing panel dependencies..."
    if [ -f package-lock.json ]; then
        npm ci --no-audit --no-fund
    else
        npm install --no-audit --no-fund
    fi
fi

# Write initial credentials and config if it does not already exist.
# The admin password is hashed with scrypt (same parameters as server/core.ts)
# and mustChangePassword is true so it is changed on first login.
CONFIG_FILE="$INSTALL_DIR/data/config.json"
if [ ! -f "$CONFIG_FILE" ]; then
    ADMIN_USER="$ADMIN_USER" ADMIN_PASS="$ADMIN_PASS" PANEL_PORT="$PANEL_PORT" SERVER_IP="$SERVER_IP" \
    node -e '
const fs = require("fs");
const crypto = require("crypto");
const salt = crypto.randomBytes(16);
const hash = crypto.scryptSync(process.env.ADMIN_PASS, salt, 64, {
  N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024,
});
const data = {
  admin: {
    username: process.env.ADMIN_USER,
    passwordHash: hash.toString("hex"),
    salt: salt.toString("hex"),
    passwordAlgo: "scrypt",
    mustChangePassword: true,
  },
  panelPort: parseInt(process.env.PANEL_PORT, 10),
  serverIp: process.env.SERVER_IP,
  isStandalone: true,
  publicHost: "",
  panelBasePath: "",
  ssl: { domain: "", provider: "caddy", status: "none", expiresAt: null, lastError: null, updatedAt: "" },
  settings: { firewallAuto: false, trafficAccounting: true },
  configs: [],
  auditLog: [],
};
fs.writeFileSync(process.argv[1], JSON.stringify(data, null, 2), { encoding: "utf8", mode: 0o600 });
' "$CONFIG_FILE"
else
    # Existing config: refresh port/IP/standalone flag and fill new defaults,
    # but never touch credentials or configs. Domain-HTTPS installs are
    # migrated to the x-ui layout (1.0.5): secret path (generated when
    # empty), public TLS port = panel port, internal backend port.
    PANEL_PORT="$PANEL_PORT" SERVER_IP="$SERVER_IP" node -e '
const fs = require("fs");
const crypto = require("crypto");
const file = process.argv[1];
const data = JSON.parse(fs.readFileSync(file, "utf8"));
const port = parseInt(process.env.PANEL_PORT, 10);
if (port > 0) data.panelPort = port;
if (process.env.SERVER_IP) data.serverIp = process.env.SERVER_IP;
data.isStandalone = true;
if (typeof data.publicHost !== "string") data.publicHost = "";
if (typeof data.panelBasePath !== "string") data.panelBasePath = "";
if (!data.ssl || typeof data.ssl !== "object") {
  data.ssl = { domain: "", provider: "caddy", status: "none", httpsPort: null, expiresAt: null, lastError: null, updatedAt: "" };
}
if (!data.settings || typeof data.settings !== "object") {
  data.settings = { firewallAuto: false, trafficAccounting: true };
}
if (!Array.isArray(data.auditLog)) data.auditLog = [];
const sslActive = data.ssl.domain && (data.ssl.status === "active" || data.ssl.status === "pending");
if (sslActive) {
  if (!data.panelBasePath) {
    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    const bytes = crypto.randomBytes(12);
    data.panelBasePath = "/tip-" + [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
    console.log(`Secret panel path generated for domain HTTPS: ${data.panelBasePath}`);
  }
  if (!data.ssl.httpsPort) data.ssl.httpsPort = data.panelPort;
  const used = new Set([80, 443, data.ssl.httpsPort, ...(data.configs || []).map((c) => c.port)]);
  if (!data.panelBackendPort || data.panelBackendPort === data.ssl.httpsPort) {
    let backend = null;
    for (const o of [10000, -10000, 20000, -20000, 30000, 12345, -12345]) {
      const c = data.ssl.httpsPort + o;
      if (c >= 1024 && c <= 65535 && !used.has(c)) { backend = c; break; }
    }
    if (!backend) { for (let c = 20000; c <= 65535; c++) { if (!used.has(c)) { backend = c; break; } } }
    data.panelBackendPort = backend;
  }
}
fs.writeFileSync(file, JSON.stringify(data, null, 2), "utf8");
' "$CONFIG_FILE"
fi
chmod 600 "$CONFIG_FILE"
chmod 700 "$INSTALL_DIR/data"

# Domain-HTTPS layout (x-ui style): when SSL is active the panel process
# listens on the internal backend port (localhost) and Caddy owns the
# public panel port with TLS. Read the preserved layout for the unit,
# health check and final report.
SSL_DOMAIN=""; SSL_STATUS=""; SSL_PROVIDER=""; SECRET_PATH=""; HTTPS_PORT=""; BACKEND_PORT=""
if [ -f "$CONFIG_FILE" ]; then
    eval "$(CONFIG_FILE="$CONFIG_FILE" node -e '
const fs = require("fs");
try {
  const d = JSON.parse(fs.readFileSync(process.env.CONFIG_FILE, "utf8"));
  const clean = (v) => String(v ?? "").replace(/[^A-Za-z0-9._:\/-]/g, "");
  console.log(`SSL_DOMAIN="${clean(d.ssl?.domain)}"`);
  console.log(`SSL_STATUS="${clean(d.ssl?.status)}"`);
  console.log(`SSL_PROVIDER="${clean(d.ssl?.provider)}"`);
  console.log(`SECRET_PATH="${clean(d.panelBasePath)}"`);
  console.log(`HTTPS_PORT="${clean(d.ssl?.httpsPort || d.panelPort)}"`);
  console.log(`BACKEND_PORT="${clean(d.panelBackendPort)}"`);
} catch {}
' 2>/dev/null || true)"
fi
SSL_ACTIVE=false
if [ -n "$SSL_DOMAIN" ] && { [ "$SSL_STATUS" = "active" ] || [ "$SSL_STATUS" = "pending" ]; } && [ -n "$BACKEND_PORT" ]; then
    SSL_ACTIVE=true
fi
LISTEN_PORT="$PANEL_PORT"
if [ "$SSL_ACTIVE" = true ]; then LISTEN_PORT="$BACKEND_PORT"; fi

# Ensure standalone environment variables before build
cat > "$INSTALL_DIR/.env" <<EOF
STANDALONE_PANEL=true
VITE_STANDALONE=true
EOF
chmod 600 "$INSTALL_DIR/.env"

if [ "$STAGED_BUILD" = true ]; then
    echo "Panel assets already built in staging and copied; skipping rebuild."
else
    echo "Building panel assets and production server..."
    NODE_OPTIONS="--max-old-space-size=640" VITE_STANDALONE=true npm run build
fi

# Install the tip-ui management menu into PATH (anytls stays as an alias)
if [ -f "$INSTALL_DIR/bin/tip-ui" ]; then
    cp -f "$INSTALL_DIR/bin/tip-ui" /usr/local/bin/tip-ui
    chmod +x /usr/local/bin/tip-ui
    ln -sf tip-ui /usr/local/bin/anytls
    echo -e "${GREEN}Terminal menu installed:${NC} Run ${CYAN}tip-ui${NC} anytime to manage the panel"
fi

# Allow panel port in UFW firewall if active
if command -v ufw &> /dev/null; then
    ufw allow ${PANEL_PORT}/tcp >/dev/null 2>&1 || true
    if [ "$SSL_ACTIVE" = true ]; then
        ufw allow 80/tcp >/dev/null 2>&1 || true
        ufw allow 443/tcp >/dev/null 2>&1 || true
        ufw allow ${HTTPS_PORT}/tcp >/dev/null 2>&1 || true
    fi
fi

# Step 5: Setup systemd service
echo -e "${CYAN}Step 5/5: Configuring systemd service...${NC}"
NODE_BIN=$(command -v node || echo /usr/bin/node)
SERVICE_FILE="/etc/systemd/system/anytls-panel.service"
EXISTING_BIND=""
if [ "$SSL_ACTIVE" = true ]; then
    EXISTING_BIND="Environment=PANEL_BIND=127.0.0.1"
elif [ -f "$SERVICE_FILE" ]; then
    EXISTING_BIND=$(grep -o 'Environment=PANEL_BIND=[^ ]*' "$SERVICE_FILE" | head -n 1 || true)
fi
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=TipsTopNetwork AnyTLS Web Management Panel
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
ExecStart=${NODE_BIN} ${INSTALL_DIR}/dist/server.cjs
Restart=always
RestartSec=3
LimitNOFILE=65535
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Environment=NODE_ENV=production
Environment=PORT=${LISTEN_PORT}
Environment=DATA_DIR=${INSTALL_DIR}/data
Environment=STANDALONE_PANEL=true
Environment=VITE_STANDALONE=true
${EXISTING_BIND}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable anytls-panel
systemctl restart anytls-panel
PANEL_RESTARTED=true

# Refresh the managed Caddy site to the x-ui layout (443 = subscription
# only, httpsPort = full panel via internal backend) and reload it.
if [ "$SSL_ACTIVE" = true ] && command -v caddy &> /dev/null; then
    CADDY_SITE_FILE="/etc/caddy/conf.d/anytls-panel.caddy"
    mkdir -p "$(dirname "$CADDY_SITE_FILE")"
    CERT_LINE=""
    case "$SSL_PROVIDER" in
        cloudflare|certbot) CERT_LINE=$(printf '\ttls /etc/letsencrypt/live/%s/fullchain.pem /etc/letsencrypt/live/%s/privkey.pem' "$SSL_DOMAIN" "$SSL_DOMAIN") ;;
        acme-ip) CERT_LINE=$(printf '\ttls /etc/anytls-panel/ip-cert/fullchain.pem /etc/anytls-panel/ip-cert/key.pem') ;;
    esac
    if [ "$HTTPS_PORT" = "443" ]; then
        {
            echo "# Managed by TipsTopNetwork TipUI (tip-ui). Do not edit by hand."
            echo "${SSL_DOMAIN} {"
            [ -n "$CERT_LINE" ] && echo "$CERT_LINE"
            printf '\tencode gzip\n'
            printf '\treverse_proxy 127.0.0.1:%s {\n' "$BACKEND_PORT"
            printf '\t\theader_up X-Forwarded-Proto {scheme}\n'
            printf '\t}\n'
            echo "}"
        } > "$CADDY_SITE_FILE"
    else
        {
            echo "# Managed by TipsTopNetwork TipUI (tip-ui). Do not edit by hand."
            echo "${SSL_DOMAIN} {"
            [ -n "$CERT_LINE" ] && echo "$CERT_LINE"
            printf '\tencode gzip\n'
            printf '\t@sub path /sub/* /api/sub/* /api/system-info\n'
            printf '\thandle @sub {\n'
            printf '\t\treverse_proxy 127.0.0.1:%s {\n' "$BACKEND_PORT"
            printf '\t\t\theader_up X-Forwarded-Proto {scheme}\n'
            printf '\t\t}\n'
            printf '\t}\n'
            printf '\thandle {\n'
            printf '\t\trespond "Not found" 404\n'
            printf '\t}\n'
            echo "}"
            echo ""
            echo "${SSL_DOMAIN}:${HTTPS_PORT} {"
            [ -n "$CERT_LINE" ] && echo "$CERT_LINE"
            printf '\tencode gzip\n'
            printf '\treverse_proxy 127.0.0.1:%s {\n' "$BACKEND_PORT"
            printf '\t\theader_up X-Forwarded-Proto {scheme}\n'
            printf '\t}\n'
            echo "}"
        } > "$CADDY_SITE_FILE"
    fi
    systemctl reload caddy 2>/dev/null || systemctl restart caddy 2>/dev/null || true
fi

# Verify the panel actually answers before claiming success.
PANEL_OK=false
for _ in $(seq 1 15); do
    if curl -fsS -m 2 "http://127.0.0.1:${LISTEN_PORT}/api/system-info" > /dev/null 2>&1; then
        PANEL_OK=true
        break
    fi
    sleep 1
done
if [ "$PANEL_OK" = true ]; then
    echo -e "${GREEN}Panel health check passed on port ${LISTEN_PORT}.${NC}"
else
    echo -e "${RED}[Warning] Panel did not answer on port ${LISTEN_PORT} yet; restarting once and showing recent logs...${NC}"
    systemctl restart anytls-panel 2>/dev/null || true
    sleep 3
    if curl -fsS -m 2 "http://127.0.0.1:${LISTEN_PORT}/api/system-info" > /dev/null 2>&1; then
        echo -e "${GREEN}Panel health check passed after restart on port ${LISTEN_PORT}.${NC}"
    else
        journalctl -u anytls-panel -n 50 --no-pager 2>/dev/null || true
    fi
    echo -e "${YELLOW}Check: systemctl status anytls-panel && journalctl -u anytls-panel -n 50 --no-pager${NC}"
    if [ -n "$DATA_BACKUP_DIR" ]; then
        echo -e "${YELLOW}Your pre-update backup is safe at ${DATA_BACKUP_DIR}${NC}"
    fi
fi

# Final report
echo ""
echo -e "${GREEN}${BOLD}================================================================${NC}"
echo -e "${GREEN}${BOLD}   TipsTopNetwork TipUI Installed Successfully!          ${NC}"
echo -e "${GREEN}${BOLD}================================================================${NC}"
if [ "$SSL_ACTIVE" = true ]; then
    if [ "$HTTPS_PORT" = "443" ]; then PANEL_URL="https://${SSL_DOMAIN}${SECRET_PATH}"; else PANEL_URL="https://${SSL_DOMAIN}:${HTTPS_PORT}${SECRET_PATH}"; fi
    echo -e "${BOLD}Panel URL          :${NC} ${CYAN}${PANEL_URL}${NC}"
    echo -e "${BOLD}Subscription URL   :${NC} ${CYAN}https://${SSL_DOMAIN}/sub/...${NC}"
else
    echo -e "${BOLD}Panel URL          :${NC} ${CYAN}http://${SERVER_IP}:${PANEL_PORT}${SECRET_PATH}${NC}"
fi
echo -e "${BOLD}Admin Username     :${NC} ${YELLOW}${ADMIN_USER}${NC}"
if [ "$EXISTING_DATA" = true ]; then
    echo -e "${BOLD}Admin Password     :${NC} ${YELLOW}(unchanged - existing credentials kept)${NC}"
else
    echo -e "${BOLD}Admin Password     :${NC} ${YELLOW}${ADMIN_PASS}${NC}"
    echo -e "${YELLOW}You will be forced to change this password on first login.${NC}"
fi
INSTALLED_VERSION="$(pkg_version "$INSTALL_DIR")"
echo -e "${BOLD}Installed Panel Version:${NC} ${GREEN}${BOLD}${INSTALLED_VERSION:-unknown}${NC}${PREV_VERSION:+ (was ${PREV_VERSION})}"
if [ -n "$PREV_VERSION" ] && [ "$INSTALLED_VERSION" = "$PREV_VERSION" ]; then
    echo -e "${YELLOW}[Warning] Version did not change (${INSTALLED_VERSION}). If you expected a newer version, the fork may already be at this version, or the update did not apply - check the output above.${NC}"
fi
if [ -n "$SOURCE_VERSION" ] && [ "$INSTALLED_VERSION" != "$SOURCE_VERSION" ]; then
    echo -e "${RED}[Warning] Installed version ${INSTALLED_VERSION} does not match source version ${SOURCE_VERSION}!${NC}"
fi
echo -e "${GREEN}${BOLD}================================================================${NC}"
echo -e "${BOLD}Terminal Management Menu:${NC}"
echo -e " - Simply type: ${CYAN}${BOLD}tip-ui${NC} anywhere in your terminal!"
echo -e "   (Install, Update, SSL, Firewall, BBR, Backup, Logs, Uninstall...)"
echo -e "${BOLD}Update one-liner:${NC}"
echo -e " ${UPDATE_COMMAND}"
echo -e "${YELLOW}Tip: enable domain HTTPS from Settings or tip-ui (SSL menu) before"
echo -e "exposing the panel to the internet. See README.md.${NC}"
echo -e "${GREEN}${BOLD}================================================================${NC}"
