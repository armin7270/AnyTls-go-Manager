#!/usr/bin/env bash
# ==============================================================================
# TipsTopNetwork AnyTLS Panel - One-Click Installer for Ubuntu 22.04+
# Panel fork:  https://github.com/armin7270/AnyTls-go-Manager
# Core:        https://github.com/anytls/anytls-go (anytls-server binary)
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
echo "       TipsTopNetwork AnyTLS Panel - Automated Installer        "
echo "             Supported OS: Ubuntu 22.04 / 24.04 LTS            "
echo "================================================================"
echo -e "${NC}"

# Check root
if [ "$(id -u)" != "0" ]; then
    echo -e "${RED}[Error] This script must be run as root or with sudo!${NC}"
    exit 1
fi

# Detect Architecture
UNAME_M="$(uname -m)"
case "$UNAME_M" in
    x86_64|amd64)
        ARCH="amd64"
        # SHA-256 of anytls_0.0.13_linux_amd64.zip (GitHub release digest,
        # verified 2026-12-17). The release has no separate checksum file.
        EXPECTED_SHA256="7e80fc099ea54a71110d256dd60648c47c63c70a3c499eb1f6d7aaa4edb7016f"
        ;;
    aarch64|arm64)
        ARCH="arm64"
        # SHA-256 of anytls_0.0.13_linux_arm64.zip (GitHub release digest,
        # verified 2026-12-17).
        EXPECTED_SHA256="88cb762c3c8eb56b46a2d8d6feab9c0858655192143fc164874229499246a956"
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

INSTALL_DIR="/opt/anytls-panel"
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

# Ask for Panel Port
read -p "Enter Panel Port [default: 3000]: " PANEL_PORT || true
PANEL_PORT=${PANEL_PORT:-3000}
if ! [[ "$PANEL_PORT" =~ ^[0-9]+$ ]] || [ "$PANEL_PORT" -lt 1 ] || [ "$PANEL_PORT" -gt 65535 ]; then
    echo -e "${RED}[Error] Invalid panel port: ${PANEL_PORT}${NC}"
    exit 1
fi

# Ask for Admin Username
read -p "Enter Admin Username [default: admin]: " ADMIN_USER || true
ADMIN_USER=${ADMIN_USER:-admin}

# Ask for Admin Password (minimum 10 characters; forced change on first login)
if [ "$EXISTING_DATA" = true ]; then
    ADMIN_PASS=""
    echo -e "${YELLOW}Existing admin credentials will be kept (password prompt skipped).${NC}"
else
    while true; do
        read -s -p "Enter Admin Password (min 10 chars) [press Enter to auto-generate]: " ADMIN_PASS || true
        echo ""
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
apt-get install -y -q curl wget git ufw tar build-essential unzip nftables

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

# Setup Panel Directory. Existing data is always preserved: it is backed up
# before copying new code over the install directory and restored after.
echo -e "${CYAN}Step 4/5: Setting up AnyTLS Panel in ${INSTALL_DIR}...${NC}"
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
    fi
fi

# Find source files to copy into /opt/anytls-panel
SOURCE_DIR=""
if [ -f "$SCRIPT_DIR/package.json" ]; then
    SOURCE_DIR="$SCRIPT_DIR"
elif [ -f "$CALLER_DIR/package.json" ]; then
    SOURCE_DIR="$CALLER_DIR"
elif [ -f "./package.json" ]; then
    SOURCE_DIR="$(pwd)"
fi

copy_panel_files() {
    local src="$1"
    # Copy everything except runtime data, dependencies and build output so
    # an existing install's data/ is never overwritten by the source tree.
    (cd "$src" && tar --exclude=./data --exclude=./node_modules --exclude=./dist --exclude=./.git -cf - .) \
        | (cd "$INSTALL_DIR" && tar -xf -)
}

if [ -n "$SOURCE_DIR" ] && [ "$SOURCE_DIR" != "$INSTALL_DIR" ]; then
    echo "Copying panel files from $SOURCE_DIR to $INSTALL_DIR..."
    copy_panel_files "$SOURCE_DIR"
fi

# Fallback: clone the panel fork from GitHub.
if [ ! -f "$INSTALL_DIR/package.json" ]; then
    echo -e "${YELLOW}Cloning panel from GitHub repository: https://github.com/${CLEAN_REPO}...${NC}"
    rm -rf /tmp/anytls-repo
    if git clone --depth 1 "https://github.com/${CLEAN_REPO}.git" /tmp/anytls-repo; then
        copy_panel_files /tmp/anytls-repo
        rm -rf /tmp/anytls-repo
        echo -e "${GREEN}Cloned from GitHub into ${INSTALL_DIR}${NC}"
    fi
fi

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
echo "Installing panel dependencies..."
if [ -f package-lock.json ]; then
    npm ci
else
    npm install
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
  settings: { firewallAuto: false, trafficAccounting: true },
  configs: [],
  auditLog: [],
};
fs.writeFileSync(process.argv[1], JSON.stringify(data, null, 2), { encoding: "utf8", mode: 0o600 });
' "$CONFIG_FILE"
else
    # Existing config: refresh port/IP/standalone flag and fill new defaults,
    # but never touch credentials or configs.
    PANEL_PORT="$PANEL_PORT" SERVER_IP="$SERVER_IP" node -e '
const fs = require("fs");
const file = process.argv[1];
const data = JSON.parse(fs.readFileSync(file, "utf8"));
const port = parseInt(process.env.PANEL_PORT, 10);
if (port > 0) data.panelPort = port;
if (process.env.SERVER_IP) data.serverIp = process.env.SERVER_IP;
data.isStandalone = true;
if (typeof data.publicHost !== "string") data.publicHost = "";
if (!data.settings || typeof data.settings !== "object") {
  data.settings = { firewallAuto: false, trafficAccounting: true };
}
if (!Array.isArray(data.auditLog)) data.auditLog = [];
fs.writeFileSync(file, JSON.stringify(data, null, 2), "utf8");
' "$CONFIG_FILE"
fi
chmod 600 "$CONFIG_FILE"
chmod 700 "$INSTALL_DIR/data"

# Ensure standalone environment variables before build
cat > "$INSTALL_DIR/.env" <<EOF
STANDALONE_PANEL=true
VITE_STANDALONE=true
EOF
chmod 600 "$INSTALL_DIR/.env"

echo "Building panel assets and production server..."
VITE_STANDALONE=true npm run build

# Install CLI Management Script 'anytls' to /usr/local/bin/anytls
if [ -f "$INSTALL_DIR/bin/anytls" ]; then
    cp -f "$INSTALL_DIR/bin/anytls" /usr/local/bin/anytls
    chmod +x /usr/local/bin/anytls
    echo -e "${GREEN}Terminal CLI installed:${NC} Run ${CYAN}anytls${NC} anytime to manage panel"
fi

# Allow panel port in UFW firewall if active
if command -v ufw &> /dev/null; then
    ufw allow ${PANEL_PORT}/tcp >/dev/null 2>&1 || true
fi

# Step 5: Setup systemd service
echo -e "${CYAN}Step 5/5: Configuring systemd service...${NC}"
NODE_BIN=$(command -v node || echo /usr/bin/node)
SERVICE_FILE="/etc/systemd/system/anytls-panel.service"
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
Environment=PORT=${PANEL_PORT}
Environment=DATA_DIR=${INSTALL_DIR}/data
Environment=STANDALONE_PANEL=true
Environment=VITE_STANDALONE=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable anytls-panel
systemctl restart anytls-panel

# Verify the panel actually answers before claiming success.
PANEL_OK=false
for _ in $(seq 1 15); do
    if curl -fsS -m 2 "http://127.0.0.1:${PANEL_PORT}/api/system-info" > /dev/null 2>&1; then
        PANEL_OK=true
        break
    fi
    sleep 1
done
if [ "$PANEL_OK" = true ]; then
    echo -e "${GREEN}Panel health check passed on port ${PANEL_PORT}.${NC}"
else
    echo -e "${RED}[Warning] Panel did not answer on port ${PANEL_PORT} yet.${NC}"
    echo -e "${YELLOW}Check: systemctl status anytls-panel && journalctl -u anytls-panel -n 30 --no-pager${NC}"
    if [ -n "$DATA_BACKUP_DIR" ]; then
        echo -e "${YELLOW}Your pre-update backup is safe at ${DATA_BACKUP_DIR}${NC}"
    fi
fi

# Final report
echo ""
echo -e "${GREEN}${BOLD}================================================================${NC}"
echo -e "${GREEN}${BOLD}   TipsTopNetwork AnyTLS Panel Installed Successfully!          ${NC}"
echo -e "${GREEN}${BOLD}================================================================${NC}"
echo -e "${BOLD}Panel URL          :${NC} ${CYAN}http://${SERVER_IP}:${PANEL_PORT}${NC}"
echo -e "${BOLD}Admin Username     :${NC} ${YELLOW}${ADMIN_USER}${NC}"
if [ "$EXISTING_DATA" = true ]; then
    echo -e "${BOLD}Admin Password     :${NC} ${YELLOW}(unchanged - existing credentials kept)${NC}"
else
    echo -e "${BOLD}Admin Password     :${NC} ${YELLOW}${ADMIN_PASS}${NC}"
    echo -e "${YELLOW}You will be forced to change this password on first login.${NC}"
fi
echo -e "${GREEN}${BOLD}================================================================${NC}"
echo -e "${BOLD}Terminal Management Menu:${NC}"
echo -e " - Simply type: ${CYAN}${BOLD}anytls${NC} anywhere in your terminal!"
echo -e "   (Restart, Stop, Logs, Update, Backup, Rollback, Uninstall)"
echo -e "${YELLOW}Tip: put the panel behind HTTPS (e.g. Caddy reverse proxy) before"
echo -e "exposing it to the internet. See README.md.${NC}"
echo -e "${GREEN}${BOLD}================================================================${NC}"
