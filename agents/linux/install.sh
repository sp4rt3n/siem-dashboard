#!/usr/bin/env bash
# FortiSIEM Pro — Linux Agent Installer
# ======================================
# Installs the agent as a systemd service.
# Run as root: sudo bash install.sh
#
# Usage:
#   sudo bash install.sh [--server http://SIEM_IP:8765] [--api-key YOUR_KEY]

set -euo pipefail

# ── Colours ──────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'
CYN='\033[0;36m'; BLD='\033[1m'; RST='\033[0m'

info()  { echo -e "${CYN}[INFO]${RST} $*"; }
ok()    { echo -e "${GRN}[ OK ]${RST} $*"; }
warn()  { echo -e "${YLW}[WARN]${RST} $*"; }
error() { echo -e "${RED}[ERR ]${RST} $*" >&2; }
die()   { error "$*"; exit 1; }

# ── Parse args ────────────────────────────────────────────
SERVER_URL=""
API_KEY=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)   SERVER_URL="$2"; shift 2 ;;
    --api-key)  API_KEY="$2";    shift 2 ;;
    *)          die "Unknown option: $1" ;;
  esac
done

# ── Constants ─────────────────────────────────────────────
INSTALL_DIR="/opt/fortisiem-agent"
SERVICE_NAME="fortisiem-agent"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
AGENT_USER="fortisiem"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo -e "${BLD}"
cat <<'BANNER'
  ___          _   _ ____ ___ _____ __  __
 |  _|___  ___| |_(_) ___|_ _| ____|  \/  |
 | |/ _ \/ _ \ __| \___ \| ||  _| | |\/| |
 | | (_) |  __/ |_| |___) | || |___| |  | |
 |_|\___/ \___|\__|_|____/___|_____|_|  |_|
        Linux Agent Installer v1.0
BANNER
echo -e "${RST}"

# ── Root check ────────────────────────────────────────────
[[ $EUID -eq 0 ]] || die "Must run as root. Use: sudo bash install.sh"

# ── Python check ─────────────────────────────────────────
PYTHON=""
for cmd in python3 python3.11 python3.10 python3.9 python3.8 python3.7; do
  if command -v "$cmd" &>/dev/null; then
    VER=$($cmd --version 2>&1 | grep -oP '\d+\.\d+' | head -1)
    MAJOR=${VER%%.*}; MINOR=${VER##*.}
    if [[ $MAJOR -ge 3 && $MINOR -ge 7 ]]; then
      PYTHON=$(command -v "$cmd")
      break
    fi
  fi
done
[[ -n "$PYTHON" ]] || die "Python 3.7+ is required. Install with: apt install python3"
ok "Python: $PYTHON ($($PYTHON --version 2>&1))"

# ── Prompt for server URL if not given ───────────────────
if [[ -z "$SERVER_URL" ]]; then
  echo ""
  echo -e "${YLW}Enter your FortiSIEM server URL${RST} (e.g. http://192.168.1.100:8765):"
  read -r -p "Server URL: " SERVER_URL
fi
[[ -n "$SERVER_URL" ]] || die "Server URL is required"

if [[ -z "$API_KEY" ]]; then
  echo ""
  echo -e "${YLW}Enter your API key${RST} (default: fortisiem-changeme):"
  read -r -p "API Key [fortisiem-changeme]: " API_KEY
  API_KEY="${API_KEY:-fortisiem-changeme}"
fi

# ── Create install directory ──────────────────────────────
info "Creating install directory: $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR/data"

# ── Copy agent files ──────────────────────────────────────
info "Copying agent files..."
cp "$SCRIPT_DIR/fortisiem-agent.py" "$INSTALL_DIR/"
chmod +x "$INSTALL_DIR/fortisiem-agent.py"

# ── Write config ─────────────────────────────────────────
info "Writing configuration..."
HOSTNAME=$(hostname -f 2>/dev/null || hostname)
AGENT_ID=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || uuidgen 2>/dev/null || echo "$(hostname)-$(date +%s)")

# Detect log paths
AUTH_LOG="/var/log/auth.log"
[[ -f /var/log/secure ]] && AUTH_LOG="/var/log/secure"
SYSLOG="/var/log/syslog"
[[ -f /var/log/messages ]] && SYSLOG="/var/log/messages"

# Detect nginx/apache
NGINX_ENABLED=false
APACHE_ENABLED=false
[[ -f /var/log/nginx/access.log ]] && NGINX_ENABLED=true
[[ -f /var/log/apache2/access.log || -f /var/log/httpd/access_log ]] && APACHE_ENABLED=true

# Detect journald
JOURNAL_ENABLED=false
command -v journalctl &>/dev/null && JOURNAL_ENABLED=true

# Detect auditd
AUDIT_ENABLED=false
[[ -f /var/log/audit/audit.log ]] && AUDIT_ENABLED=true

cat > "$INSTALL_DIR/config.json" << EOF
{
  "server": {
    "url":     "${SERVER_URL}",
    "api_key": "${API_KEY}",
    "tls":     false,
    "timeout": 10
  },
  "agent": {
    "id":       "${AGENT_ID:0:36}",
    "name":     "${HOSTNAME}",
    "org":      "Default",
    "interval": 5,
    "batch_size": 200,
    "heartbeat_interval": 30
  },
  "log_sources": [
    {
      "id":        "auth",
      "enabled":   true,
      "type":      "file",
      "path":      "${AUTH_LOG}",
      "alt_paths": ["/var/log/auth.log", "/var/log/secure"],
      "parser":    "syslog_auth",
      "tag":       "authentication"
    },
    {
      "id":        "syslog",
      "enabled":   true,
      "type":      "file",
      "path":      "${SYSLOG}",
      "alt_paths": ["/var/log/syslog", "/var/log/messages"],
      "parser":    "syslog",
      "tag":       "system"
    },
    {
      "id":        "kern",
      "enabled":   true,
      "type":      "file",
      "path":      "/var/log/kern.log",
      "alt_paths": [],
      "parser":    "syslog",
      "tag":       "kernel"
    },
    {
      "id":        "journal",
      "enabled":   ${JOURNAL_ENABLED},
      "type":      "journald",
      "units":     [],
      "priorities":["emerg","alert","crit","err","warning"],
      "parser":    "journald",
      "tag":       "journal"
    },
    {
      "id":        "auditd",
      "enabled":   ${AUDIT_ENABLED},
      "type":      "file",
      "path":      "/var/log/audit/audit.log",
      "alt_paths": [],
      "parser":    "auditd",
      "tag":       "audit"
    },
    {
      "id":        "nginx",
      "enabled":   ${NGINX_ENABLED},
      "type":      "file",
      "path":      "/var/log/nginx/access.log",
      "alt_paths": ["/var/log/httpd/access_log"],
      "parser":    "nginx_access",
      "tag":       "web"
    },
    {
      "id":        "apache",
      "enabled":   ${APACHE_ENABLED},
      "type":      "file",
      "path":      "/var/log/apache2/access.log",
      "alt_paths": ["/var/log/httpd/access_log"],
      "parser":    "apache_access",
      "tag":       "web"
    },
    {
      "id":        "custom1",
      "enabled":   false,
      "type":      "file",
      "path":      "/var/log/myapp/app.log",
      "alt_paths": [],
      "parser":    "json",
      "tag":       "application"
    }
  ],
  "filters": {
    "min_severity":    "info",
    "exclude_patterns": [],
    "include_patterns": []
  },
  "process_monitor": {
    "enabled":  false,
    "interval": 60,
    "watch_commands": ["nc","ncat","nmap","curl","wget","python","perl"]
  }
}
EOF
ok "Config written to $INSTALL_DIR/config.json"

# ── Create service user ───────────────────────────────────
if ! id -u "$AGENT_USER" &>/dev/null; then
  info "Creating service user: $AGENT_USER"
  useradd --system --no-create-home --shell /sbin/nologin \
          --comment "FortiSIEM Log Agent" "$AGENT_USER"
  ok "User $AGENT_USER created"
else
  ok "User $AGENT_USER already exists"
fi

# Grant log read access
info "Setting up log read permissions..."
# Add to adm group (reads /var/log on most distros)
usermod -aG adm "$AGENT_USER" 2>/dev/null || true
# Add to systemd-journal group for journald
usermod -aG systemd-journal "$AGENT_USER" 2>/dev/null || true
# Audit log
if [[ -f /var/log/audit/audit.log ]]; then
  setfacl -m "u:${AGENT_USER}:r" /var/log/audit/audit.log 2>/dev/null || \
    chmod o+r /var/log/audit/audit.log 2>/dev/null || \
    warn "Could not set audit.log permissions — you may need to add $AGENT_USER to the audit group"
fi

chown -R "${AGENT_USER}:${AGENT_USER}" "$INSTALL_DIR"
ok "Permissions set"

# ── Systemd service ───────────────────────────────────────
info "Installing systemd service..."
cat > "$SERVICE_FILE" << EOF
[Unit]
Description=FortiSIEM Log Collection Agent
Documentation=https://github.com/sp4rt3n/fortisiem-pro
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${AGENT_USER}
Group=${AGENT_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${PYTHON} ${INSTALL_DIR}/fortisiem-agent.py --config ${INSTALL_DIR}/config.json
Restart=on-failure
RestartSec=10s
StandardOutput=journal
StandardError=journal
SyslogIdentifier=fortisiem-agent

# Hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR}/data
ReadOnlyPaths=/var/log

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl start "$SERVICE_NAME"

sleep 2
if systemctl is-active --quiet "$SERVICE_NAME"; then
  ok "Service ${SERVICE_NAME} is running"
else
  warn "Service may not have started. Check: journalctl -u ${SERVICE_NAME} -n 50"
fi

# ── Verification test ─────────────────────────────────────
echo ""
info "Running parser self-test..."
"$PYTHON" "$INSTALL_DIR/fortisiem-agent.py" --config "$INSTALL_DIR/config.json" --test 2>&1 | head -30 || true

# ── Summary ───────────────────────────────────────────────
echo ""
echo -e "${BLD}${GRN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RST}"
echo -e "${BLD}  FortiSIEM Agent Installation Complete${RST}"
echo -e "${GRN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RST}"
echo ""
echo -e "  ${BLD}Server:${RST}    $SERVER_URL"
echo -e "  ${BLD}Agent ID:${RST}  ${AGENT_ID:0:36}"
echo -e "  ${BLD}Hostname:${RST}  $HOSTNAME"
echo -e "  ${BLD}Install:${RST}   $INSTALL_DIR"
echo -e "  ${BLD}Config:${RST}    $INSTALL_DIR/config.json"
echo ""
echo -e "${YLW}Useful commands:${RST}"
echo -e "  View logs:    journalctl -u ${SERVICE_NAME} -f"
echo -e "  Stop agent:   systemctl stop ${SERVICE_NAME}"
echo -e "  Start agent:  systemctl start ${SERVICE_NAME}"
echo -e "  Restart:      systemctl restart ${SERVICE_NAME}"
echo -e "  Edit config:  nano $INSTALL_DIR/config.json"
echo -e "                systemctl restart ${SERVICE_NAME} after editing"
echo ""
echo -e "  ${CYN}Dashboard → Admin → Collectors to see this agent${RST}"
echo ""
