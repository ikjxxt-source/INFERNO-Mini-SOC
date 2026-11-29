#!/usr/bin/env bash
# INFERNO - one-time setup for Kali Linux (externally-managed Python safe).
# Run as your NORMAL user (not root):   bash setup_kali.sh
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
PROJECT_DIR="$(pwd)"

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; CYN='\033[0;36m'; NC='\033[0m'
info() { echo -e "${CYN}[*]${NC} $*"; }
ok()   { echo -e "${GRN}[+]${NC} $*"; }
warn() { echo -e "${YLW}[!]${NC} $*"; }
fail() { echo -e "${RED}[x]${NC} $*" >&2; exit 1; }

echo "============================================================"
echo "   INFERNO - Mini SOC + SIEM + Network IDS : Kali setup"
echo "============================================================"

if [[ "${EUID}" -eq 0 ]]; then
    fail "Do not run setup as root (the .venv would be owned by root). Run: bash setup_kali.sh"
fi

# 1. System packages (only what is missing) ---------------------------------
NEED_APT=()
command -v python3 >/dev/null 2>&1 || NEED_APT+=("python3")
python3 -c "import venv, ensurepip" >/dev/null 2>&1 || NEED_APT+=("python3-venv" "python3-pip")
command -v curl    >/dev/null 2>&1 || NEED_APT+=("curl")
command -v iptables >/dev/null 2>&1 || NEED_APT+=("iptables")

if [[ ${#NEED_APT[@]} -gt 0 ]]; then
    info "Installing missing system packages: ${NEED_APT[*]}"
    sudo apt-get update -y
    sudo apt-get install -y "${NEED_APT[@]}"
else
    ok "System packages already present."
fi

# 2. Virtual environment (avoids Kali's externally-managed-environment error)
if [[ ! -d ".venv" ]]; then
    info "Creating virtual environment in ${PROJECT_DIR}/.venv"
    python3 -m venv .venv
else
    ok "Virtual environment already exists."
fi

# shellcheck disable=SC1091
source .venv/bin/activate
info "Upgrading pip and installing requirements..."
python -m pip install --upgrade pip wheel >/dev/null
python -m pip install -r requirements.txt
ok "Python dependencies installed."

# 3. Local static assets ------------------------------------------------------
mkdir -p static/js static/css
CHART_FILE="static/js/chart.umd.min.js"
CHART_URL="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.js"

if [[ -s "${CHART_FILE}" && "$(wc -c < "${CHART_FILE}")" -gt 50000 ]]; then
    ok "Chart.js already present at ${CHART_FILE}"
else
    info "Downloading Chart.js 4.4.1 to ${CHART_FILE} ..."
    if curl -fsSL --retry 3 --connect-timeout 15 -o "${CHART_FILE}" "${CHART_URL}" \
        && [[ "$(wc -c < "${CHART_FILE}")" -gt 50000 ]]; then
        ok "Chart.js saved ($(wc -c < "${CHART_FILE}") bytes). The dashboard now works fully offline."
    else
        rm -f "${CHART_FILE}"
        warn "Could not download Chart.js. Connect the VM to the internet and re-run this script."
        warn "The dashboard still loads without it, but the two charts will show a fallback message."
    fi
fi

# 4. Permissions --------------------------------------------------------------
chmod +x setup_kali.sh 2>/dev/null || true
[[ -f start_inferno.sh ]] && chmod +x start_inferno.sh

echo
ok "Setup complete."
echo "Next steps:"
echo "  1. Place all INFERNO files in ${PROJECT_DIR}"
echo "  2. Remove the retired legacy files: server.py inferno_data.json NEWindex.html falconi.db"
echo "  3. Launch with:  ./start_inferno.sh      (Phase 3 delivers this script)"
