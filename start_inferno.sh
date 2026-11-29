#!/usr/bin/env bash
# INFERNO - one-command launcher: FastAPI backend + Scapy IDS, clean Ctrl+C shutdown.
#
# Usage:  ./start_inferno.sh [--iface IFACE] [--port PORT] [--no-ids] [--safe]
#   --iface IFACE   interface for the IDS to sniff (default: lo)
#   --port PORT     backend port (default: 8000)
#   --no-ids        start only the backend/dashboard
#   --safe          run the backend as your normal user (iptables blocking is then simulated)
#
# The IDS always needs root for packet capture, so this script re-launches itself with sudo.
set -uo pipefail

SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
cd "$(dirname "$SCRIPT_PATH")"
PROJECT_DIR="$(pwd)"

IFACE="lo"
PORT="8000"
RUN_IDS=1
SAFE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface) IFACE="${2:-}"; shift 2 ;;
        --port)  PORT="${2:-}"; shift 2 ;;
        --no-ids) RUN_IDS=0; shift ;;
        --safe)  SAFE=1; shift ;;
        -h|--help) sed -n '2,11p' "$SCRIPT_PATH"; exit 0 ;;
        *) echo "Unknown option: $1 (use --help)"; exit 1 ;;
    esac
done

# Re-launch as root (whole script) so every child process can be stopped cleanly.
if [[ "${EUID}" -ne 0 ]]; then
    echo "[*] Root is needed for packet capture. Re-launching with sudo..."
    ARGS=(--iface "$IFACE" --port "$PORT")
    [[ "$RUN_IDS" -eq 0 ]] && ARGS+=(--no-ids)
    [[ "$SAFE" -eq 1 ]] && ARGS+=(--safe)
    exec sudo bash "$SCRIPT_PATH" "${ARGS[@]}"
fi

REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_GROUP="$(id -gn "$REAL_USER")"
PY="$PROJECT_DIR/.venv/bin/python"

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; CYN='\033[0;36m'; NC='\033[0m'
info() { echo -e "${CYN}[*]${NC} $*"; }
ok()   { echo -e "${GRN}[+]${NC} $*"; }
warn() { echo -e "${YLW}[!]${NC} $*"; }
fail() { echo -e "${RED}[x]${NC} $*" >&2; exit 1; }

# Pre-flight checks -----------------------------------------------------------
[[ -x "$PY" ]] || fail "Virtual environment missing. Run: bash setup_kali.sh"
for f in main.py models.py schemas.py; do
    [[ -f "$f" ]] || fail "Missing $f in $PROJECT_DIR"
done
[[ "$RUN_IDS" -eq 1 && ! -f ids.py ]] && fail "Missing ids.py in $PROJECT_DIR"
[[ -f index.html ]] || warn "index.html not found yet - the dashboard page will show a notice (API still works)."
if ss -ltn "sport = :$PORT" 2>/dev/null | grep -q LISTEN; then
    fail "Port $PORT is already in use. Stop the other process or use --port."
fi

fix_db_owner() {
    chown "$REAL_USER:$REAL_GROUP" inferno.db inferno.db-wal inferno.db-shm 2>/dev/null || true
}
fix_db_owner

API_PID=""
IDS_PID=""

cleanup() {
    local code=$?
    trap - INT TERM EXIT
    echo
    info "Shutting down INFERNO..."
    for pid in "$IDS_PID" "$API_PID"; do
        [[ -n "$pid" ]] && kill -TERM "$pid" 2>/dev/null
    done
    for _ in $(seq 1 25); do
        alive=0
        for pid in "$IDS_PID" "$API_PID"; do
            [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null && alive=1
        done
        [[ "$alive" -eq 0 ]] && break
        sleep 0.2
    done
    for pid in "$IDS_PID" "$API_PID"; do
        [[ -n "$pid" ]] && kill -KILL "$pid" 2>/dev/null
    done
    fix_db_owner
    ok "Stopped."
    exit "$code"
}
trap cleanup INT TERM EXIT

echo "============================================================"
echo "   INFERNO - Mini SOC + SIEM + Network IDS"
echo "============================================================"

# Backend ---------------------------------------------------------------------
export INFERNO_PORT="$PORT"
export INFERNO_HOST="127.0.0.1"

if [[ "$SAFE" -eq 1 && "$REAL_USER" != "root" ]]; then
    info "Starting backend as $REAL_USER (safe mode: firewall blocks are simulated)..."
    sudo -u "$REAL_USER" env INFERNO_PORT="$PORT" INFERNO_HOST="$INFERNO_HOST" \
        "$PY" -u main.py > >(sed -u 's/^/[API] /') 2>&1 &
else
    info "Starting backend as root (real iptables blocking enabled)..."
    "$PY" -u main.py > >(sed -u 's/^/[API] /') 2>&1 &
fi
API_PID=$!

info "Waiting for the backend to become ready..."
READY=0
for _ in $(seq 1 40); do
    if curl -fs "http://127.0.0.1:$PORT/api/dashboard/summary" >/dev/null 2>&1; then
        READY=1
        break
    fi
    kill -0 "$API_PID" 2>/dev/null || fail "Backend exited during startup. See [API] lines above."
    sleep 0.5
done
[[ "$READY" -eq 1 ]] || fail "Backend did not become ready within 20 seconds."
ok "Backend ready: http://127.0.0.1:$PORT"

# IDS -------------------------------------------------------------------------
if [[ "$RUN_IDS" -eq 1 ]]; then
    info "Starting Scapy IDS on interface '$IFACE'..."
    "$PY" -u ids.py --iface "$IFACE" --backend "http://127.0.0.1:$PORT" \
        > >(sed -u 's/^/[IDS] /') 2>&1 &
    IDS_PID=$!
    sleep 1
    kill -0 "$IDS_PID" 2>/dev/null || fail "IDS exited during startup. See [IDS] lines above."
else
    warn "IDS disabled (--no-ids)."
fi

echo
ok "INFERNO is running."
echo "    Dashboard : http://127.0.0.1:$PORT"
echo "    API docs  : http://127.0.0.1:$PORT/docs"
echo "    Press Ctrl+C to stop everything."
echo

# Run until one process exits or Ctrl+C arrives.
if [[ -n "$IDS_PID" ]]; then
    wait -n "$API_PID" "$IDS_PID"
else
    wait "$API_PID"
fi
warn "A component stopped unexpectedly."
exit 1
