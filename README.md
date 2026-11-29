# INFERNO — Mini SOC + SIEM + Network IDS

A lightweight, fully offline Security Operations Centre in one Python project: a **Scapy network IDS**, a **SIEM correlation engine**, a **live WebSocket dashboard** and a **safe incident-response layer**, running on a single Kali Linux machine with zero licensing cost.

> Final-year B.Tech Cybersecurity major project — Ramrao Adik Institute of Technology (RAIT), Navi Mumbai.

![INFERNO dashboard](screenshots/dashboard.png)

## Why INFERNO

Commercial SIEM/SOC platforms (Splunk, QRadar, Sentinel) cost lakhs of rupees a year, and open-source stacks need multi-node clusters. INFERNO shows that real threat visibility fits on one VM: sniff packets, detect attacks, correlate events, store evidence and contain attackers from a single screen — with no cloud, no Docker and no CDN dependency.

## Features

- **Scapy IDS (8 live rules):** TCP SYN port scan, packet-rate spike, SYN flood, ICMP flood, UDP flood/scan, ARP spoofing, HTTP payload inspection (SQLi / XSS / path traversal), SSH/FTP connection burst.
- **SIEM correlation (8 rules, DET-001 … DET-008)** with four severity tiers (Low / Medium / High / Critical) and alert de-duplication per IP + rule.
- **Real MTTD:** mean time to detect is calculated from actual detection latencies, not hard-coded.
- **Live dashboard:** WebSocket-driven KPIs, Chart.js timeline and severity charts, filters, search, CSV forensic export, XSS-safe rendering.
- **Incident response:** investigation modal with related logs and attacker history, analyst notes, mark resolved, block/unblock IP (real `iptables` rule as root; loopback and self-IP are protected).
- **Persistence:** SQLite via SQLAlchemy — `events`, `alerts`, `attackers`, `system_logs`.

## SIEM rules

| Rule | Detection | Severity |
|------|-----------|----------|
| DET-001 | SSH/Auth brute force (5 failed logins in 60 s, or SSH/FTP burst) | Critical |
| DET-002 | Network port scan | High |
| DET-003 | DoS / traffic flood (SYN, ICMP, UDP, high rate) | Critical |
| DET-004 | Web attack (SQLi, XSS, path traversal) | Critical |
| DET-005 | DNS tunnelling / exfiltration (3 queries in 60 s) | Medium |
| DET-006 | Suspicious endpoint execution | High |
| DET-007 | C2 / threat-intel IOC match | Critical |
| DET-008 | ARP spoofing | Critical |

## Architecture

```
 Scapy IDS (ids.py) ──┐                         ┌── REST API  ──► Dashboard (index.html + Chart.js)
                      ├─► FastAPI backend ──────┤
 Event sources / ─────┘   (main.py)             └── WebSocket ──► live alerts, events, KPIs
 attack_simulator.py      SIEM rules DET-001..008
                          │
                          └─► SQLite (inferno.db) ──► iptables (block / unblock)
```

## Tech stack

Python 3 · FastAPI + Uvicorn + WebSockets · SQLAlchemy + SQLite · Scapy · Vanilla JS/HTML/CSS · Chart.js (served locally) · Kali Linux

## Quick start (Kali Linux)

```bash
git clone https://github.com/<your-username>/INFERNO-Mini-SOC.git
cd INFERNO-Mini-SOC
bash setup_kali.sh        # creates .venv, installs deps, downloads Chart.js locally
./start_inferno.sh        # starts backend + IDS (asks for sudo for packet capture)
```

Open **http://127.0.0.1:8000**. Press `Ctrl+C` to stop everything cleanly.

Options: `--iface eth0` (sniff another interface), `--port 9000`, `--no-ids`, `--safe` (run the backend without root; firewall blocks are simulated).

## Try it

```bash
source .venv/bin/activate
python attack_simulator.py --all              # fires all 8 SIEM rules
sudo nmap -sS -p 1-1000 127.0.0.1             # real port scan -> DET-002
sudo ping -f -c 500 127.0.0.1                 # ICMP flood
sudo timeout 6 hping3 -S --flood -p 80 127.0.0.1   # SYN flood
```

## Screenshots

| Dashboard | Investigation modal | IDS detecting a port scan |
|---|---|---|
| ![Dashboard](screenshots/dashboard.png) | ![Modal](screenshots/modal.png) | ![IDS alert](screenshots/ids-alert.png) |

## Project structure

```
├── main.py             FastAPI backend, SIEM engine, WebSocket broadcaster, response
├── ids.py              Scapy real-time network IDS
├── models.py           SQLAlchemy models (inferno.db, IST timestamps)
├── schemas.py          Pydantic validation models
├── attack_simulator.py Interactive demo tool for every rule
├── index.html          Offline SOC dashboard
├── static/styles.css   Dashboard styling
├── setup_kali.sh       One-time setup
├── start_inferno.sh    One-command launcher
└── requirements.txt
```

## API overview

`POST /api/events` · `POST /api/telemetry/packets` · `GET /api/alerts` · `GET /api/alerts/{id}` · `PATCH /api/alerts/{id}/resolve` · `GET /api/events` · `GET /api/attackers` · `GET /api/system-logs` · `GET /api/analytics` · `GET /api/dashboard/summary` · `POST /api/response/block|unblock` · `GET /api/export/csv` · `WS /ws/stream`. Interactive docs at `/docs`.

## Limitations and roadmap

- Signature and threshold based detection (no machine learning yet).
- The API has no authentication, so it binds to `127.0.0.1` by default.
- Packet counters are in memory and reset on restart.
- Planned: authentication, Snort rule ingestion, GeoIP enrichment, email/Telegram alerts.

## Disclaimer

For education and authorised lab use only. Run the attack tools only against systems you own or have written permission to test.

## Authors

Ikjot Singh and project partner (SIEM module) — RAIT, Navi Mumbai.

## License

MIT — see `LICENSE`.
