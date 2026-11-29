"""INFERNO - Unified FastAPI backend: SIEM correlation engine, WebSocket broadcaster,
REST API and safe incident response.

Run:  python main.py            (or: uvicorn main:app --host 127.0.0.1 --port 8000)
Real iptables blocking needs root; otherwise blocks are recorded in the DB only.
"""
import asyncio
import csv
import io
import ipaddress
import json
import logging
import os
import shutil
import socket
import subprocess
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from fastapi import Depends, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

from models import (
    ALERT_STATUSES,
    SEVERITIES,
    Alert,
    Attacker,
    Event,
    SessionLocal,
    SystemLog,
    get_db,
    init_db,
    log_system,
    now_ist,
)
from schemas import (
    AlertDetailOut,
    AlertOut,
    AnalyticsOut,
    AttackerOut,
    BlockRequest,
    EventCreate,
    EventOut,
    PacketTelemetry,
    ResolveRequest,
    ResponseResult,
    SummaryOut,
    SystemLogOut,
    TimelinePoint,
    UnblockRequest,
    normalise_severity,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("inferno")

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
INDEX_FILE = BASE_DIR / "index.html"
STATIC_DIR.mkdir(exist_ok=True)

HOST = os.environ.get("INFERNO_HOST", "127.0.0.1")
PORT = int(os.environ.get("INFERNO_PORT", "8000"))
HOSTNAME = socket.gethostname()

# --------------------------------------------------------------------------
# SIEM rule definitions
# --------------------------------------------------------------------------
RULES: Dict[str, Dict[str, str]] = {
    "DET-001": {"title": "SSH/Auth Brute Force", "category": "Brute Force", "severity": "Critical"},
    "DET-002": {"title": "Network Port Scan", "category": "Reconnaissance", "severity": "High"},
    "DET-003": {"title": "DoS / Traffic Flood", "category": "Denial of Service", "severity": "Critical"},
    "DET-004": {"title": "Web Application Attack", "category": "Web Attack", "severity": "Critical"},
    "DET-005": {"title": "DNS Tunnelling / Exfiltration", "category": "Data Exfiltration", "severity": "Medium"},
    "DET-006": {"title": "Suspicious Endpoint Execution", "category": "Execution", "severity": "High"},
    "DET-007": {"title": "C2 / Threat Intel IOC Match", "category": "Command & Control", "severity": "Critical"},
    "DET-008": {"title": "ARP Spoofing", "category": "Man-in-the-Middle", "severity": "Critical"},
}

# event_type -> rule that fires immediately
IMMEDIATE_RULES: Dict[str, str] = {
    "ssh_burst": "DET-001",
    "port_scan": "DET-002",
    "high_traffic": "DET-003",
    "syn_flood": "DET-003",
    "icmp_flood": "DET-003",
    "udp_flood": "DET-003",
    "sql_injection": "DET-004",
    "xss_attempt": "DET-004",
    "path_traversal": "DET-004",
    "process_execution": "DET-006",
    "ioc_match": "DET-007",
    "arp_spoof": "DET-008",
}

# event_type -> (rule, count threshold, window seconds)
THRESHOLD_RULES: Dict[str, Tuple[str, int, int]] = {
    "auth_failed": ("DET-001", 5, 60),
    "dns_query": ("DET-005", 3, 60),
}

SUSPICIOUS_EVENT_TYPES: Set[str] = set(IMMEDIATE_RULES) | set(THRESHOLD_RULES)

# --------------------------------------------------------------------------
# In-memory packet telemetry (kept out of SQLite on purpose)
# --------------------------------------------------------------------------
BUCKET_SECONDS = 300  # 5-minute analytics buckets
BUCKET_COUNT = 12     # last 60 minutes


class TelemetryState:
    def __init__(self) -> None:
        self.total = 0
        self.tcp = 0
        self.udp = 0
        self.icmp = 0
        self.arp = 0
        self.other = 0
        self.buckets: Dict[int, int] = {}

    def add(self, t: PacketTelemetry) -> None:
        self.total += t.total
        self.tcp += t.tcp
        self.udp += t.udp
        self.icmp += t.icmp
        self.arp += t.arp
        self.other += t.other
        key = int(time.time() // BUCKET_SECONDS)
        self.buckets[key] = self.buckets.get(key, 0) + t.total
        cutoff = key - (BUCKET_COUNT + 12)
        for old in [k for k in self.buckets if k < cutoff]:
            del self.buckets[old]

    def snapshot(self) -> Dict[str, int]:
        return {
            "total": self.total,
            "tcp": self.tcp,
            "udp": self.udp,
            "icmp": self.icmp,
            "arp": self.arp,
            "other": self.other,
        }


telemetry = TelemetryState()


# --------------------------------------------------------------------------
# WebSocket manager
# --------------------------------------------------------------------------
class ConnectionManager:
    """Tracks dashboard clients and removes dead ones during broadcast."""

    def __init__(self) -> None:
        self._clients: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._clients.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._clients.discard(websocket)

    @property
    def count(self) -> int:
        return len(self._clients)

    async def _send(self, websocket: WebSocket, message: Dict[str, Any]) -> Optional[WebSocket]:
        try:
            await asyncio.wait_for(websocket.send_json(message), timeout=3)
            return None
        except Exception as exc:  # dead, slow or closing client
            logger.debug("Dropping WebSocket client: %s", exc)
            return websocket

    async def broadcast(self, message: Dict[str, Any]) -> None:
        if not self._clients:
            return
        results = await asyncio.gather(*(self._send(c, message) for c in list(self._clients)))
        for dead in results:
            if dead is not None:
                self._clients.discard(dead)


manager = ConnectionManager()


# --------------------------------------------------------------------------
# App setup
# --------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    with SessionLocal() as db:
        log_system(db, "API", "STARTUP", f"INFERNO backend started on {HOSTNAME} (root={_is_root()})")
    logger.info("INFERNO backend ready on http://%s:%s (root=%s)", HOST, PORT, _is_root())
    yield
    with SessionLocal() as db:
        log_system(db, "API", "SHUTDOWN", "INFERNO backend stopped")


app = FastAPI(title="INFERNO Mini SOC / SIEM Backend", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def _is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


# --------------------------------------------------------------------------
# SIEM correlation engine
# --------------------------------------------------------------------------
def upsert_attacker(db: Session, ev: EventCreate, ts: datetime) -> Attacker:
    attacker = db.get(Attacker, ev.source_ip)
    if attacker is None:
        attacker = Attacker(
            ip_address=ev.source_ip,
            first_seen=ts,
            last_seen=ts,
            total_events=0,
            total_alerts=0,
            attack_types="[]",
            targeted_ports="[]",
            is_blocked=False,
        )
        db.add(attacker)
    attacker.last_seen = ts
    attacker.total_events = (attacker.total_events or 0) + 1
    attacker.add_attack_type(ev.event_type)
    attacker.add_port(ev.dest_port)
    return attacker


def evaluate_rules(
    db: Session, ev: EventCreate, ts: datetime, started: float
) -> Tuple[Optional[str], float]:
    """Return (rule_id, detection_latency_ms) when the event triggers a rule."""
    if ev.event_type in IMMEDIATE_RULES:
        if ev.observed_at and 0 <= time.time() - ev.observed_at <= 3600:
            latency = (time.time() - ev.observed_at) * 1000
        else:
            latency = (time.perf_counter() - started) * 1000
        return IMMEDIATE_RULES[ev.event_type], round(max(latency, 0.0), 1)

    if ev.event_type in THRESHOLD_RULES and ev.source_ip:
        rule_id, threshold, window = THRESHOLD_RULES[ev.event_type]
        window_start = ts - timedelta(seconds=window)
        count, earliest = (
            db.query(func.count(Event.id), func.min(Event.timestamp))
            .filter(
                Event.source_ip == ev.source_ip,
                Event.event_type == ev.event_type,
                Event.timestamp >= window_start,
            )
            .one()
        )
        if count >= threshold and earliest is not None:
            latency = (ts - earliest).total_seconds() * 1000
            return rule_id, round(max(latency, 0.0), 1)
    return None, 0.0


def create_alert_if_new(
    db: Session, rule_id: str, ev: EventCreate, ts: datetime, latency_ms: float
) -> Optional[Alert]:
    """Create an alert unless an OPEN alert already exists for this IP + rule."""
    query = db.query(Alert).filter(Alert.rule_id == rule_id, Alert.status == "OPEN")
    if ev.source_ip:
        query = query.filter(Alert.source_ip == ev.source_ip)
    else:
        query = query.filter(Alert.source_ip.is_(None))
    if query.first() is not None:
        return None

    rule = RULES[rule_id]
    alert_id = f"ALT-{uuid.uuid4().hex[:6].upper()}"
    while db.get(Alert, alert_id) is not None:
        alert_id = f"ALT-{uuid.uuid4().hex[:6].upper()}"

    title = rule["title"] + (f" — {ev.source_ip}" if ev.source_ip else "")
    alert = Alert(
        id=alert_id,
        timestamp=ts,
        title=title,
        severity=rule["severity"],
        category=rule["category"],
        source_ip=ev.source_ip,
        destination_ip=ev.destination_ip,
        host=HOSTNAME,
        rule_id=rule_id,
        status="OPEN",
        detection_latency_ms=latency_ms,
    )
    db.add(alert)
    log_system(
        db,
        "SIEM",
        "ALERT_CREATED",
        f"{alert_id} {rule_id} ({rule['severity']}) from {ev.source_ip or 'unknown'} "
        f"on event '{ev.event_type}', latency {latency_ms} ms",
        commit=False,
    )
    return alert


def process_event(
    db: Session, ev: EventCreate, started: float
) -> Tuple[Event, Optional[Alert], Optional[Attacker]]:
    ts = now_ist()
    row = Event(
        timestamp=ts,
        source=ev.source,
        source_ip=ev.source_ip,
        destination_ip=ev.destination_ip,
        protocol=ev.protocol,
        dest_port=ev.dest_port,
        event_type=ev.event_type,
        severity=ev.severity,
        message=ev.message,
        raw_meta=json.dumps(ev.raw_meta) if ev.raw_meta else None,
    )
    db.add(row)
    db.flush()

    attacker: Optional[Attacker] = None
    suspicious = ev.event_type in SUSPICIOUS_EVENT_TYPES or ev.severity in ("High", "Critical")
    if ev.source_ip and suspicious:
        attacker = upsert_attacker(db, ev, ts)

    alert: Optional[Alert] = None
    rule_id, latency_ms = evaluate_rules(db, ev, ts, started)
    if rule_id:
        alert = create_alert_if_new(db, rule_id, ev, ts, latency_ms)
        if alert is not None and attacker is not None:
            attacker.total_alerts = (attacker.total_alerts or 0) + 1

    db.commit()
    return row, alert, attacker


# --------------------------------------------------------------------------
# Summary / analytics helpers
# --------------------------------------------------------------------------
def build_summary(db: Session) -> Dict[str, Any]:
    open_alerts = db.query(func.count(Alert.id)).filter(Alert.status == "OPEN").scalar() or 0
    resolved = db.query(func.count(Alert.id)).filter(Alert.status == "RESOLVED").scalar() or 0
    total_events = db.query(func.count(Event.id)).scalar() or 0
    blocked = db.query(func.count(Attacker.ip_address)).filter(Attacker.is_blocked.is_(True)).scalar() or 0
    avg_latency = (
        db.query(func.avg(Alert.detection_latency_ms))
        .filter(Alert.detection_latency_ms.isnot(None))
        .scalar()
    )
    mttd = round((avg_latency or 0.0) / 1000.0, 2)
    return SummaryOut(
        open_alerts=open_alerts,
        resolved_alerts=resolved,
        total_alerts=open_alerts + resolved,
        total_events=total_events,
        packets_inspected=telemetry.total,
        blocked_intrusions=blocked,
        mttd_seconds=mttd,
    ).model_dump()


def _normalise_severity_filter(value: Optional[str]) -> Optional[str]:
    if not value or value.lower() == "all":
        return None
    try:
        return normalise_severity(value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


# --------------------------------------------------------------------------
# Safe incident response (iptables)
# --------------------------------------------------------------------------
def local_ip_addresses() -> Set[str]:
    ips: Set[str] = set()
    try:
        for info in socket.getaddrinfo(HOSTNAME, None):
            ips.add(str(info[4][0]).split("%")[0])
    except OSError:
        pass
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout
        ips.update(part.split("%")[0] for part in out.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return ips


def protected_reason(ip: str) -> Optional[str]:
    """Return why an IP must never be firewalled, or None if it is safe to block."""
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return "loopback address"
    if addr.is_unspecified or addr.is_multicast:
        return "non-routable address"
    if ip in local_ip_addresses():
        return "this machine's own address"
    return None


def apply_firewall(ip: str, block: bool) -> Tuple[bool, str]:
    """Add/remove an iptables DROP rule. Returns (applied, message)."""
    addr = ipaddress.ip_address(ip)
    binary = "ip6tables" if addr.version == 6 else "iptables"
    path = shutil.which(binary)
    if path is None:
        return False, f"{binary} not found; recorded in database only (simulated)"
    if not _is_root():
        return False, "backend is not running as root; recorded in database only (simulated)"

    try:
        check = subprocess.run(
            [path, "-C", "INPUT", "-s", ip, "-j", "DROP"], capture_output=True, text=True, timeout=5
        )
        exists = check.returncode == 0
        if block:
            if exists:
                return True, "firewall rule already present"
            result = subprocess.run(
                [path, "-I", "INPUT", "1", "-s", ip, "-j", "DROP"],
                capture_output=True,
                text=True,
                timeout=5,
            )
        else:
            if not exists:
                return True, "no firewall rule was present"
            result = subprocess.run(
                [path, "-D", "INPUT", "-s", ip, "-j", "DROP"],
                capture_output=True,
                text=True,
                timeout=5,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{binary} error: {exc}"

    if result.returncode != 0:
        return False, f"{binary} failed: {result.stderr.strip() or 'unknown error'}"
    return True, "firewall rule applied" if block else "firewall rule removed"


# --------------------------------------------------------------------------
# Routes: dashboard + WebSocket
# --------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
async def serve_dashboard():
    if INDEX_FILE.exists():
        return FileResponse(INDEX_FILE)
    return HTMLResponse(
        "<h1>INFERNO backend is running</h1><p>index.html was not found next to main.py.</p>"
        "<p>API docs: <a href='/docs'>/docs</a></p>",
        status_code=503,
    )


@app.websocket("/ws/stream")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        await websocket.send_json({"type": "hello", "data": {"server_time": now_ist().isoformat()}})
        while True:
            text = await websocket.receive_text()
            if text.strip().lower() == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.debug("WebSocket closed with error: %s", exc)
    finally:
        manager.disconnect(websocket)


# --------------------------------------------------------------------------
# Routes: ingestion
# --------------------------------------------------------------------------
@app.post("/api/events", status_code=201)
async def ingest_event(event_in: EventCreate, db: Session = Depends(get_db)):
    started = time.perf_counter()
    row, alert, attacker = process_event(db, event_in, started)

    await manager.broadcast({"type": "event", "data": row.to_dict()})
    if alert is not None:
        await manager.broadcast({"type": "alert", "data": alert.to_dict()})
    if attacker is not None:
        await manager.broadcast({"type": "attacker", "data": attacker.to_dict()})
    await manager.broadcast({"type": "summary", "data": build_summary(db)})

    return {"status": "success", "event_id": row.id, "alert_id": alert.id if alert else None}


@app.post("/api/telemetry/packets")
async def ingest_packets(batch: PacketTelemetry):
    telemetry.add(batch)
    await manager.broadcast(
        {
            "type": "packets",
            "data": {
                **telemetry.snapshot(),
                "batch": batch.total,
                "interface": batch.interface,
                "rate_pps": round(batch.total / batch.window_seconds, 1),
                "time": now_ist().isoformat(),
            },
        }
    )
    return {"status": "success", "packets_inspected": telemetry.total}


# --------------------------------------------------------------------------
# Routes: read APIs
# --------------------------------------------------------------------------
@app.get("/api/dashboard/summary", response_model=SummaryOut)
def get_dashboard_summary(db: Session = Depends(get_db)):
    return build_summary(db)


@app.get("/api/alerts", response_model=List[AlertOut])
def list_alerts(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=100),
    limit: int = Query(default=200, ge=1, le=1000),
    db: Session = Depends(get_db),
):
    query = db.query(Alert)

    if status and status.lower() != "all":
        status_value = status.strip().upper()
        if status_value not in ALERT_STATUSES:
            raise HTTPException(status_code=422, detail="status must be OPEN or RESOLVED")
        query = query.filter(Alert.status == status_value)

    severity_value = _normalise_severity_filter(severity)
    if severity_value:
        query = query.filter(Alert.severity == severity_value)

    if search and search.strip():
        needle = search.strip().lower()
        query = query.filter(
            func.lower(Alert.title).contains(needle, autoescape=True)
            | func.lower(Alert.id).contains(needle, autoescape=True)
            | func.lower(Alert.rule_id).contains(needle, autoescape=True)
            | func.lower(Alert.category).contains(needle, autoescape=True)
            | func.lower(func.coalesce(Alert.source_ip, "")).contains(needle, autoescape=True)
            | func.lower(func.coalesce(Alert.destination_ip, "")).contains(needle, autoescape=True)
        )

    rows = query.order_by(Alert.timestamp.desc()).limit(limit).all()
    return [row.to_dict() for row in rows]


@app.get("/api/alerts/{alert_id}", response_model=AlertDetailOut)
def get_alert(alert_id: str, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    related: List[Event] = []
    attacker: Optional[Attacker] = None
    if alert.source_ip:
        related = (
            db.query(Event)
            .filter(Event.source_ip == alert.source_ip)
            .order_by(Event.timestamp.desc(), Event.id.desc())
            .limit(15)
            .all()
        )
        attacker = db.get(Attacker, alert.source_ip)

    return {
        "alert": alert.to_dict(),
        "related_events": [e.to_dict() for e in related],
        "attacker": attacker.to_dict() if attacker else None,
    }


@app.patch("/api/alerts/{alert_id}/resolve", response_model=AlertOut)
async def resolve_alert(
    alert_id: str,
    payload: Optional[ResolveRequest] = None,
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    payload = payload or ResolveRequest()
    already = alert.status == "RESOLVED"
    alert.status = "RESOLVED"
    if alert.resolved_at is None:
        alert.resolved_at = now_ist()
    if payload.analyst_notes is not None:
        alert.analyst_notes = payload.analyst_notes

    log_system(
        db,
        "ANALYST",
        "ALERT_RESOLVED" if not already else "ALERT_NOTES_UPDATED",
        f"{alert.id} ({alert.rule_id}) by {payload.resolved_by}",
        commit=False,
    )
    db.commit()

    data = alert.to_dict()
    await manager.broadcast({"type": "alert_update", "data": data})
    await manager.broadcast({"type": "summary", "data": build_summary(db)})
    return data


@app.get("/api/events", response_model=List[EventOut])
def list_events(
    limit: int = Query(default=100, ge=1, le=1000),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
):
    query = db.query(Event)
    if source_ip:
        query = query.filter(Event.source_ip == source_ip.strip())
    rows = query.order_by(Event.timestamp.desc(), Event.id.desc()).limit(limit).all()
    return [row.to_dict() for row in rows]


@app.get("/api/attackers", response_model=List[AttackerOut])
def list_attackers(limit: int = Query(default=500, ge=1, le=2000), db: Session = Depends(get_db)):
    rows = db.query(Attacker).order_by(Attacker.last_seen.desc()).limit(limit).all()
    return [row.to_dict() for row in rows]


@app.get("/api/system-logs", response_model=List[SystemLogOut])
def list_system_logs(limit: int = Query(default=100, ge=1, le=1000), db: Session = Depends(get_db)):
    rows = db.query(SystemLog).order_by(SystemLog.timestamp.desc(), SystemLog.id.desc()).limit(limit).all()
    return [row.to_dict() for row in rows]


@app.get("/api/analytics", response_model=AnalyticsOut)
def get_analytics(db: Session = Depends(get_db)):
    distribution = {sev: 0 for sev in SEVERITIES}
    for severity, count in db.query(Alert.severity, func.count(Alert.id)).group_by(Alert.severity).all():
        if severity in distribution:
            distribution[severity] = count

    end = now_ist().replace(second=0, microsecond=0)
    end -= timedelta(minutes=end.minute % (BUCKET_SECONDS // 60))
    start = end - timedelta(seconds=BUCKET_SECONDS * (BUCKET_COUNT - 1))

    event_counts = [0] * BUCKET_COUNT
    alert_counts = [0] * BUCKET_COUNT
    for (ts,) in db.query(Event.timestamp).filter(Event.timestamp >= start).all():
        idx = int((ts - start).total_seconds() // BUCKET_SECONDS)
        if 0 <= idx < BUCKET_COUNT:
            event_counts[idx] += 1
    for (ts,) in db.query(Alert.timestamp).filter(Alert.timestamp >= start).all():
        idx = int((ts - start).total_seconds() // BUCKET_SECONDS)
        if 0 <= idx < BUCKET_COUNT:
            alert_counts[idx] += 1

    timeline: List[TimelinePoint] = []
    for i in range(BUCKET_COUNT):
        bucket_start = start + timedelta(seconds=BUCKET_SECONDS * i)
        packet_key = int(bucket_start.timestamp() // BUCKET_SECONDS)
        timeline.append(
            TimelinePoint(
                bucket=bucket_start.strftime("%H:%M"),
                events=event_counts[i],
                alerts=alert_counts[i],
                packets=telemetry.buckets.get(packet_key, 0),
            )
        )
    return AnalyticsOut(severity_distribution=distribution, timeline=timeline)


# --------------------------------------------------------------------------
# Routes: incident response
# --------------------------------------------------------------------------
@app.post("/api/response/block", response_model=ResponseResult)
async def block_ip(payload: BlockRequest, db: Session = Depends(get_db)):
    ip = payload.ip_address
    guard = protected_reason(ip)
    if guard:
        applied, note = False, f"protected target ({guard}); block simulated in database only"
        simulated = True
    else:
        applied, note = await asyncio.to_thread(apply_firewall, ip, True)
        simulated = not applied

    ts = now_ist()
    attacker = db.get(Attacker, ip)
    if attacker is None:
        attacker = Attacker(
            ip_address=ip,
            first_seen=ts,
            last_seen=ts,
            total_events=0,
            total_alerts=0,
            attack_types="[]",
            targeted_ports="[]",
        )
        db.add(attacker)
    attacker.is_blocked = True
    attacker.blocked_at = ts

    alert: Optional[Alert] = None
    if payload.alert_id:
        alert = db.get(Alert, payload.alert_id)
        if alert is not None:
            alert.response_action = f"Blocked {ip}" + (" (simulated)" if simulated else " (iptables DROP)")

    log_system(
        db,
        "RESPONSE",
        "IP_BLOCKED",
        f"{ip} blocked; firewall_applied={applied}; {note}"
        + (f"; reason: {payload.reason}" if payload.reason else ""),
        level="WARNING",
        commit=False,
    )
    db.commit()

    await manager.broadcast({"type": "attacker", "data": attacker.to_dict()})
    if alert is not None:
        await manager.broadcast({"type": "alert_update", "data": alert.to_dict()})
    await manager.broadcast({"type": "summary", "data": build_summary(db)})

    return ResponseResult(
        ok=True,
        ip_address=ip,
        action="block",
        firewall_applied=applied,
        simulated=simulated,
        message=f"{ip} marked as blocked: {note}",
    )


@app.post("/api/response/unblock", response_model=ResponseResult)
async def unblock_ip(payload: UnblockRequest, db: Session = Depends(get_db)):
    ip = payload.ip_address
    attacker = db.get(Attacker, ip)
    if attacker is None:
        raise HTTPException(status_code=404, detail="Attacker not found")

    guard = protected_reason(ip)
    if guard:
        applied, note = False, f"protected target ({guard}); unblock simulated in database only"
        simulated = True
    else:
        applied, note = await asyncio.to_thread(apply_firewall, ip, False)
        simulated = not applied

    attacker.is_blocked = False
    attacker.blocked_at = None
    log_system(
        db,
        "RESPONSE",
        "IP_UNBLOCKED",
        f"{ip} unblocked; firewall_applied={applied}; {note}"
        + (f"; reason: {payload.reason}" if payload.reason else ""),
        commit=False,
    )
    db.commit()

    await manager.broadcast({"type": "attacker", "data": attacker.to_dict()})
    await manager.broadcast({"type": "summary", "data": build_summary(db)})

    return ResponseResult(
        ok=True,
        ip_address=ip,
        action="unblock",
        firewall_applied=applied,
        simulated=simulated,
        message=f"{ip} unblocked: {note}",
    )


# --------------------------------------------------------------------------
# Routes: forensic export
# --------------------------------------------------------------------------
def _csv_safe(value: Any) -> Any:
    """Neutralise spreadsheet formula injection in exported text cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@app.get("/api/export/csv")
def export_csv(db: Session = Depends(get_db)):
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    writer.writerow(["INFERNO FORENSIC REPORT", f"Generated {now_ist().isoformat()}"])
    writer.writerow([])
    writer.writerow(["ALERTS"])
    alert_cols = [
        "id", "timestamp", "title", "severity", "category", "source_ip", "destination_ip",
        "host", "rule_id", "status", "detection_latency_ms", "resolved_at",
        "response_action", "analyst_notes",
    ]
    writer.writerow(alert_cols)
    for alert in db.query(Alert).order_by(Alert.timestamp.desc()).limit(5000).all():
        data = alert.to_dict()
        writer.writerow([_csv_safe(data[c]) for c in alert_cols])

    writer.writerow([])
    writer.writerow(["EVENTS"])
    event_cols = [
        "id", "timestamp", "source", "source_ip", "destination_ip", "protocol",
        "dest_port", "event_type", "severity", "message", "raw_meta",
    ]
    writer.writerow(event_cols)
    for event in db.query(Event).order_by(Event.timestamp.desc(), Event.id.desc()).limit(5000).all():
        data = event.to_dict()
        if data["raw_meta"] is not None and not isinstance(data["raw_meta"], str):
            data["raw_meta"] = json.dumps(data["raw_meta"])
        writer.writerow([_csv_safe(data[c]) for c in event_cols])

    filename = f"inferno_forensic_report_{now_ist().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host=HOST, port=PORT, log_level="info")
