"""INFERNO - SQLAlchemy ORM models and database session handling.

Database: SQLite file ``inferno.db`` stored next to this file.
All timestamps are stored as naive IST (Asia/Kolkata, UTC+05:30) and are
returned as timezone-aware IST datetimes by the ``ISTDateTime`` column type.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, List, Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from sqlalchemy.types import TypeDecorator

# --------------------------------------------------------------------------
# Time handling (IST)
# --------------------------------------------------------------------------
IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def now_ist() -> datetime:
    """Current time as a timezone-aware IST datetime."""
    return datetime.now(IST)


class ISTDateTime(TypeDecorator):
    """Stores datetimes as naive IST in SQLite; returns aware IST datetimes."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: Optional[datetime], dialect) -> Optional[datetime]:
        if value is None:
            return None
        if value.tzinfo is None:
            return value  # assume it is already IST
        return value.astimezone(IST).replace(tzinfo=None)

    def process_result_value(self, value: Optional[datetime], dialect) -> Optional[datetime]:
        if value is None:
            return None
        return value.replace(tzinfo=IST)


# --------------------------------------------------------------------------
# Engine / session
# --------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "inferno.db"
DATABASE_URL = f"sqlite:///{DB_PATH}"

SEVERITIES = ("Low", "Medium", "High", "Critical")
ALERT_STATUSES = ("OPEN", "RESOLVED")

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False, "timeout": 30},
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA synchronous=NORMAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
Base = declarative_base()


def get_db() -> Iterator[Session]:
    """FastAPI dependency that yields a session and always closes it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all tables if they do not exist yet."""
    Base.metadata.create_all(bind=engine)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value else None


def _load_list(text: Optional[str]) -> List[Any]:
    if not text:
        return []
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else []
    except (ValueError, TypeError):
        return []


def _load_json(text: Optional[str]) -> Any:
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return text


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------
class Event(Base):
    """Raw security event (IDS detections, SIEM log lines, simulator events)."""

    __tablename__ = "events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(ISTDateTime, nullable=False, default=now_ist, index=True)
    source = Column(String(100), nullable=False)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True)
    protocol = Column(String(16), nullable=True)
    dest_port = Column(Integer, nullable=True)
    event_type = Column(String(64), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default="Low")
    message = Column(Text, nullable=False)
    raw_meta = Column(Text, nullable=True)  # JSON string

    __table_args__ = (Index("ix_events_ip_type_time", "source_ip", "event_type", "timestamp"),)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": _iso(self.timestamp),
            "source": self.source,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "dest_port": self.dest_port,
            "event_type": self.event_type,
            "severity": self.severity,
            "message": self.message,
            "raw_meta": _load_json(self.raw_meta),
        }


class Alert(Base):
    """Correlated incident created by a SIEM detection rule."""

    __tablename__ = "alerts"

    id = Column(String(20), primary_key=True)  # e.g. ALT-3F9A1C
    timestamp = Column(ISTDateTime, nullable=False, default=now_ist, index=True)
    title = Column(String(200), nullable=False)
    severity = Column(String(16), nullable=False)  # Low | Medium | High | Critical
    category = Column(String(100), nullable=False)
    source_ip = Column(String(64), nullable=True, index=True)
    destination_ip = Column(String(64), nullable=True)
    host = Column(String(100), nullable=True)
    rule_id = Column(String(20), nullable=False, index=True)
    status = Column(String(16), nullable=False, default="OPEN", index=True)  # OPEN | RESOLVED
    detection_latency_ms = Column(Float, nullable=True)
    resolved_at = Column(ISTDateTime, nullable=True)
    response_action = Column(String(200), nullable=True)
    analyst_notes = Column(Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": _iso(self.timestamp),
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "host": self.host,
            "rule_id": self.rule_id,
            "status": self.status,
            "detection_latency_ms": self.detection_latency_ms,
            "resolved_at": _iso(self.resolved_at),
            "response_action": self.response_action,
            "analyst_notes": self.analyst_notes,
        }


class Attacker(Base):
    """Profile of an offending IP address."""

    __tablename__ = "attackers"

    ip_address = Column(String(64), primary_key=True)
    first_seen = Column(ISTDateTime, nullable=False, default=now_ist)
    last_seen = Column(ISTDateTime, nullable=False, default=now_ist, index=True)
    total_events = Column(Integer, nullable=False, default=0)
    total_alerts = Column(Integer, nullable=False, default=0)
    attack_types = Column(Text, nullable=False, default="[]")  # JSON list of strings
    targeted_ports = Column(Text, nullable=False, default="[]")  # JSON list of ints
    is_blocked = Column(Boolean, nullable=False, default=False, index=True)
    blocked_at = Column(ISTDateTime, nullable=True)

    MAX_PORTS = 200

    def get_attack_types(self) -> List[str]:
        return [str(x) for x in _load_list(self.attack_types)]

    def get_targeted_ports(self) -> List[int]:
        ports: List[int] = []
        for item in _load_list(self.targeted_ports):
            try:
                ports.append(int(item))
            except (ValueError, TypeError):
                continue
        return ports

    def add_attack_type(self, attack_type: Optional[str]) -> None:
        if not attack_type:
            return
        types = self.get_attack_types()
        if attack_type not in types:
            types.append(attack_type)
            self.attack_types = json.dumps(types)

    def add_port(self, port: Optional[int]) -> None:
        if port is None:
            return
        ports = self.get_targeted_ports()
        if port not in ports and len(ports) < self.MAX_PORTS:
            ports.append(int(port))
            self.targeted_ports = json.dumps(sorted(ports))

    def to_dict(self) -> dict:
        return {
            "ip_address": self.ip_address,
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "total_events": self.total_events,
            "total_alerts": self.total_alerts,
            "attack_types": self.get_attack_types(),
            "targeted_ports": self.get_targeted_ports(),
            "is_blocked": bool(self.is_blocked),
            "blocked_at": _iso(self.blocked_at),
        }


class SystemLog(Base):
    """Audit trail of platform and analyst actions."""

    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(ISTDateTime, nullable=False, default=now_ist, index=True)
    component = Column(String(50), nullable=False)  # e.g. SIEM, IDS, API, RESPONSE
    level = Column(String(16), nullable=False, default="INFO")  # INFO | WARNING | ERROR
    action = Column(String(100), nullable=False)
    details = Column(Text, nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": _iso(self.timestamp),
            "component": self.component,
            "level": self.level,
            "action": self.action,
            "details": self.details,
        }


def log_system(
    db: Session,
    component: str,
    action: str,
    details: str = "",
    level: str = "INFO",
    commit: bool = True,
) -> SystemLog:
    """Append an entry to ``system_logs``."""
    entry = SystemLog(component=component, level=level, action=action, details=details)
    db.add(entry)
    if commit:
        db.commit()
    return entry
