"""INFERNO - Pydantic schemas for ingestion, telemetry, alerts and incident response.

Severity is always normalised to exactly: Low, Medium, High, Critical.
Legacy values such as "warning", "info", "critical" are mapped automatically.
"""
import ipaddress
import json
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SeverityLevel = Literal["Low", "Medium", "High", "Critical"]
AlertStatus = Literal["OPEN", "RESOLVED"]

_SEVERITY_MAP = {
    "low": "Low",
    "info": "Low",
    "informational": "Low",
    "notice": "Low",
    "medium": "Medium",
    "moderate": "Medium",
    "warning": "Medium",
    "warn": "Medium",
    "high": "High",
    "error": "High",
    "major": "High",
    "critical": "Critical",
    "crit": "Critical",
    "severe": "Critical",
    "emergency": "Critical",
}


def normalise_severity(value: Any) -> str:
    key = str(value).strip().lower()
    if key not in _SEVERITY_MAP:
        raise ValueError(f"severity must be one of Low, Medium, High, Critical (got {value!r})")
    return _SEVERITY_MAP[key]


def normalise_ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc


# --------------------------------------------------------------------------
# Ingestion
# --------------------------------------------------------------------------
class EventCreate(BaseModel):
    """Security event sent by the IDS, SIEM forwarders or the attack simulator."""

    source: str = Field(..., min_length=1, max_length=100)
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = Field(default=None, max_length=16)
    dest_port: Optional[int] = Field(default=None, ge=0, le=65535)
    event_type: str = Field(..., min_length=1, max_length=64)
    severity: str = "Low"
    message: str = Field(..., min_length=1)
    raw_meta: Optional[Dict[str, Any]] = None
    observed_at: Optional[float] = Field(
        default=None,
        description="Unix epoch seconds when the sender first observed the activity; "
        "used by the backend to compute detection latency / MTTD.",
    )

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def _check_ip(cls, value: Any) -> Optional[str]:
        if value is None or str(value).strip() in ("", "-"):
            return None
        return normalise_ip(value)

    @field_validator("protocol", mode="before")
    @classmethod
    def _protocol_upper(cls, value: Any) -> Optional[str]:
        if value is None or str(value).strip() in ("", "-"):
            return None
        return str(value).strip().upper()[:16]

    @field_validator("dest_port", mode="before")
    @classmethod
    def _port_blank(cls, value: Any) -> Any:
        if value is None or str(value).strip() in ("", "-"):
            return None
        return value

    @field_validator("event_type", mode="before")
    @classmethod
    def _event_type_lower(cls, value: Any) -> str:
        return str(value).strip().lower()

    @field_validator("severity", mode="before")
    @classmethod
    def _severity(cls, value: Any) -> str:
        return normalise_severity(value)

    @field_validator("message", mode="before")
    @classmethod
    def _message_trim(cls, value: Any) -> str:
        text = str(value).strip()
        if not text:
            raise ValueError("message must not be empty")
        return text[:1000]


class PacketTelemetry(BaseModel):
    """Batched packet counters posted by the IDS every ~1.5 seconds."""

    interface: str = Field(default="lo", max_length=32)
    total: int = Field(default=0, ge=0, le=10_000_000)
    tcp: int = Field(default=0, ge=0, le=10_000_000)
    udp: int = Field(default=0, ge=0, le=10_000_000)
    icmp: int = Field(default=0, ge=0, le=10_000_000)
    arp: int = Field(default=0, ge=0, le=10_000_000)
    other: int = Field(default=0, ge=0, le=10_000_000)
    window_seconds: float = Field(default=1.5, gt=0, le=3600)

    @model_validator(mode="after")
    def _fill_total(self) -> "PacketTelemetry":
        parts = self.tcp + self.udp + self.icmp + self.arp + self.other
        if self.total < parts:
            self.total = parts
        return self


# --------------------------------------------------------------------------
# Incident response requests
# --------------------------------------------------------------------------
class ResolveRequest(BaseModel):
    analyst_notes: Optional[str] = Field(default=None, max_length=2000)
    resolved_by: str = Field(default="analyst", max_length=50)

    @field_validator("analyst_notes", mode="before")
    @classmethod
    def _strip_notes(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        return text or None


class BlockRequest(BaseModel):
    ip_address: str
    reason: Optional[str] = Field(default=None, max_length=300)
    alert_id: Optional[str] = Field(default=None, max_length=20)

    @field_validator("ip_address", mode="before")
    @classmethod
    def _check_ip(cls, value: Any) -> str:
        return normalise_ip(value)


class UnblockRequest(BaseModel):
    ip_address: str
    reason: Optional[str] = Field(default=None, max_length=300)

    @field_validator("ip_address", mode="before")
    @classmethod
    def _check_ip(cls, value: Any) -> str:
        return normalise_ip(value)


# --------------------------------------------------------------------------
# Responses
# --------------------------------------------------------------------------
class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    source: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    protocol: Optional[str] = None
    dest_port: Optional[int] = None
    event_type: str
    severity: SeverityLevel
    message: str
    raw_meta: Optional[Any] = None

    @field_validator("raw_meta", mode="before")
    @classmethod
    def _parse_meta(cls, value: Any) -> Any:
        if isinstance(value, str):
            try:
                return json.loads(value)
            except ValueError:
                return value
        return value


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    timestamp: datetime
    title: str
    severity: SeverityLevel
    category: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    host: Optional[str] = None
    rule_id: str
    status: AlertStatus
    detection_latency_ms: Optional[float] = None
    resolved_at: Optional[datetime] = None
    response_action: Optional[str] = None
    analyst_notes: Optional[str] = None


class AttackerOut(BaseModel):
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    total_events: int = 0
    total_alerts: int = 0
    attack_types: List[str] = Field(default_factory=list)
    targeted_ports: List[int] = Field(default_factory=list)
    is_blocked: bool = False
    blocked_at: Optional[datetime] = None


class SystemLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    component: str
    level: str
    action: str
    details: Optional[str] = None


class AlertDetailOut(BaseModel):
    alert: AlertOut
    related_events: List[EventOut] = Field(default_factory=list)
    attacker: Optional[AttackerOut] = None


class ResponseResult(BaseModel):
    ok: bool
    ip_address: str
    action: Literal["block", "unblock"]
    firewall_applied: bool = False
    simulated: bool = False
    message: str


class SummaryOut(BaseModel):
    open_alerts: int = 0
    resolved_alerts: int = 0
    total_alerts: int = 0
    total_events: int = 0
    packets_inspected: int = 0
    blocked_intrusions: int = 0
    mttd_seconds: float = 0.0


class TimelinePoint(BaseModel):
    bucket: str
    events: int = 0
    alerts: int = 0
    packets: int = 0


class AnalyticsOut(BaseModel):
    severity_distribution: Dict[str, int] = Field(
        default_factory=lambda: {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    )
    timeline: List[TimelinePoint] = Field(default_factory=list)
