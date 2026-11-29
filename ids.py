#!/usr/bin/env python3
"""INFERNO - Scapy real-time Network IDS.

Eight live packet-inspection rules:
  1. TCP SYN port scan            (port_scan)
  2. High packet-rate spike       (high_traffic)
  3. TCP SYN flood                (syn_flood)
  4. ICMP / ping flood            (icmp_flood)
  5. UDP flood / scan             (udp_flood)
  6. ARP spoofing                 (arp_spoof)
  7. HTTP payload inspection      (sql_injection / xss_attempt / path_traversal)
  8. SSH/FTP rapid connect burst  (ssh_burst)

Threat events are posted immediately to  <backend>/api/events.
Normal packet counts are batched every 1.5 s to  <backend>/api/telemetry/packets.
Traffic to/from the INFERNO backend itself is ignored so the IDS never analyses its own reports.

Usage (root is required for raw packet capture):
    sudo .venv/bin/python ids.py --iface lo --backend http://127.0.0.1:8000
"""
import argparse
import os
import queue
import re
import signal
import socket
import sys
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, Optional, Set, Tuple
from urllib.parse import unquote_plus, urlparse

import requests
from scapy.all import ARP, ICMP, IP, TCP, UDP, Raw, conf, get_if_list, sniff

# --------------------------------------------------------------------------
# Detection thresholds (tune for your environment)
# --------------------------------------------------------------------------
SCAN_WINDOW = 5          # seconds, SYN port-scan + SYN-flood window
PORT_LIMIT = 10          # unique destination ports within SCAN_WINDOW => port scan
SYN_FLOOD_LIMIT = 100    # SYN-only packets within SCAN_WINDOW (few ports) => SYN flood
RATE_WINDOW = 2          # seconds
PACKET_LIMIT = 100       # packets from one source within RATE_WINDOW => high rate
ICMP_WINDOW = 3          # seconds
ICMP_LIMIT = 50          # echo requests within ICMP_WINDOW => ICMP flood
UDP_WINDOW = 5           # seconds
UDP_FLOOD_LIMIT = 100    # UDP packets within UDP_WINDOW => flood
UDP_SCAN_PORTS = 15      # unique UDP destination ports within UDP_WINDOW => scan
BURST_WINDOW = 10        # seconds
BURST_LIMIT = 5          # new connections to port 21/22 within BURST_WINDOW => burst
COOLDOWN = 10            # seconds between repeated alerts for the same (source_ip, event_type)
BATCH_INTERVAL = 1.5     # seconds between packet-count batches
STATE_TTL = 60           # seconds of silence before a source's state is discarded
QUEUE_SIZE = 10000

# --------------------------------------------------------------------------
# HTTP payload signatures (matched against URL-decoded, lower-cased requests)
# --------------------------------------------------------------------------
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")

WEB_SIGNATURES = [
    (
        "sql_injection",
        "SQL injection",
        [
            re.compile(r"'\s*or\s*'?\d+'?\s*=\s*'?\d+"),
            re.compile(r"\bunion\b\s+(?:all\s+)?select\b"),
            re.compile(r"\bor\b\s+1\s*=\s*1"),
            re.compile(r";\s*drop\s+table"),
            re.compile(r"\bsleep\s*\(\s*\d+\s*\)"),
        ],
    ),
    (
        "xss_attempt",
        "Cross-site scripting",
        [
            re.compile(r"<\s*script"),
            re.compile(r"javascript\s*:"),
            re.compile(r"\bon(?:error|load|mouseover)\s*="),
        ],
    ),
    (
        "path_traversal",
        "Path traversal",
        [
            re.compile(r"\.\./"),
            re.compile(r"\.\.\\"),
            re.compile(r"/etc/passwd"),
        ],
    ),
]

EVENT_SEVERITY = {
    "port_scan": "High",
    "high_traffic": "Medium",
    "syn_flood": "Critical",
    "icmp_flood": "High",
    "udp_flood": "High",
    "arp_spoof": "Critical",
    "sql_injection": "Critical",
    "xss_attempt": "High",
    "path_traversal": "High",
    "ssh_burst": "High",
}

# --------------------------------------------------------------------------
# Global runtime objects
# --------------------------------------------------------------------------
stop_event = threading.Event()
send_queue: "queue.Queue[Tuple[str, Dict[str, Any]]]" = queue.Queue(maxsize=QUEUE_SIZE)

ARGS: argparse.Namespace
BACKEND = "http://127.0.0.1:8000"
BACKEND_PORT = 8000
BACKEND_IPS: Set[str] = {"127.0.0.1"}

_last_warning: Dict[str, float] = {}


def warn_throttled(key: str, message: str, every: float = 10.0) -> None:
    now = time.time()
    if now - _last_warning.get(key, 0.0) >= every:
        _last_warning[key] = now
        print(message, flush=True)


# --------------------------------------------------------------------------
# Sender thread + packet counters
# --------------------------------------------------------------------------
def enqueue(kind: str, payload: Dict[str, Any]) -> None:
    try:
        send_queue.put_nowait((kind, payload))
    except queue.Full:
        warn_throttled("queue_full", "[INFERNO] Send queue full; dropping events (is the backend running?)")


def sender_loop() -> None:
    session = requests.Session()
    endpoints = {
        "event": f"{BACKEND}/api/events",
        "packets": f"{BACKEND}/api/telemetry/packets",
    }
    while True:
        kind, payload = send_queue.get()
        try:
            if kind == "stop":
                return
            response = session.post(endpoints[kind], json=payload, timeout=3)
            if response.status_code >= 400:
                warn_throttled(
                    f"http_{kind}",
                    f"[INFERNO] Backend rejected {kind} ({response.status_code}): {response.text[:200]}",
                )
        except requests.RequestException as exc:
            warn_throttled("conn", f"[INFERNO] Cannot reach backend {BACKEND}: {exc}")
        finally:
            send_queue.task_done()


class PacketCounters:
    FIELDS = ("tcp", "udp", "icmp", "arp", "other")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts = {name: 0 for name in self.FIELDS}

    def add(self, name: str) -> None:
        with self._lock:
            self._counts[name] += 1

    def swap(self) -> Dict[str, int]:
        with self._lock:
            snapshot = dict(self._counts)
            for name in self._counts:
                self._counts[name] = 0
        snapshot["total"] = sum(snapshot.values())
        return snapshot


counters = PacketCounters()
_last_flush = time.time()


def flush_counters() -> None:
    global _last_flush
    now = time.time()
    window = max(now - _last_flush, 0.1)
    _last_flush = now
    snap = counters.swap()
    if snap["total"] > 0:
        enqueue(
            "packets",
            {
                "interface": ARGS.iface,
                "total": snap["total"],
                "tcp": snap["tcp"],
                "udp": snap["udp"],
                "icmp": snap["icmp"],
                "arp": snap["arp"],
                "other": snap["other"],
                "window_seconds": round(window, 2),
            },
        )


def batcher_loop() -> None:
    while not stop_event.wait(BATCH_INTERVAL):
        flush_counters()


# --------------------------------------------------------------------------
# Per-source state
# --------------------------------------------------------------------------
class IPState:
    __slots__ = ("pkts", "syn_ports", "acks", "icmp", "udp", "svc", "quiet_until", "last")

    def __init__(self) -> None:
        self.pkts: Deque[float] = deque()
        self.syn_ports: Deque[Tuple[float, int]] = deque()
        self.acks: Deque[float] = deque()
        self.icmp: Deque[float] = deque()
        self.udp: Deque[Tuple[float, int]] = deque()
        self.svc: Deque[Tuple[float, int]] = deque()
        self.quiet_until = 0.0
        self.last = 0.0


states: Dict[str, IPState] = {}
last_emit: Dict[Tuple[str, str], float] = {}
arp_table: Dict[str, str] = {}
_last_cleanup = time.time()


def trim(dq: Deque[float], cutoff: float) -> None:
    while dq and dq[0] < cutoff:
        dq.popleft()


def trim_pairs(dq: Deque[Tuple[float, int]], cutoff: float) -> None:
    while dq and dq[0][0] < cutoff:
        dq.popleft()


def cleanup_state(now: float) -> None:
    global _last_cleanup
    if now - _last_cleanup < 30:
        return
    _last_cleanup = now
    for ip in [ip for ip, st in states.items() if now - st.last > STATE_TTL]:
        del states[ip]
    for key in [k for k, t in last_emit.items() if now - t > STATE_TTL]:
        del last_emit[key]


# --------------------------------------------------------------------------
# Alert emission
# --------------------------------------------------------------------------
def emit(
    src: str,
    dst: Optional[str],
    event_type: str,
    message: str,
    protocol: Optional[str],
    dport: Optional[int],
    meta: Optional[Dict[str, Any]],
    now: float,
) -> bool:
    key = (src, event_type)
    if now - last_emit.get(key, 0.0) < COOLDOWN:
        return False
    last_emit[key] = now

    severity = EVENT_SEVERITY.get(event_type, "Medium")
    payload = {
        "source": "scapy-ids",
        "source_ip": src,
        "destination_ip": dst,
        "protocol": protocol,
        "dest_port": dport,
        "event_type": event_type,
        "severity": severity,
        "message": message,
        "raw_meta": meta or {},
        "observed_at": now,
    }
    enqueue("event", payload)
    print(f"[ALERT] [{severity}] {event_type} | {src} -> {dst} | {message}", flush=True)
    return True


# --------------------------------------------------------------------------
# Detection helpers
# --------------------------------------------------------------------------
def is_backend_traffic(src: str, dst: str, sport: int, dport: int) -> bool:
    return (sport == BACKEND_PORT or dport == BACKEND_PORT) and (src in BACKEND_IPS or dst in BACKEND_IPS)


def inspect_arp(arp: Any, now: float) -> None:
    ip = str(arp.psrc or "")
    mac = str(arp.hwsrc or "").lower()
    if not ip or ip == "0.0.0.0" or mac in ("", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return
    known = arp_table.get(ip)
    if known is None:
        arp_table[ip] = mac
        return
    if known != mac:
        emit(
            ip,
            str(arp.pdst or "") or None,
            "arp_spoof",
            f"ARP spoofing: {ip} changed from {known} to {mac}",
            "ARP",
            None,
            {"ip": ip, "old_mac": known, "new_mac": mac},
            now,
        )
        arp_table[ip] = mac


def printable(text: str, limit: int = 120) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in text[:limit])


def inspect_payload(pkt: Any, src: str, dst: str, dport: int, now: float) -> None:
    data = bytes(pkt[Raw].load)[:4096]
    if not data.startswith(HTTP_METHODS):
        return
    raw_text = data.decode("latin-1")
    decoded = unquote_plus(unquote_plus(raw_text)).lower()
    request_line = printable(raw_text.split("\r\n", 1)[0])
    for event_type, label, patterns in WEB_SIGNATURES:
        for pattern in patterns:
            match = pattern.search(decoded)
            if match:
                emit(
                    src,
                    dst,
                    event_type,
                    f"{label} pattern in HTTP request to port {dport}: {request_line}",
                    "TCP",
                    dport,
                    {"signature": pattern.pattern, "matched": printable(match.group(0), 60), "request": request_line},
                    now,
                )
                break


# --------------------------------------------------------------------------
# Main packet callback
# --------------------------------------------------------------------------
def _analyze(pkt: Any, now: float) -> None:
    if ARP in pkt:
        counters.add("arp")
        inspect_arp(pkt[ARP], now)
        return
    if IP not in pkt:
        counters.add("other")
        return

    ip_layer = pkt[IP]
    src, dst = ip_layer.src, ip_layer.dst
    tcp = pkt[TCP] if TCP in pkt else None
    udp = pkt[UDP] if UDP in pkt else None

    if tcp is not None and is_backend_traffic(src, dst, tcp.sport, tcp.dport):
        return  # never inspect our own reporting traffic

    protocol = "OTHER"
    dport: Optional[int] = None
    if tcp is not None:
        protocol, dport = "TCP", int(tcp.dport)
        counters.add("tcp")
    elif udp is not None:
        protocol, dport = "UDP", int(udp.dport)
        counters.add("udp")
    elif ICMP in pkt:
        protocol = "ICMP"
        counters.add("icmp")
    else:
        counters.add("other")

    if ARGS.verbose:
        print(f"[PKT] {src} -> {dst} | {protocol} | port {dport if dport is not None else '-'}", flush=True)

    st = states.get(src)
    if st is None:
        st = states[src] = IPState()
    st.last = now
    cleanup_state(now)

    st.pkts.append(now)
    trim(st.pkts, now - RATE_WINDOW)
    specific_attack = False

    if tcp is not None:
        flags = int(tcp.flags)
        syn_only = (flags & 0x12) == 0x02
        if flags & 0x10:
            st.acks.append(now)
        trim(st.acks, now - SCAN_WINDOW)

        if syn_only:
            st.syn_ports.append((now, dport))
            st.svc.append((now, dport))
        trim_pairs(st.syn_ports, now - SCAN_WINDOW)
        trim_pairs(st.svc, now - BURST_WINDOW)

        if syn_only:
            unique_ports = len({p for _, p in st.syn_ports})
            syn_count = len(st.syn_ports)

            if unique_ports >= PORT_LIMIT:
                specific_attack = True
                emit(
                    src, dst, "port_scan",
                    f"TCP SYN port scan: {unique_ports} unique ports in {SCAN_WINDOW}s (latest port {dport})",
                    "TCP", dport,
                    {"unique_ports": unique_ports, "window_s": SCAN_WINDOW},
                    now,
                )
            elif syn_count >= SYN_FLOOD_LIMIT and syn_count > 5 * max(1, len(st.acks)):
                specific_attack = True
                emit(
                    src, dst, "syn_flood",
                    f"TCP SYN flood: {syn_count} SYN packets without ACK in {SCAN_WINDOW}s targeting port {dport}",
                    "TCP", dport,
                    {"syn_count": syn_count, "ack_count": len(st.acks), "window_s": SCAN_WINDOW},
                    now,
                )

            service = [p for _, p in st.svc if p in (21, 22)]
            if len(service) >= BURST_LIMIT:
                name = "SSH" if service.count(22) >= service.count(21) else "FTP"
                emit(
                    src, dst, "ssh_burst",
                    f"{name} rapid connection burst: {len(service)} new connections in {BURST_WINDOW}s",
                    "TCP", 22 if name == "SSH" else 21,
                    {"connections": len(service), "window_s": BURST_WINDOW},
                    now,
                )

        if Raw in pkt:
            inspect_payload(pkt, src, dst, int(tcp.dport), now)

    elif udp is not None:
        st.udp.append((now, dport))
        trim_pairs(st.udp, now - UDP_WINDOW)
        count = len(st.udp)
        unique_udp = len({p for _, p in st.udp})
        if count >= UDP_FLOOD_LIMIT:
            specific_attack = True
            emit(
                src, dst, "udp_flood",
                f"UDP flood: {count} datagrams in {UDP_WINDOW}s",
                "UDP", dport, {"datagrams": count, "unique_ports": unique_udp}, now,
            )
        elif unique_udp >= UDP_SCAN_PORTS:
            specific_attack = True
            emit(
                src, dst, "udp_flood",
                f"UDP port scan: {unique_udp} unique UDP ports in {UDP_WINDOW}s",
                "UDP", dport, {"datagrams": count, "unique_ports": unique_udp}, now,
            )

    elif ICMP in pkt:
        if int(pkt[ICMP].type) == 8:  # echo request
            st.icmp.append(now)
            trim(st.icmp, now - ICMP_WINDOW)
            if len(st.icmp) >= ICMP_LIMIT:
                specific_attack = True
                emit(
                    src, dst, "icmp_flood",
                    f"ICMP flood: {len(st.icmp)} echo requests in {ICMP_WINDOW}s",
                    "ICMP", None, {"echo_requests": len(st.icmp), "window_s": ICMP_WINDOW}, now,
                )

    if specific_attack:
        st.quiet_until = now + SCAN_WINDOW
    elif now >= st.quiet_until and len(st.pkts) > PACKET_LIMIT:
        emit(
            src, dst, "high_traffic",
            f"High packet rate: {len(st.pkts)} packets in {RATE_WINDOW}s from {src}",
            protocol, dport, {"packets": len(st.pkts), "window_s": RATE_WINDOW}, now,
        )


def analyze_packet(pkt: Any) -> None:
    try:
        _analyze(pkt, time.time())
    except Exception as exc:  # never let one malformed packet stop the sniffer
        warn_throttled("analyze", f"[INFERNO] Packet analysis error: {exc!r}")


# --------------------------------------------------------------------------
# Startup / shutdown
# --------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="INFERNO Scapy Network IDS")
    parser.add_argument("--iface", default="lo", help="interface to sniff (default: lo)")
    parser.add_argument("--backend", default="http://127.0.0.1:8000", help="INFERNO backend base URL")
    parser.add_argument("-v", "--verbose", action="store_true", help="print every inspected packet")
    return parser.parse_args()


def _handle_term(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def main() -> int:
    global ARGS, BACKEND, BACKEND_PORT, BACKEND_IPS
    ARGS = parse_args()
    BACKEND = ARGS.backend.rstrip("/")

    if os.geteuid() != 0:
        print("[x] Raw packet capture needs root. Run:  sudo .venv/bin/python ids.py", file=sys.stderr)
        return 1

    interfaces = get_if_list()
    if ARGS.iface not in interfaces:
        print(f"[x] Interface '{ARGS.iface}' not found. Available: {', '.join(interfaces)}", file=sys.stderr)
        return 2

    parsed = urlparse(BACKEND)
    host = parsed.hostname or "127.0.0.1"
    BACKEND_PORT = parsed.port or (443 if parsed.scheme == "https" else 80)
    BACKEND_IPS = {host}
    try:
        BACKEND_IPS.add(socket.gethostbyname(host))
    except OSError:
        pass

    conf.verb = 0
    signal.signal(signal.SIGTERM, _handle_term)

    print("=" * 62)
    print("       INFERNO - NETWORK INTRUSION DETECTION SYSTEM")
    print("=" * 62)
    print(f"Interface : {ARGS.iface}")
    print(f"Backend   : {BACKEND}")
    print("Rules     : port scan | packet rate | SYN flood | ICMP flood |")
    print("            UDP flood/scan | ARP spoof | HTTP payload | SSH/FTP burst")
    print("Press Ctrl+C to stop.\n", flush=True)

    try:
        requests.get(f"{BACKEND}/api/dashboard/summary", timeout=3).raise_for_status()
        print("[+] Backend reachable.", flush=True)
    except requests.RequestException as exc:
        print(f"[!] Backend not reachable yet ({exc}). Events will be sent once it is up.", flush=True)

    sender = threading.Thread(target=sender_loop, name="sender", daemon=True)
    batcher = threading.Thread(target=batcher_loop, name="batcher", daemon=True)
    sender.start()
    batcher.start()

    try:
        sniff(
            iface=ARGS.iface,
            prn=analyze_packet,
            store=False,
            stop_filter=lambda _pkt: stop_event.is_set(),
        )
    except KeyboardInterrupt:
        pass
    except (OSError, PermissionError) as exc:
        print(f"[x] Sniffing failed: {exc}", file=sys.stderr)
        return 3
    finally:
        stop_event.set()
        flush_counters()
        send_queue.put(("stop", {}))
        sender.join(timeout=3)
        print("\n[*] IDS stopped.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
