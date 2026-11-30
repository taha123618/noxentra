"""Network Traffic Intelligence for defensive analysis of captured traffic.

Reads classic PCAP files (libpcap, Ethernet or raw IP) and Zeek TSV logs with no
third-party dependency, extracts DNS queries, HTTP requests, TLS ClientHello
metadata and connection timing, then flags DNS tunneling, suspicious beaconing,
cleartext credentials, and obsolete TLS versions. Analysis only: it never sends
traffic.
"""

from __future__ import annotations

import itertools
import math
import socket
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from noxentra.findings import Finding

_TLS_VERSIONS = {
    0x0301: "TLS1.0",
    0x0302: "TLS1.1",
    0x0303: "TLS1.2",
    0x0304: "TLS1.3",
}
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"OPTIONS ", b"DELETE ", b"PATCH ")


@dataclass
class DnsQuery:
    timestamp: float
    src: str
    dst: str
    name: str
    qtype: int = 1


@dataclass
class HttpRequest:
    timestamp: float
    src: str
    dst: str
    method: str
    host: str
    path: str
    has_auth: bool = False


@dataclass
class TlsHello:
    timestamp: float
    src: str
    dst: str
    sni: str = ""
    version: str = ""


@dataclass
class Flow:
    timestamp: float
    src: str
    dst: str
    dport: int
    proto: str = "tcp"


@dataclass
class TrafficSummary:
    """Everything extracted from one capture or Zeek log set."""

    source: str
    packets: int = 0
    dns_queries: list[DnsQuery] = field(default_factory=list)
    http_requests: list[HttpRequest] = field(default_factory=list)
    tls_hellos: list[TlsHello] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)


# ── PCAP decoding ─────────────────────────────────────────────────────────────

def _read_pcap(path: Path) -> tuple[list[tuple[float, int, bytes]], int]:
    """Return `(timestamp, linktype, frame)` records and the capture linktype."""
    raw = path.read_bytes()
    if len(raw) < 24:
        return [], 0
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        return [], 0
    try:
        _magic, _vmaj, _vmin, _tz, _sig, _snap, linktype = struct.unpack(endian + "IHHiIII", raw[:24])
    except struct.error:
        return [], 0

    records: list[tuple[float, int, bytes]] = []
    offset = 24
    while offset + 16 <= len(raw):
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", raw[offset:offset + 16])
        offset += 16
        if incl <= 0 or offset + incl > len(raw):
            break
        ts = sec + (frac / 1_000_000_000 if nano else frac / 1_000_000)
        records.append((ts, linktype, raw[offset:offset + incl]))
        offset += incl
    return records, linktype


def _ipv4(data: bytes):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    total = struct.unpack("!H", data[2:4])[0] or len(data)
    payload = data[ihl:total] if total >= ihl else data[ihl:]
    return (
        socket.inet_ntop(socket.AF_INET, data[12:16]),
        socket.inet_ntop(socket.AF_INET, data[16:20]),
        data[9],
        payload,
    )


def _ipv6(data: bytes):
    if len(data) < 40 or data[0] >> 4 != 6:
        return None
    payload_len = struct.unpack("!H", data[4:6])[0]
    end = 40 + payload_len if payload_len else len(data)
    return (
        socket.inet_ntop(socket.AF_INET6, data[8:24]),
        socket.inet_ntop(socket.AF_INET6, data[24:40]),
        data[6],  # next header; extension headers are not followed
        data[40:end],
    )


def _network_payload(linktype: int, frame: bytes):
    """Strip the link layer and return `(src, dst, ip_proto, transport_payload)`."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8) and len(frame) >= offset + 4:
            ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
            offset += 4
        if ethertype == 0x0800:
            return _ipv4(frame[offset:])
        if ethertype == 0x86DD:
            return _ipv6(frame[offset:])
        return None
    if linktype in (101, 228):  # raw IP
        return _ipv4(frame)
    if linktype == 113 and len(frame) >= 16:  # Linux cooked capture v1
        proto = struct.unpack("!H", frame[14:16])[0]
        return _ipv4(frame[16:]) if proto == 0x0800 else None
    return None


def _dns_name(payload: bytes) -> str:
    if len(payload) < 13:
        return ""
    labels: list[str] = []
    idx = 12
    while idx < len(payload):
        length = payload[idx]
        if length == 0 or length & 0xC0:
            break
        idx += 1
        labels.append(payload[idx:idx + length].decode("ascii", errors="replace"))
        idx += length
    return ".".join(labels)


def _tls_client_hello(payload: bytes) -> tuple[str, str] | None:
    """Return `(sni, tls_version)` from a TLS ClientHello record, else None."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    body = payload[5:]
    if len(body) < 38 or body[0] != 0x01:  # handshake type client_hello
        return None
    hello = body[4:]
    if len(hello) < 35:
        return None
    version = _TLS_VERSIONS.get(struct.unpack("!H", hello[0:2])[0], "")
    idx = 34  # version(2) + random(32)
    if idx >= len(hello):
        return None
    idx += 1 + hello[idx]                       # session id
    if idx + 2 > len(hello):
        return None
    idx += 2 + struct.unpack("!H", hello[idx:idx + 2])[0]   # cipher suites
    if idx >= len(hello):
        return None
    idx += 1 + hello[idx]                       # compression methods
    sni = ""
    if idx + 2 <= len(hello):
        ext_end = min(len(hello), idx + 2 + struct.unpack("!H", hello[idx:idx + 2])[0])
        idx += 2
        while idx + 4 <= ext_end:
            etype, elen = struct.unpack("!HH", hello[idx:idx + 4])
            idx += 4
            ext = hello[idx:idx + elen]
            idx += elen
            if etype == 0 and len(ext) >= 5:
                j = 2
                while j + 3 <= len(ext):
                    ntype = ext[j]
                    nlen = struct.unpack("!H", ext[j + 1:j + 3])[0]
                    j += 3
                    if ntype == 0:
                        sni = ext[j:j + nlen].decode("ascii", errors="replace")
                    j += nlen
            elif etype == 43 and len(ext) >= 3:
                best = struct.unpack("!H", ext[-2:])[0]
                version = _TLS_VERSIONS.get(best, version)
    return sni, version


def _http_request(payload: bytes) -> tuple[str, str, str, bool] | None:
    if not payload.startswith(_HTTP_METHODS):
        return None
    head = payload.split(b"\r\n\r\n", 1)[0][:8192]
    lines = head.split(b"\r\n")
    try:
        method, path, _ver = lines[0].decode("latin-1").split(" ", 2)
    except ValueError:
        return None
    host = ""
    has_auth = False
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        header = name.strip().lower()
        if header == b"host":
            host = value.strip().decode("latin-1", errors="replace")
        elif header == b"authorization":
            has_auth = True
    return method, host, path, has_auth


def analyze_pcap(path: Path) -> TrafficSummary:
    """Parse a PCAP file into normalized DNS/HTTP/TLS/flow observations."""
    summary = TrafficSummary(source=str(path))
    records, _linktype = _read_pcap(path)
    for ts, linktype, frame in records:
        net = _network_payload(linktype, frame)
        if not net:
            continue
        src, dst, proto, transport = net
        if proto == 17 and len(transport) >= 8:
            sport, dport = struct.unpack("!HH", transport[0:4])
            payload = transport[8:]
            if 53 in (sport, dport):
                name = _dns_name(payload)
                if name:
                    qtype = 1
                    if len(payload) >= 12:
                        idx = 12
                        while idx < len(payload) and payload[idx] and not payload[idx] & 0xC0:
                            idx += 1 + payload[idx]
                        if idx + 4 <= len(payload):
                            qtype = struct.unpack("!H", payload[idx + 1:idx + 3])[0]
                    summary.dns_queries.append(DnsQuery(ts, src, dst, name, qtype))
            summary.flows.append(Flow(ts, src, dst, dport, "udp"))
            summary.packets += 1
        elif proto == 6 and len(transport) >= 20:
            sport, dport = struct.unpack("!HH", transport[0:4])
            offset = (transport[12] >> 4) * 4
            payload = transport[offset:] if offset >= 20 else b""
            summary.packets += 1
            summary.flows.append(Flow(ts, src, dst, dport, "tcp"))
            http = _http_request(payload)
            if http:
                method, host, req_path, has_auth = http
                summary.http_requests.append(
                    HttpRequest(ts, src, dst, method, host, req_path, has_auth))
            tls = _tls_client_hello(payload)
            if tls:
                sni, version = tls
                summary.tls_hellos.append(TlsHello(ts, src, dst, sni, version))
    return summary


# ── Zeek ingestion ────────────────────────────────────────────────────────────

def parse_zeek_log(path: Path) -> list[dict[str, str]]:
    """Parse a Zeek TSV log into dicts using its `#fields` header."""
    rows: list[dict[str, str]] = []
    fields: list[str] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return rows
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if not line.strip() or line.startswith("#"):
            continue
        if not fields:
            continue
        values = line.split("\t")
        rows.append(dict(zip(fields, values)))
    return rows


def analyze_zeek(directory: Path) -> TrafficSummary:
    """Extract DNS queries and connections from `dns.log` / `conn.log` in a directory."""
    summary = TrafficSummary(source=str(directory))
    dns_log = directory / "dns.log"
    conn_log = directory / "conn.log"
    for row in parse_zeek_log(dns_log):
        try:
            ts = float(row.get("ts") or 0)
        except ValueError:
            ts = 0.0
        name = row.get("query") or ""
        if name and name != "-":
            summary.dns_queries.append(
                DnsQuery(ts, row.get("id.orig_h", ""), row.get("id.resp_h", ""), name))
    for row in parse_zeek_log(conn_log):
        try:
            ts = float(row.get("ts") or 0)
            dport = int(row.get("id.resp_p") or 0)
        except ValueError:
            continue
        summary.flows.append(
            Flow(ts, row.get("id.orig_h", ""), row.get("id.resp_h", ""), dport,
                 row.get("proto") or "tcp"))
        summary.packets += 1
    return summary


# ── Detection ─────────────────────────────────────────────────────────────────

def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def detect_dns_tunneling(summary: TrafficSummary, *, min_queries: int = 8) -> list[Finding]:
    """Flag parents receiving many long, high-entropy subdomain labels."""
    parents: dict[str, list[str]] = defaultdict(list)
    for query in summary.dns_queries:
        labels = query.name.rstrip(".").split(".")
        if len(labels) >= 3:
            parents[".".join(labels[-2:])].append(".".join(labels[:-2]))

    ts = datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for parent, subs in sorted(parents.items()):
        if len(subs) < min_queries:
            continue
        avg_len = sum(len(s) for s in subs) / len(subs)
        avg_entropy = sum(_entropy(s.replace(".", "")) for s in subs) / len(subs)
        if avg_len > 24 or avg_entropy > 3.6:
            findings.append(Finding(
                kind="vulnerability",
                target=parent,
                name=(f"Possible DNS tunneling: {len(subs)} unique labels under {parent} "
                      f"(avg length {avg_len:.0f}, entropy {avg_entropy:.1f})"),
                severity="high",
                source_tool="traffic",
                details={"detector": "dns_tunneling", "queries": len(subs),
                         "avg_label_length": round(avg_len, 1),
                         "avg_entropy": round(avg_entropy, 2)},
                raw=", ".join(subs[:5]),
                timestamp=ts,
            ))
    return findings


def detect_beaconing(summary: TrafficSummary, *, min_connections: int = 6) -> list[Finding]:
    """Flag repeated connections to one destination at a near-constant interval.

    DNS and NTP are handled elsewhere; treating their regular query cadence as C2
    beaconing produces false positives on almost every capture.
    """
    times: dict[tuple[str, int, str], list[float]] = defaultdict(list)
    for flow in summary.flows:
        if flow.dport in (53, 123, 5353):
            continue
        times[(flow.dst, flow.dport, flow.proto)].append(flow.timestamp)

    ts = datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for (dst, dport, proto), stamps in sorted(times.items()):
        stamps = sorted(stamps)
        if len(stamps) < min_connections:
            continue
        intervals = [b - a for a, b in itertools.pairwise(stamps) if b > a]
        if len(intervals) < min_connections - 1:
            continue
        mean = sum(intervals) / len(intervals)
        if mean < 1:
            continue
        variance = sum((i - mean) ** 2 for i in intervals) / len(intervals)
        jitter = math.sqrt(variance) / mean
        if jitter < 0.2:
            findings.append(Finding(
                kind="misconfiguration",
                target=f"{dst}:{dport}/{proto}",
                name=(f"Suspicious beaconing: {len(stamps)} connections every "
                      f"~{mean:.0f}s (jitter {jitter:.2f})"),
                severity="medium",
                source_tool="traffic",
                details={"detector": "beaconing", "connections": len(stamps),
                         "mean_interval_s": round(mean, 1),
                         "jitter_ratio": round(jitter, 3)},
                raw=f"{dst}:{dport}",
                timestamp=ts,
            ))
    return findings


def detect_traffic_risks(summary: TrafficSummary) -> list[Finding]:
    """Run every traffic detector and return severity-ordered findings."""
    ts = datetime.now(timezone.utc).isoformat()
    findings = [*detect_dns_tunneling(summary), *detect_beaconing(summary)]

    for req in summary.http_requests:
        if req.has_auth:
            findings.append(Finding(
                kind="vulnerability",
                target=f"{req.host or req.dst}{req.path}",
                name="Credentials sent over cleartext HTTP",
                severity="high",
                source_tool="traffic",
                details={"detector": "cleartext_auth", "host": req.host, "method": req.method},
                raw=f"{req.method} {req.path}",
                timestamp=ts,
            ))
            break

    for hello in summary.tls_hellos:
        if hello.version in ("TLS1.0", "TLS1.1"):
            findings.append(Finding(
                kind="misconfiguration",
                target=hello.sni or hello.dst,
                name=f"Obsolete TLS version negotiated in ClientHello ({hello.version})",
                severity="medium",
                source_tool="traffic",
                details={"detector": "tls_version", "version": hello.version},
                raw=hello.sni,
                timestamp=ts,
            ))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
    return sorted(findings, key=lambda f: order.get(f.severity, 9))


def analyze(path: Path) -> tuple[TrafficSummary, list[Finding]]:
    """Analyze a PCAP file or a directory of Zeek logs."""
    if path.is_dir():
        summary = analyze_zeek(path)
    else:
        summary = analyze_pcap(path)
    return summary, detect_traffic_risks(summary)
