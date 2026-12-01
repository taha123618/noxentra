"""Advanced DNS Security Intelligence (records, DNSSEC, SPF/DMARC, dangling CNAME, snapshots)."""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from noxentra.findings import Finding
from noxentra.storage import write_json

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV", "PTR", "DS", "DNSKEY")

# Common DKIM selectors probed by the passive email-security check.
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim")


@dataclass
class DnsSnapshot:
    """Point-in-time DNS intelligence snapshot for a domain."""

    domain: str
    captured_at: str
    records: dict[str, list[str]] = field(default_factory=dict)
    dmarc: list[str] = field(default_factory=list)


def query_record(domain: str, rtype: str, *, timeout: int = 10) -> list[str]:
    """Query DNS records for `domain` using list-form `dig` or stdlib socket fallback."""
    # A leading dash or '+' would be parsed as a `dig` option (argument injection).
    if not domain or domain.startswith(("-", "+")):
        return []
    rtype_u = rtype.upper()
    if shutil.which("dig"):
        try:
            res = subprocess.run(
                ["dig", "+short", "+time=3", "+tries=1", domain, rtype_u],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            if res.returncode == 0:
                return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        except (OSError, subprocess.TimeoutExpired):
            pass

    if rtype_u in ("A", "AAAA"):
        fam = socket.AF_INET if rtype_u == "A" else socket.AF_INET6
        try:
            infos = socket.getaddrinfo(domain, None, fam)
            return sorted({str(info[4][0]) for info in infos})
        except OSError:
            return []
    return []


def collect_dns_snapshot(domain: str, types: tuple[str, ...] = RECORD_TYPES) -> DnsSnapshot:
    """Collect DNS records and `_dmarc.<domain>` TXT records into a snapshot."""
    records: dict[str, list[str]] = {}
    for rtype in types:
        vals = query_record(domain, rtype)
        if vals:
            records[rtype] = vals
    dmarc = query_record(f"_dmarc.{domain}", "TXT")
    return DnsSnapshot(
        domain=domain,
        captured_at=datetime.now(timezone.utc).isoformat(),
        records=records,
        dmarc=dmarc,
    )


def audit_email_security(domain: str, txt_records: list[str], dmarc_records: list[str]) -> list[Finding]:
    """Evaluate SPF and DMARC posture from TXT records."""
    ts = datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    spf = [r.strip('"') for r in txt_records if "v=spf1" in r.lower()]
    if not spf:
        findings.append(
            Finding(
                kind="misconfiguration",
                target=domain,
                name="Missing SPF record (v=spf1)",
                severity="medium",
                source_tool="dns_intel",
                details={"check": "spf"},
                raw="",
                timestamp=ts,
            )
        )
    elif any("+all" in r.lower() for r in spf):
        findings.append(
            Finding(
                kind="misconfiguration",
                target=domain,
                name="Permissive SPF record using '+all'",
                severity="high",
                source_tool="dns_intel",
                details={"check": "spf", "record": spf[0]},
                raw=spf[0],
                timestamp=ts,
            )
        )

    dmarc = [r.strip('"') for r in dmarc_records if "v=dmarc1" in r.lower()]
    if not dmarc:
        findings.append(
            Finding(
                kind="misconfiguration",
                target=domain,
                name="Missing DMARC record (_dmarc)",
                severity="medium",
                source_tool="dns_intel",
                details={"check": "dmarc"},
                raw="",
                timestamp=ts,
            )
        )
    elif any("p=none" in r.lower() for r in dmarc):
        findings.append(
            Finding(
                kind="misconfiguration",
                target=domain,
                name="DMARC policy in monitoring-only mode (p=none)",
                severity="low",
                source_tool="dns_intel",
                details={"check": "dmarc", "record": dmarc[0]},
                raw=dmarc[0],
                timestamp=ts,
            )
        )
    return findings


def check_delegation(
    domain: str,
    ns_records: list[str],
    *,
    addresses: dict[str, list[str]] | None = None,
) -> list[Finding]:
    """Assess nameserver delegation health (missing NS, no redundancy, lame NS).

    `addresses` maps an NS hostname to its resolved IPs; pass an empty list for an
    NS to flag it as a lame delegation. Omit it (or the key) to skip that check.
    """
    ts = datetime.now(timezone.utc).isoformat()
    names = [n.rstrip(".").lower() for n in ns_records if n.strip()]
    if not names:
        return [
            Finding(
                kind="misconfiguration",
                target=domain,
                name="No authoritative NS records published",
                severity="medium",
                source_tool="dns_intel",
                details={"check": "delegation"},
                raw="",
                timestamp=ts,
            )
        ]

    findings: list[Finding] = []
    if len(names) == 1:
        findings.append(
            Finding(
                kind="misconfiguration",
                target=domain,
                name="Single nameserver (no delegation redundancy)",
                severity="low",
                source_tool="dns_intel",
                details={"check": "delegation", "ns": names[0]},
                raw=names[0],
                timestamp=ts,
            )
        )
    if addresses is not None:
        for name in names:
            if name in addresses and not addresses[name]:
                findings.append(
                    Finding(
                        kind="misconfiguration",
                        target=domain,
                        name=f"Lame delegation: nameserver {name} does not resolve",
                        severity="medium",
                        source_tool="dns_intel",
                        details={"check": "delegation", "ns": name},
                        raw=name,
                        timestamp=ts,
                    )
                )
    return findings


def check_dkim(
    domain: str,
    *,
    selectors: tuple[str, ...] = DKIM_SELECTORS,
    resolver=None,
) -> list[Finding]:
    """Look for a DKIM public key under common `<selector>._domainkey.<domain>` names."""
    query_txt = resolver or (lambda name: query_record(name, "TXT"))
    for selector in selectors:
        records = query_txt(f"{selector}._domainkey.{domain}")
        if any("v=dkim1" in r.lower() for r in records):
            return []
    return [
        Finding(
            kind="misconfiguration",
            target=domain,
            name="No DKIM record found for common selectors",
            severity="low",
            source_tool="dns_intel",
            details={"check": "dkim", "selectors": list(selectors)},
            raw="",
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
    ]


def check_dnssec(domain: str, records: dict[str, list[str]]) -> list[Finding]:
    """Check whether DS and DNSKEY records are published for DNSSEC."""
    ts = datetime.now(timezone.utc).isoformat()
    if not records.get("DS") and not records.get("DNSKEY"):
        return [
            Finding(
                kind="misconfiguration",
                target=domain,
                name="DNSSEC not enabled (missing DS and DNSKEY records)",
                severity="info",
                source_tool="dns_intel",
                details={"check": "dnssec"},
                raw="",
                timestamp=ts,
            )
        ]
    return []


def check_dangling_cname(
    domain: str,
    cname_records: list[str],
    *,
    resolver=None,
) -> list[Finding]:
    """Flag CNAME targets that fail to resolve (potential dangling CNAME / takeover)."""
    ts = datetime.now(timezone.utc).isoformat()
    resolve = resolver or (lambda host: query_record(host, "A"))
    findings: list[Finding] = []
    for target in cname_records:
        clean = target.rstrip(".")
        if clean and not resolve(clean):
            findings.append(
                Finding(
                    kind="vulnerability",
                    target=domain,
                    name=f"Potential dangling CNAME -> {clean}",
                    severity="high",
                    source_tool="dns_intel",
                    details={"check": "dangling_cname", "cname": clean},
                    raw=target,
                    timestamp=ts,
                )
            )
    return findings


def audit_dns_security(
    snap: DnsSnapshot,
    *,
    resolver=None,
    dkim_selectors: tuple[str, ...] = (),
) -> list[Finding]:
    """Run all passive DNS security checks on a collected snapshot.

    `dkim_selectors` is opt-in because probing selectors issues extra DNS queries;
    pass `DKIM_SELECTORS` to include the DKIM check.
    """
    txt = snap.records.get("TXT", [])
    cnames = snap.records.get("CNAME", [])
    findings = [
        *audit_email_security(snap.domain, txt, snap.dmarc),
        *check_dnssec(snap.domain, snap.records),
        *check_delegation(snap.domain, snap.records.get("NS", [])),
        *check_dangling_cname(snap.domain, cnames, resolver=resolver),
    ]
    if dkim_selectors:
        findings.extend(check_dkim(snap.domain, selectors=dkim_selectors, resolver=resolver))
    return findings


def snapshot_path(workspace: Path, domain: str) -> Path:
    """Return a traversal-safe snapshot path for `domain`.

    Domains are user input and end up in a filename, so strip path separators,
    Windows-reserved characters, and leading/trailing dots before joining.
    """
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", domain).strip(".")
    return workspace / f"dns.{safe or 'domain'}.json"


def save_dns_snapshot(path: Path, snap: DnsSnapshot) -> None:
    """Persist a DNS snapshot atomically."""
    write_json(path, asdict(snap), indent=2)


def load_dns_snapshot(path: Path) -> DnsSnapshot | None:
    """Load a previously saved DNS snapshot, or return None.

    A snapshot whose shape no longer matches `DnsSnapshot` (hand-edited or written
    by an older version) is treated as missing instead of raising.
    """
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        snap = DnsSnapshot(**data)
    except TypeError:
        return None
    if not isinstance(snap.domain, str) or not isinstance(snap.captured_at, str):
        return None
    return snap


def diff_dns_snapshots(prev: DnsSnapshot, curr: DnsSnapshot) -> dict[str, dict[str, list[str]]]:
    """Compare two DNS snapshots and return added and removed record values per type."""
    added: dict[str, list[str]] = {}
    removed: dict[str, list[str]] = {}
    all_types = sorted(set(prev.records) | set(curr.records))
    for rtype in all_types:
        p_set = set(prev.records.get(rtype, []))
        c_set = set(curr.records.get(rtype, []))
        if c_set - p_set:
            added[rtype] = sorted(c_set - p_set)
        if p_set - c_set:
            removed[rtype] = sorted(p_set - c_set)
    return {"added": added, "removed": removed}
