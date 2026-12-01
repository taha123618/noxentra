"""OSI Layer & Protocol Intelligence mapped onto Noxentra's catalog and findings."""

from __future__ import annotations

from dataclasses import dataclass

from noxentra.findings import Finding

OSI_LAYERS: dict[str, str] = {
    "L1": "Physical (hardware, RF, local infrastructure)",
    "L2": "Data Link (Ethernet, ARP, VLAN, wireless)",
    "L3": "Network (IP, ICMP, routing)",
    "L4": "Transport (TCP, UDP, port scanning)",
    "L5": "Session (auth sessions, SMB/RPC/SSH)",
    "L6": "Presentation (TLS/SSL, certificates, encoding)",
    "L7": "Application (HTTP, DNS, APIs, SAST/SCA)",
}

_TAG_TO_LAYER: dict[str, tuple[str, tuple[str, ...]]] = {
    "wireless": ("L2", ("802.11", "ARP")),
    "mitm": ("L2", ("ARP", "Ethernet")),
    "sniffing": ("L2", ("Ethernet", "PCAP")),
    "network": ("L3", ("IP", "ICMP")),
    "port-scan": ("L4", ("TCP", "UDP")),
    "ddos": ("L4", ("TCP", "UDP")),
    "active-directory": ("L5", ("SMB", "Kerberos", "LDAP")),
    "kerberos": ("L5", ("Kerberos", "TCP")),
    "dns": ("L7", ("DNS", "UDP", "TCP")),
    "subdomain-enum": ("L7", ("DNS",)),
    "web": ("L7", ("HTTP", "HTTPS")),
    "api": ("L7", ("HTTP", "HTTPS", "GraphQL")),
    "cloud": ("L7", ("HTTPS", "REST")),
    "scanner": ("L7", ("HTTP", "TLS")),
}


@dataclass(frozen=True)
class OsiMapping:
    """OSI layer and protocol classification for a tool or finding."""

    primary: str
    related: tuple[str, ...]
    protocols: tuple[str, ...]


def classify_tags_osi(tags: list[str] | tuple[str, ...], title: str = "") -> OsiMapping:
    """Map catalog tags and tool title to primary/related OSI layers and protocols."""
    low_title = title.lower()
    if "tls" in low_title or "ssl" in low_title:
        return OsiMapping(primary="L6", related=("L4", "L3"), protocols=("TLS", "TCP", "IP"))

    layers: list[str] = []
    protos: list[str] = []
    for tag in tags:
        entry = _TAG_TO_LAYER.get(tag.lower())
        if entry:
            lyr, p_list = entry
            if lyr not in layers:
                layers.append(lyr)
            for p in p_list:
                if p not in protos:
                    protos.append(p)

    if not layers:
        return OsiMapping(primary="L7", related=(), protocols=("HTTP",))
    return OsiMapping(
        primary=layers[0],
        related=tuple(layers[1:]),
        protocols=tuple(protos),
    )


def classify_finding_osi(finding: Finding) -> str:
    """Classify a Finding into an OSI layer (`L2`..`L7`)."""
    tool = finding.source_tool.lower()
    if tool in ("tlsx",):
        return "L6"
    if tool in ("nmap",):
        return "L4"
    if tool in ("subfinder", "dnsx", "dns_intel"):
        return "L7"
    if finding.kind in ("subdomain", "service", "vulnerability", "misconfiguration", "secret", "iam-risk"):
        return "L7"
    return "L7"


def osi_coverage(findings: list[Finding]) -> dict[str, dict[str, object]]:
    """Summarize finding counts and assessment coverage across OSI layers L1-L7."""
    counts = {layer: 0 for layer in OSI_LAYERS}
    for f in findings:
        layer = classify_finding_osi(f)
        counts[layer] = counts.get(layer, 0) + 1

    out: dict[str, dict[str, object]] = {}
    for layer, desc in OSI_LAYERS.items():
        if layer == "L1":
            status = "local_physical_only"
        else:
            status = "assessed" if counts[layer] > 0 else "unassessed"
        out[layer] = {"description": desc, "findings": counts[layer], "status": status}
    return out


def filter_tools_by_osi(
    tools: list,
    *,
    layer: str | None = None,
    protocol: str | None = None,
) -> list:
    """Filter catalog tool objects by OSI layer (e.g. `L7`) or protocol (e.g. `DNS`)."""
    matched = []
    want_layer = layer.upper() if layer else None
    want_proto = protocol.upper() if protocol else None
    for t in tools:
        tags = getattr(t, "TAGS", ()) or ()
        title = getattr(t, "TITLE", "")
        mapping = classify_tags_osi(tags, title)
        if want_layer and want_layer != mapping.primary and want_layer not in mapping.related:
            continue
        if want_proto and want_proto not in {p.upper() for p in mapping.protocols}:
            continue
        matched.append(t)
    return matched
