"""Capability-based tool selection over the existing catalog tags.

Capabilities sit above tags: they describe what an operator needs to *do*
("http-probe", "vuln-scan") and resolve to catalog tools through the fixed
taxonomy, so tool choice follows intent instead of a hardcoded tool list.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    """A named operator capability and how to recognize tools that provide it."""

    id: str
    description: str
    tags: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()


CAPABILITIES: dict[str, Capability] = {
    "subdomain-enum": Capability(
        "subdomain-enum", "Discover subdomains and related DNS names",
        ("subdomain-enum",), ("subfinder", "amass", "puredns")),
    "dns-resolution": Capability(
        "dns-resolution", "Resolve and validate DNS records", ("dns",), ("dnsx", "dig")),
    "port-scan": Capability(
        "port-scan", "Scan hosts for open TCP/UDP ports", ("port-scan",), ("nmap", "naabu")),
    "service-fingerprint": Capability(
        "service-fingerprint", "Identify services, versions, and technologies",
        ("fingerprint",), ("whatweb", "nmap")),
    "http-probe": Capability(
        "http-probe", "Probe live HTTP(S) endpoints and status codes", ("web", "scanner"),
        ("httpx",)),
    "web-crawl": Capability(
        "web-crawl", "Crawl an application for URLs and endpoints", ("crawler",), ("katana", "gospider")),
    "web-fuzz": Capability(
        "web-fuzz", "Brute-force/fuzz paths, parameters, and vhosts",
        ("bruteforce", "fuzzing"), ("ffuf", "feroxbuster", "gobuster")),
    "vuln-scan": Capability(
        "vuln-scan", "Template/module-driven vulnerability scanning", ("vuln-scan",), ("nuclei",)),
    "tls-audit": Capability(
        "tls-audit", "Inspect TLS versions, ciphers, and certificates", (), ("tlsx", "testssl", "sslscan")),
    "secret-scan": Capability(
        "secret-scan", "Find committed credentials and tokens", ("git-secrets",), ("gitleaks", "trufflehog")),
    "sast": Capability(
        "sast", "Static analysis of source code", (), ("semgrep", "sast")),
    "container-scan": Capability(
        "container-scan", "Scan container images and SBOMs", (), ("trivy", "grype")),
    "cloud-audit": Capability(
        "cloud-audit", "Audit cloud accounts and IAM posture", ("cloud",), ("cloudsplaining", "prowler")),
    "iac-scan": Capability(
        "iac-scan", "Scan infrastructure-as-code for misconfigurations", (), ("terrascan", "checkov", "kube-linter")),
    "ad-attack": Capability(
        "ad-attack", "Active Directory enumeration and attack paths", ("active-directory",), ("bloodhound",)),
    "wireless": Capability(
        "wireless", "Wireless discovery and assessment", ("wireless",), ("aircrack",)),
    "osint": Capability(
        "osint", "Passive open-source intelligence gathering", ("osint",), ("theharvester", "shodan")),
    "pcap-analysis": Capability(
        "pcap-analysis", "Analyze captured network traffic", ("pcap",), ("zeek", "tshark", "suricata")),
    "exploitation": Capability(
        "exploitation", "Exploit frameworks and proof-of-concept validation", ("exploitation",), ("metasploit",)),
}


@dataclass
class ToolMatch:
    """A catalog tool and the capabilities it provides."""

    tool: object
    capabilities: list[str]
    score: int


def capabilities_for_tool(tool) -> list[str]:
    """Return the capability ids a catalog tool provides (tags first, title keywords second)."""
    tags = {str(t).lower() for t in (getattr(tool, "TAGS", ()) or ())}
    title = str(getattr(tool, "TITLE", "")).lower()
    found: list[str] = []
    for cap_id, cap in CAPABILITIES.items():
        if tags & set(cap.tags) or any(k in title for k in cap.keywords):
            found.append(cap_id)
    return found


def select_tools(
    tools: list,
    wanted: list[str] | tuple[str, ...],
    *,
    require_all: bool = False,
) -> list[ToolMatch]:
    """Rank catalog tools by how many of the wanted capabilities they provide."""
    wanted_set = {w for w in wanted if w in CAPABILITIES}
    unknown = [w for w in wanted if w not in CAPABILITIES]
    if unknown:
        raise ValueError(f"Unknown capabilities: {', '.join(sorted(unknown))}")
    matches: list[ToolMatch] = []
    for tool in tools:
        caps = capabilities_for_tool(tool)
        hit = [c for c in caps if c in wanted_set]
        if not hit or (require_all and len(hit) != len(wanted_set)):
            continue
        matches.append(ToolMatch(tool=tool, capabilities=hit, score=len(hit)))
    return sorted(
        matches,
        key=lambda m: (-m.score, str(getattr(m.tool, "TITLE", "")).lower()),
    )


def catalog_tools() -> list:
    """Flat list of every catalog tool across collections."""
    from noxentra import toolbox

    return [tool for tool, _cat in toolbox.collect_all_tools()]


def coverage(tools: list | None = None) -> dict[str, list[str]]:
    """Map every capability to the titles of tools that provide it."""
    tools = tools if tools is not None else catalog_tools()
    out: dict[str, list[str]] = {cap: [] for cap in CAPABILITIES}
    for tool in tools:
        title = str(getattr(tool, "TITLE", ""))
        for cap in capabilities_for_tool(tool):
            out[cap].append(title)
    return {cap: sorted(titles) for cap, titles in out.items()}
