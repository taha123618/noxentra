"""Automatic cross-tool finding correlation.

Individual tools report fragments: httpx sees a service, tlsx sees its
certificate, nuclei reports a CVE on the same URL. Correlation groups those
fragments by shared evidence so the report leads with one issue per root cause
instead of N tool-specific rows.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from noxentra.findings import Finding
from noxentra.urlutil import url_host
from noxentra.vuln_intel import extract_identifiers

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


@dataclass
class CorrelationGroup:
    """A set of findings that describe the same underlying issue or asset."""

    key: str
    title: str
    reason: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def severity(self) -> str:
        return min((f.severity.lower() for f in self.findings),
                   key=lambda s: _SEV_ORDER.get(s, 9), default="unknown")

    @property
    def tools(self) -> list[str]:
        return sorted({f.source_tool for f in self.findings})


def _host(target: str) -> str:
    t = target.strip()
    if t.startswith(("http://", "https://")):
        return url_host(t) or t.lower()
    return t.split(":", 1)[0].split("/", 1)[0].lower()


def _norm_name(name: str) -> str:
    return " ".join(name.lower().split())


def correlate_findings(findings: list[Finding]) -> list[CorrelationGroup]:
    """Group findings by shared CVE, shared host, and cross-tool duplicate names."""
    groups: list[CorrelationGroup] = []

    # 1. Same CVE reported by multiple tools / targets.
    by_cve: dict[str, list[Finding]] = {}
    for f in findings:
        cves, _cwes = extract_identifiers(f)
        for cve in cves:
            by_cve.setdefault(cve, []).append(f)
    for cve, group in sorted(by_cve.items()):
        if len({f.target for f in group}) > 1 or len({f.source_tool for f in group}) > 1:
            groups.append(CorrelationGroup(
                key=f"cve:{cve}",
                title=f"{cve} across {len({f.target for f in group})} target(s)",
                reason="Same CVE identifier reported by multiple tools or targets",
                findings=group,
            ))

    # 2. Multiple distinct tools reporting on the same host.
    by_host: dict[str, list[Finding]] = {}
    for f in findings:
        host = _host(f.target)
        if host:
            by_host.setdefault(host, []).append(f)
    for host, group in sorted(by_host.items()):
        tools = {f.source_tool for f in group}
        non_info = [f for f in group if f.severity.lower() not in ("info", "unknown")]
        if len(tools) >= 2 and len(non_info) >= 1:
            groups.append(CorrelationGroup(
                key=f"host:{host}",
                title=f"{len(group)} correlated findings on {host}",
                reason="Multiple tools reported against the same host",
                findings=group,
            ))

    # 3. Same finding name observed through different tools (parser overlap).
    by_name: dict[str, list[Finding]] = {}
    for f in findings:
        by_name.setdefault(_norm_name(f.name), []).append(f)
    for name, group in sorted(by_name.items()):
        if len({f.source_tool for f in group}) > 1:
            groups.append(CorrelationGroup(
                key=f"name:{name}",
                title=f"Cross-tool duplicate: {name}",
                reason="Identical finding name reported by multiple tools",
                findings=group,
            ))
    return groups


def summarize(groups: list[CorrelationGroup]) -> dict[str, int]:
    """Count correlation groups per type for reporting."""
    out: dict[str, int] = {"cve": 0, "host": 0, "name": 0}
    for g in groups:
        kind = g.key.split(":", 1)[0]
        if kind in out:
            out[kind] += 1
    return out
