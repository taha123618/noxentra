"""Secrets redaction and security compliance mapping (OWASP, CWE, MITRE ATT&CK, NIST)."""

from __future__ import annotations

import re

from noxentra.findings import Finding
from noxentra.vuln_intel import extract_identifiers

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # `scheme://user:password@host` — keep the scheme and host, mask the userinfo.
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)[^\s/@]+@"), r"\1[REDACTED:URL_USERINFO]@"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "[REDACTED:API_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED:BEARER]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED:PRIVATE_KEY]"),
]


def redact_secrets(text: str) -> str:
    """Redact common credentials, tokens, and private keys before logging or AI requests."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


_KIND_CONTROLS: dict[str, dict[str, list[str]]] = {
    "secret": {
        "owasp": ["A07:2021-Identification and Authentication Failures"],
        "owasp_api": ["API8:2023-Security Misconfiguration"],
        "mitre": ["T1552-Unsecured Credentials"],
        "nist": ["IA-5", "SC-12"],
        "cis": ["CIS-3-Data Protection", "CIS-16-Application Security"],
    },
    "iam-risk": {
        "owasp": ["A01:2021-Broken Access Control"],
        "owasp_api": ["API5:2023-Broken Function Level Authorization"],
        "mitre": ["T1078-Valid Accounts", "T1098-Account Manipulation"],
        "nist": ["AC-2", "AC-6"],
        "cis": ["CIS-6-Access Control Management"],
    },
    "misconfiguration": {
        "owasp": ["A05:2021-Security Misconfiguration"],
        "owasp_api": ["API8:2023-Security Misconfiguration"],
        "mitre": ["T1574-Hijack Execution Flow"],
        "nist": ["CM-6", "CM-7"],
        "cis": ["CIS-4-Secure Configuration", "CIS-16-Application Security"],
    },
    "vulnerability": {
        "owasp": ["A06:2021-Vulnerable and Outdated Components"],
        "owasp_api": ["API8:2023-Security Misconfiguration"],
        "mitre": ["T1190-Exploit Public-Facing Application"],
        "nist": ["SI-2", "RA-5"],
        "cis": ["CIS-7-Continuous Vulnerability Management", "CIS-16-Application Security"],
    },
    "subdomain": {
        "owasp": ["A05:2021-Security Misconfiguration"],
        "owasp_api": [],
        "mitre": ["T1590-Gather Victim Network Information"],
        "nist": ["CA-9"],
        "cis": ["CIS-12-Network Infrastructure Management"],
    },
    "service": {
        "owasp": ["A05:2021-Security Misconfiguration"],
        "owasp_api": [],
        "mitre": ["T1046-Network Service Discovery"],
        "nist": ["CM-8"],
        "cis": ["CIS-12-Network Infrastructure Management", "CIS-4-Secure Configuration"],
    },
}

FRAMEWORKS = ("owasp", "owasp_api", "cwe", "mitre", "nist", "cis")


def map_finding_compliance(finding: Finding) -> dict[str, list[str]]:
    """Map a Finding to OWASP Top 10, OWASP API 10, CWE, ATT&CK, NIST 800-53, CIS."""
    _, cwes = extract_identifiers(finding)
    base = _KIND_CONTROLS.get(finding.kind, _KIND_CONTROLS["vulnerability"])
    return {
        "owasp": list(base["owasp"]),
        "owasp_api": list(base["owasp_api"]),
        "cwe": cwes,
        "mitre": list(base["mitre"]),
        "nist": list(base["nist"]),
        "cis": list(base["cis"]),
    }


def coverage_report(findings: list[Finding]) -> dict[str, dict[str, object]]:
    """Summarize which controls are evidenced by actual findings.

    This reports control *touch points*, not a compliance verdict: an empty
    framework means no collected evidence mapped to it, never "compliant".
    """
    controls: dict[str, set[str]] = {fw: set() for fw in FRAMEWORKS}
    counts: dict[str, int] = {fw: 0 for fw in FRAMEWORKS}
    for f in findings:
        mapped = map_finding_compliance(f)
        for fw in FRAMEWORKS:
            items = mapped.get(fw) or []
            if items:
                controls[fw].update(items)
                counts[fw] += 1
    return {
        fw: {
            "controls": sorted(controls[fw]),
            "control_count": len(controls[fw]),
            "findings": counts[fw],
        }
        for fw in FRAMEWORKS
    }


def render_compliance_markdown(e, findings: list[Finding]) -> str:
    """Markdown compliance-coverage appendix derived only from collected evidence."""
    report = coverage_report(findings)
    lines = [f"# Compliance Coverage: {e.name}", ""]
    lines.append(f"- **Findings reviewed:** {len(findings)}")
    lines.append("- **Basis:** control touch points evidenced by collected findings; "
                 "absence of evidence is not a claim of compliance.")
    lines.append("")
    lines.append("| Framework | Controls touched | Findings mapped |")
    lines.append("|---|---|---|")
    for fw in FRAMEWORKS:
        info = report[fw]
        lines.append(f"| {fw} | {info['control_count']} | {info['findings']} |")
    lines.append("")
    for fw in FRAMEWORKS:
        controls = report[fw]["controls"]
        if not controls:
            continue
        lines.append(f"## {fw}")
        lines.append("")
        for control in controls:
            lines.append(f"- {control}")
        lines.append("")
    return "\n".join(lines)
