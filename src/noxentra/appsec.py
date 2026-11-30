"""Complete application security intelligence.

Unifies SAST (Semgrep), SCA (OSV/Trivy), secret scanning (Gitleaks), container
image findings (Trivy), SBOM components/licenses (CycloneDX), dependency paths,
and CI/CD workflow misconfigurations into Noxentra's normalized Finding schema.
"""

from __future__ import annotations

import json
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from noxentra.findings import Finding

_SEV = {"critical": "critical", "high": "high", "error": "high", "important": "high",
        "medium": "medium", "moderate": "medium", "warning": "medium", "low": "low",
        "note": "info", "info": "info", "unknown": "unknown"}

_COPYLEFT = {
    "GPL-2.0": "medium", "GPL-3.0": "medium", "AGPL-3.0": "high",
    "LGPL-2.1": "low", "LGPL-3.0": "low", "SSPL-1.0": "high",
}


def _sev(value: object) -> str:
    return _SEV.get(str(value or "").strip().lower(), "unknown")


@dataclass
class SbomComponent:
    """One component from a CycloneDX SBOM."""

    name: str
    version: str = ""
    licenses: list[str] = field(default_factory=list)
    purl: str = ""

    @property
    def ref(self) -> str:
        return self.purl or f"{self.name}@{self.version}"


@dataclass
class Sbom:
    """Root component plus dependency graph extracted from CycloneDX."""

    root: str = ""
    components: list[SbomComponent] = field(default_factory=list)
    dependencies: dict[str, list[str]] = field(default_factory=dict)


def ingest_semgrep(data: dict, *, timestamp: str | None = None) -> list[Finding]:
    """SAST results from `semgrep --json`."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for res in data.get("results") or []:
        if not isinstance(res, dict):
            continue
        extra = res.get("extra") or {}
        findings.append(Finding(
            kind="vulnerability",
            target=str(res.get("path") or ""),
            name=str(extra.get("message") or res.get("check_id") or "Semgrep finding"),
            severity=_sev(extra.get("severity")),
            source_tool="semgrep",
            details={"category": "sast", "rule": res.get("check_id"),
                     "line": (res.get("start") or {}).get("line")},
            raw=str(res.get("check_id") or ""),
            timestamp=ts,
        ))
    return findings


def ingest_trivy(data: dict, *, timestamp: str | None = None) -> list[Finding]:
    """Container/filesystem vulnerabilities and misconfigurations from Trivy JSON."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "")
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("VulnerabilityID") or "")
            findings.append(Finding(
                kind="vulnerability",
                target=f"{target}:{vuln.get('PkgName')}",
                name=f"{vid} in {vuln.get('PkgName')} {vuln.get('InstalledVersion')}",
                severity=_sev(vuln.get("Severity")),
                source_tool="trivy",
                details={"category": "container", "cve": vid,
                         "package": vuln.get("PkgName"),
                         "installed": vuln.get("InstalledVersion"),
                         "fixed": vuln.get("FixedVersion")},
                raw=str(vuln.get("Title") or ""),
                timestamp=ts,
            ))
        for misconf in result.get("Misconfigurations") or []:
            if not isinstance(misconf, dict):
                continue
            findings.append(Finding(
                kind="misconfiguration",
                target=str(misconf.get("Target") or target),
                name=str(misconf.get("Title") or misconf.get("ID") or "Trivy misconfiguration"),
                severity=_sev(misconf.get("Severity")),
                source_tool="trivy",
                details={"category": "iac", "id": misconf.get("ID")},
                raw=str(misconf.get("Message") or ""),
                timestamp=ts,
            ))
    return findings


def ingest_osv(data: list, *, timestamp: str | None = None) -> list[Finding]:
    """Software-composition vulnerabilities from OSV Scanner JSON."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        affected = item.get("affected") or []
        pkg = ""
        if affected and isinstance(affected[0], dict):
            pkg = str((affected[0].get("package") or {}).get("name") or "")
        findings.append(Finding(
            kind="vulnerability",
            target=pkg or str(item.get("id") or ""),
            name=f"{item.get('id', 'OSV')} — {item.get('summary', 'dependency vulnerability')}",
            severity=_sev((item.get("database_specific") or {}).get("severity")),
            source_tool="osv-scanner",
            details={"category": "sca", "id": item.get("id"), "package": pkg,
                     "aliases": item.get("aliases") or []},
            raw=str(item.get("details") or "")[:500],
            timestamp=ts,
        ))
    return findings


def ingest_gitleaks(data: list, *, timestamp: str | None = None) -> list[Finding]:
    """Committed secrets from Gitleaks JSON (secret value is never persisted)."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        file = str(item.get("File") or "")
        line = item.get("StartLine")
        findings.append(Finding(
            kind="secret",
            target=f"{file}:{line}" if line else file,
            name=f"Leaked {item.get('RuleID', 'credential')} in {file}",
            severity="high",
            source_tool="gitleaks",
            details={"category": "secret", "rule": item.get("RuleID"), "file": file,
                     "line": line, "description": item.get("Description")},
            raw=str(item.get("Description") or ""),
            timestamp=ts,
        ))
    return findings


def extract_sbom(data: dict) -> Sbom:
    """Parse CycloneDX components, licenses, and the dependency graph."""
    sbom = Sbom()
    meta = data.get("metadata") or {}
    root = (meta.get("component") or {}) if isinstance(meta, dict) else {}
    if isinstance(root, dict) and root.get("name"):
        sbom.root = str(root.get("name"))
    for comp in data.get("components") or []:
        if not isinstance(comp, dict) or not comp.get("name"):
            continue
        licenses = []
        for entry in comp.get("licenses") or []:
            if isinstance(entry, dict):
                lic = entry.get("license") or {}
                if isinstance(lic, dict) and (lic.get("id") or lic.get("name")):
                    licenses.append(str(lic.get("id") or lic.get("name")))
                elif entry.get("expression"):
                    licenses.append(str(entry["expression"]))
        sbom.components.append(SbomComponent(
            name=str(comp["name"]), version=str(comp.get("version") or ""),
            licenses=licenses, purl=str(comp.get("purl") or ""),
        ))
    for dep in data.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("ref"):
            sbom.dependencies[str(dep["ref"])] = [str(d) for d in dep.get("dependsOn") or []]
    return sbom


def license_findings(sbom: Sbom, *, timestamp: str | None = None) -> list[Finding]:
    """Flag copyleft licenses that may conflict with distribution policy."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for comp in sbom.components:
        for lic in comp.licenses:
            base = lic.split(" OR ")[0].strip()
            severity = _COPYLEFT.get(base)
            if severity is None:
                continue
            findings.append(Finding(
                kind="misconfiguration",
                target=comp.ref,
                name=f"Copyleft license {base} on dependency {comp.name} {comp.version}".strip(),
                severity=severity,
                source_tool="appsec",
                details={"category": "license", "license": base, "package": comp.name,
                         "version": comp.version},
                raw=lic,
                timestamp=ts,
            ))
    return findings


def dependency_paths(sbom: Sbom) -> dict[str, list[str]]:
    """Shortest dependency path from the SBOM root to every reachable component."""
    if not sbom.root:
        return {}
    paths: dict[str, list[str]] = {sbom.root: [sbom.root]}
    queue: deque[str] = deque([sbom.root])
    while queue:
        node = queue.popleft()
        for child in sbom.dependencies.get(node, []):
            if child in paths:
                continue
            paths[child] = [*paths[node], child]
            queue.append(child)
    return paths


_CI_CHECKS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"pull_request_target"), "CI/CD uses `pull_request_target` (untrusted PR code context)",
     "high", "CWE-829"),
    (re.compile(r"permissions:\s*write-all"), "CI/CD workflow grants `write-all` permissions",
     "medium", "CWE-269"),
    (re.compile(r"uses:\s*[\w.-]+/[\w.-]+@(main|master|HEAD)\b"),
     "GitHub Action pinned to a mutable branch instead of a commit SHA",
     "medium", "CWE-1357"),
    (re.compile(r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh"),
     "CI/CD pipes a remote script directly into a shell",
     "high", "CWE-494"),
    (re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment)\.(title|body)"),
     "Untrusted PR/issue text interpolated into a workflow expression (script injection)",
     "high", "CWE-94"),
)


def ci_misconfig_findings(text: str, path: str, *, timestamp: str | None = None) -> list[Finding]:
    """Detect common CI/CD workflow hazards with deterministic pattern checks."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    findings: list[Finding] = []
    for pattern, name, severity, cwe in _CI_CHECKS:
        if pattern.search(text):
            findings.append(Finding(
                kind="misconfiguration",
                target=path,
                name=name,
                severity=severity,
                source_tool="appsec",
                details={"category": "cicd", "cwe": cwe, "pattern": pattern.pattern},
                raw=pattern.pattern,
                timestamp=ts,
            ))
    return findings


def _looks_like_ci(path: Path, text: str) -> bool:
    joined = str(path).replace("\\", "/")
    if "/.github/workflows/" in f"/{joined}" and path.suffix in (".yml", ".yaml"):
        return True
    return path.suffix in (".yml", ".yaml") and "jobs:" in text and "on:" in text


def analyze(paths: list[Path]) -> tuple[list[Finding], dict[str, object]]:
    """Ingest every recognized artifact under `paths` into findings + a summary."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.is_file()))
        elif path.exists():
            files.append(path)

    findings: list[Finding] = []
    sboms: list[Sbom] = []
    counts: dict[str, int] = {"sast": 0, "sca": 0, "secret": 0, "container": 0,
                              "iac": 0, "license": 0, "cicd": 0}
    for path in files:
        name = path.name.lower()
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue

        data = None
        if path.suffix == ".json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = None

        if "semgrep" in name and isinstance(data, dict):
            findings.extend(ingest_semgrep(data))
            counts["sast"] += 1
        elif "trivy" in name and isinstance(data, dict):
            findings.extend(ingest_trivy(data))
            counts["container"] += 1
        elif ("osv" in name or "vulns" in name) and isinstance(data, list):
            findings.extend(ingest_osv(data))
            counts["sca"] += 1
        elif "gitleaks" in name and isinstance(data, list):
            findings.extend(ingest_gitleaks(data))
            counts["secret"] += 1
        elif isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
            sbom = extract_sbom(data)
            sboms.append(sbom)
            findings.extend(license_findings(sbom))
            counts["license"] += 1
        elif _looks_like_ci(path, text):
            findings.extend(ci_misconfig_findings(text, str(path)))
            counts["cicd"] += 1

    components = [c for sbom in sboms for c in sbom.components]
    summary: dict[str, object] = {
        "artifacts": len(files),
        "scanned": counts,
        "components": len(components),
        "license_violations": sum(1 for f in findings if f.details.get("category") == "license"),
        "dependency_paths": max((len(dependency_paths(s)) for s in sboms), default=0),
        "findings": len(findings),
    }
    return findings, summary
