"""Enterprise-ready engagement export bundles.

Produces a single ZIP containing the engagement record, redacted findings,
Markdown/HTML/SARIF reports, assets, evidence manifest + raw evidence, DNS
snapshots, compliance coverage, and a SHA-256 checksum manifest so the bundle can
be integrity-checked after transfer.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from noxentra import compliance, report
from noxentra.engagement import Engagement
from noxentra.findings import load_findings


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _redacted_findings(findings) -> bytes:
    payload = json.dumps([asdict(f) for f in findings], indent=2)
    return compliance.redact_secrets(payload).encode("utf-8")


def _read_member(path: Path) -> bytes | None:
    """Read a workspace file for bundling, or None when it does not exist."""
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        # Abort rather than silently ship a bundle missing evidence it claims to hold.
        raise ValueError(f"Cannot read {path} for export: {exc}") from exc


def export_engagement(e: Engagement, *, filename: str | None = None) -> Path:
    """Write an integrity-manifested ZIP export of an engagement."""
    findings = load_findings(e.findings_file)
    out_dir = e.workspace / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    if filename is not None:
        if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
            raise ValueError(f"Invalid export filename: {filename!r}")
        zip_path = (out_dir / filename).resolve()
        if not zip_path.is_relative_to(out_dir.resolve()):
            raise ValueError(f"Invalid export filename: {filename!r}")
    else:
        zip_path = out_dir / f"noxentra-{e.name}-{_stamp()}.zip"

    members: dict[str, bytes] = {}
    for name, path in (
        ("engagement.json", e.workspace / "engagement.json"),
        ("report.html", e.workspace / "report.html"),
        ("report.sarif.json", e.workspace / "report.sarif.json"),
        ("assets.json", e.workspace / "assets.json"),
    ):
        data = _read_member(path)
        if data is not None:
            members[name] = data
    members["findings.json"] = _redacted_findings(findings)
    members["report.md"] = report.render_report(e, findings).encode("utf-8")
    members["compliance.md"] = compliance.render_compliance_markdown(e, findings).encode("utf-8")

    evidence_dir = e.workspace / "evidence"
    if evidence_dir.is_dir():
        for path in sorted(evidence_dir.rglob("*")):
            data = _read_member(path) if path.is_file() else None
            if data is not None:
                # ZIP member names are always "/"-separated, even on Windows
                # (where a bare WindowsPath would otherwise emit backslashes).
                members[f"evidence/{path.relative_to(evidence_dir).as_posix()}"] = data
    for path in sorted(e.workspace.glob("dns.*.json")):
        data = _read_member(path)
        if data is not None:
            members[f"dns/{path.name}"] = data

    manifest = {
        "engagement": e.name,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "findings": len(findings),
        "files": sorted(members),
        "note": ("Findings are redacted; raw evidence is bundled unmodified and "
                 "SHA-256 hashed in SHA256SUMS.txt for chain-of-custody checks."),
    }
    members["manifest.json"] = json.dumps(manifest, indent=2).encode("utf-8")

    sums = "\n".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}" for name, data in sorted(members.items())
    ) + "\n"
    members["SHA256SUMS.txt"] = sums.encode("utf-8")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(members.items()):
            zf.writestr(name, data)
    return zip_path


def verify_bundle(path: Path) -> tuple[bool, list[str]]:
    """Verify every file in an export bundle against its SHA256SUMS entry."""
    problems: list[str] = []
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
            if "SHA256SUMS.txt" not in names:
                return False, ["SHA256SUMS.txt missing"]
            expected: dict[str, str] = {}
            for line in zf.read("SHA256SUMS.txt").decode("utf-8").splitlines():
                digest, _, name = line.partition("  ")
                if name:
                    expected[name] = digest
            for name, digest in expected.items():
                if name not in names:
                    problems.append(f"missing: {name}")
                    continue
                actual = hashlib.sha256(zf.read(name)).hexdigest()
                if actual != digest:
                    problems.append(f"checksum mismatch: {name}")
    except (zipfile.BadZipFile, OSError) as exc:
        return False, [f"unreadable bundle: {exc}"]
    return not problems, problems
