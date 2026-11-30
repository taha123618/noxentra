"""DFIR & Threat Hunting Workspace (cases, artifact ingestion, timelines, YARA/Sigma)."""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from noxentra.constants import USER_CONFIG_DIR
from noxentra.storage import quarantine, write_json

CASES_ROOT = USER_CONFIG_DIR / "cases"

_LOG = logging.getLogger(__name__)

_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def _validate_name(name: str) -> str:
    """Reject empty names, traversal segments, and non-portable file names.

    Case names become directory names on every supported OS, so reject
    characters Windows cannot store, trailing dots/spaces, and reserved device
    names — the same rules engagement workspaces follow.
    """
    if (
        not name
        or name in (".", "..")
        or any(char in name for char in '/\\:*?"<>|')
        or any(ord(char) < 32 for char in name)
        or name != name.strip()
        or name.endswith(".")
        or name.split(".", 1)[0].lower() in _WINDOWS_RESERVED
    ):
        raise ValueError(f"Invalid case name: {name!r}")
    root = CASES_ROOT.resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root) or target == root:
        raise ValueError(f"Invalid case name: {name!r}")
    return name


@dataclass
class TimelineEvent:
    """Single chronological event in a DFIR investigation."""

    timestamp: str
    source: str
    summary: str
    severity: str = "info"


@dataclass
class DfirArtifact:
    """Ingested forensic artifact with SHA-256 integrity hash."""

    name: str
    path: str
    sha256: str
    size_bytes: int
    ingested_at: str


@dataclass
class DfirCase:
    """Persistent DFIR & threat-hunting case."""

    name: str
    description: str = ""
    created_at: str = ""
    artifacts: list[DfirArtifact] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)

    def __post_init__(self) -> None:
        _validate_name(self.name)

    @property
    def workspace(self) -> Path:
        return CASES_ROOT / self.name

    def save(self) -> None:
        self.workspace.mkdir(parents=True, exist_ok=True)
        write_json(self.workspace / "case.json", asdict(self), indent=2)


def create_case(name: str, description: str = "") -> DfirCase:
    """Create and persist a new DFIR case workspace."""
    case = DfirCase(
        name=name,
        description=description,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    backup = quarantine(case.workspace / "case.json")
    if backup:
        _LOG.warning("Preserved unreadable case.json as %s", backup)
    case.save()
    return case


def load_case(name: str) -> DfirCase | None:
    """Load an existing DFIR case, or None when it is missing or unreadable.

    As with engagements, a corrupt case.json is skipped (never fatal) and left
    on disk for recovery.
    """
    try:
        _validate_name(name)
    except ValueError:
        return None
    path = CASES_ROOT / name / "case.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return DfirCase(
            name=data["name"],
            description=data.get("description", ""),
            created_at=data.get("created_at", ""),
            artifacts=[DfirArtifact(**a) for a in data.get("artifacts", [])],
            timeline=[TimelineEvent(**e) for e in data.get("timeline", [])],
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        _LOG.warning("Skipping unreadable DFIR case %r (%s): %s", name, path, exc)
        return None


def ingest_artifact(case: DfirCase, src_path: Path) -> DfirArtifact:
    """Hash and record a forensic artifact into the case."""
    raw = src_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    art = DfirArtifact(
        name=src_path.name,
        path=str(src_path),
        sha256=digest,
        size_bytes=len(raw),
        ingested_at=datetime.now(timezone.utc).isoformat(),
    )
    case.artifacts.append(art)
    case.timeline.append(
        TimelineEvent(
            timestamp=art.ingested_at,
            source="ingest",
            summary=f"Ingested {src_path.name} (sha256={digest[:12]})",
        )
    )
    case.save()
    return art
