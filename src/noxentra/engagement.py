"""First-class engagement + persisted workspace. Deterministic, code-owned."""
import json
import logging
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from noxentra.constants import USER_CONFIG_DIR

ENGAGEMENTS_ROOT = USER_CONFIG_DIR / "engagements"

_LOG = logging.getLogger(__name__)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def _validate_name(name: str) -> str:
    """Reject empty names, traversal segments, and non-portable file names.

    Engagement names become directory names on every supported OS, so reject
    characters Windows cannot store (``: * ? " < > |``), trailing dots/spaces,
    and reserved device names. This keeps an engagement created on Linux usable
    after the workspace is copied to macOS/Windows.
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
        raise ValueError(f"Invalid engagement name: {name!r}")
    root = ENGAGEMENTS_ROOT.resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root) or target == root:
        raise ValueError(f"Invalid engagement name: {name!r}")
    return name


def validate_name(name: str) -> str:
    """Public wrapper around `_validate_name` for CLI pre-flight checks."""
    return _validate_name(name)


@dataclass
class Engagement:
    name: str
    created: str
    scope_in: list[str] = field(default_factory=list)
    scope_out: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    runs: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        _validate_name(self.name)

    @property
    def workspace(self) -> Path:
        return ENGAGEMENTS_ROOT / self.name

    @property
    def raw_dir(self) -> Path:
        return self.workspace / "raw"

    @property
    def findings_file(self) -> Path:
        return self.workspace / "findings.json"

    @property
    def report_file(self) -> Path:
        return self.workspace / "report.md"

    @property
    def report_draft_file(self) -> Path:
        return self.workspace / "report.draft.md"

    @property
    def log_file(self) -> Path:
        return self.workspace / "run.log"

    def in_scope(self, host: str) -> bool:
        if any(fnmatch(host, p) for p in self.scope_out):
            return False
        return any(fnmatch(host, p) for p in self.scope_in)

    def is_excluded(self, host: str) -> bool:
        """True if host matches any scope_out exclusion pattern."""
        return any(fnmatch(host, p) for p in self.scope_out)

    def log(self, msg: str) -> None:
        self.workspace.mkdir(parents=True, exist_ok=True)
        with self.log_file.open("a", encoding="utf-8") as fh:
            fh.write(f"{_now()} {msg}\n")

    def add_run(self, run: dict) -> None:
        self.runs.append(run)
        self.save()

    def save(self) -> None:
        from noxentra.storage import write_json
        write_json(self.workspace / "engagement.json", asdict(self), indent=2)


def load(name: str) -> Engagement | None:
    """Load an engagement, or None when it is missing or unreadable.

    A hand-edited or truncated engagement.json (atomic writes make this rare)
    must not take down /engage, the TUI list, or a headless run. The file stays
    on disk untouched so it can be inspected or repaired.
    """
    _validate_name(name)
    f = ENGAGEMENTS_ROOT / name / "engagement.json"
    if not f.exists():
        return None
    try:
        return Engagement(**json.loads(f.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError) as exc:
        _LOG.warning("Skipping unreadable engagement %r (%s): %s", name, f, exc)
        return None


def create(name: str, targets: list[str] | None = None,
           scope_in: list[str] | None = None,
           scope_out: list[str] | None = None) -> Engagement:
    targets = targets or []
    # default scope-in to the targets themselves when none given
    scope_in = scope_in if scope_in is not None else list(targets)
    e = Engagement(name=name, created=_now(), scope_in=scope_in,
                   scope_out=scope_out or [], targets=targets, runs=[])
    from noxentra.storage import quarantine
    backup = quarantine(e.workspace / "engagement.json")
    if backup:
        _LOG.warning("Preserved unreadable engagement.json as %s", backup)
    e.save()
    return e


def get_or_create(name: str, targets: list[str] | None = None) -> Engagement:
    existing = load(name)
    if existing:
        if targets:
            existing.targets = targets
            if not existing.scope_in:
                existing.scope_in = list(targets)
            existing.save()
        return existing
    return create(name, targets=targets)
