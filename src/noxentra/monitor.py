"""Continuous Security Monitoring for authorized engagements.

Stores baseline snapshots of assets, findings and DNS records, diffs each new
capture against the baseline (new/retired assets, new/resolved findings, DNS
record changes), keeps a trend history, and manages recurring schedules with
optional webhook notification.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from noxentra import assets as assets_mod
from noxentra import dns_intel
from noxentra.constants import USER_CONFIG_DIR
from noxentra.engagement import Engagement
from noxentra.findings import Finding, load_findings
from noxentra.storage import write_json

MONITOR_ROOT = USER_CONFIG_DIR / "monitoring"
_SEV = ("critical", "high", "medium", "low", "info", "unknown")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _snapshot_path(name: str) -> Path:
    return MONITOR_ROOT / f"{name}.snapshot.json"


def _history_path(name: str) -> Path:
    return MONITOR_ROOT / f"{name}.history.json"


def _schedules_path() -> Path:
    return MONITOR_ROOT / "schedules.json"


def _read_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return default


@dataclass
class ChangeReport:
    """Difference between the stored baseline and the current engagement state."""

    engagement: str
    captured_at: str
    baseline_created: bool = False
    added_assets: list[str] = field(default_factory=list)
    removed_assets: list[str] = field(default_factory=list)
    changed_assets: list[str] = field(default_factory=list)
    new_findings: list[dict] = field(default_factory=list)
    resolved_findings: list[dict] = field(default_factory=list)
    dns_changes: dict[str, dict] = field(default_factory=dict)
    severity_counts: dict[str, int] = field(default_factory=dict)
    risk_trend: dict[str, int] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return bool(self.added_assets or self.removed_assets or self.changed_assets
                    or self.new_findings or self.resolved_findings or self.dns_changes)


@dataclass
class Schedule:
    """A recurring authorized assessment schedule."""

    name: str
    engagement: str
    every_hours: int
    pipeline: str
    created_at: str = ""
    last_run: str = ""


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in _SEV}
    for f in findings:
        counts[f.severity.lower() if f.severity.lower() in counts else "unknown"] += 1
    return counts


def capture(engagement: Engagement, *, persist: bool = True) -> dict:
    """Build (and optionally store) a full snapshot of assets, findings, DNS."""
    asset_list, _edges = assets_mod.load_assets(engagement.workspace / "assets.json")
    findings = load_findings(engagement.findings_file)
    dns: dict[str, dict] = {}
    for path in sorted(engagement.workspace.glob("dns.*.json")):
        snap = dns_intel.load_dns_snapshot(path)
        if snap is not None:
            dns[snap.domain] = asdict(snap)
    data = {
        "engagement": engagement.name,
        "captured_at": _now(),
        "assets": [asdict(a) for a in asset_list],
        "findings": [asdict(f) for f in findings],
        "dns": dns,
        "severity_counts": _severity_counts(findings),
    }
    if persist:
        MONITOR_ROOT.mkdir(parents=True, exist_ok=True)
        write_json(_snapshot_path(engagement.name), data, indent=2)
    return data


def load_snapshot(name: str) -> dict | None:
    """Load the stored baseline snapshot for an engagement."""
    data = _read_json(_snapshot_path(name), None)
    return data if isinstance(data, dict) else None


def _finding_key(raw: dict) -> tuple[str, str, str, str]:
    return (str(raw.get("kind")), str(raw.get("target")), str(raw.get("name")),
            str(raw.get("source_tool")))


def _dicts(value) -> list[dict]:
    """Return only the dict entries of a persisted snapshot list."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _load_assets(value) -> list[assets_mod.Asset]:
    """Rebuild assets from a persisted snapshot, skipping malformed entries."""
    out: list[assets_mod.Asset] = []
    for raw in _dicts(value):
        try:
            asset = assets_mod.Asset(**raw)
        except TypeError:
            continue
        if isinstance(asset.kind, str) and isinstance(asset.value, str):
            out.append(asset)
    return out


def _load_dns(value) -> dns_intel.DnsSnapshot | None:
    """Rebuild one DNS snapshot from a persisted dict, or None if malformed."""
    if not isinstance(value, dict):
        return None
    try:
        snap = dns_intel.DnsSnapshot(**value)
    except TypeError:
        return None
    if not isinstance(snap.domain, str) or not isinstance(snap.captured_at, str):
        return None
    return snap


def _append_history(name: str, entry: dict) -> None:
    history = _read_json(_history_path(name), [])
    if not isinstance(history, list):
        history = []
    history.append(entry)
    MONITOR_ROOT.mkdir(parents=True, exist_ok=True)
    write_json(_history_path(name), history[-100:], indent=2)


def changes(engagement: Engagement, *, persist: bool = True) -> ChangeReport:
    """Diff the current state against the stored baseline and record the trend."""
    current = capture(engagement, persist=False)
    report = ChangeReport(
        engagement=engagement.name,
        captured_at=current["captured_at"],
        severity_counts=current["severity_counts"],
    )
    prev = load_snapshot(engagement.name)
    if prev is None:
        report.baseline_created = True
        if persist:
            capture(engagement)
        return report

    prev_findings = {_finding_key(f): f for f in _dicts(prev.get("findings"))}
    curr_findings = {_finding_key(f): f for f in _dicts(current["findings"])}
    report.new_findings = [curr_findings[k] for k in sorted(curr_findings.keys() - prev_findings.keys())]
    report.resolved_findings = [prev_findings[k] for k in sorted(prev_findings.keys() - curr_findings.keys())]

    prev_assets = _load_assets(prev.get("assets"))
    curr_assets = _load_assets(current["assets"])
    diff = assets_mod.diff_assets_lifecycle(prev_assets, curr_assets)
    report.added_assets = sorted(a.value for a in diff["added"])
    report.removed_assets = sorted(a.value for a in diff["removed"])
    report.changed_assets = sorted(a.value for a in diff["changed"])

    prev_dns = prev.get("dns") or {}
    if not isinstance(prev_dns, dict):
        prev_dns = {}
    for domain, snap in sorted(current["dns"].items()):
        old = _load_dns(prev_dns.get(domain))
        new = _load_dns(snap)
        if old is None or new is None:
            continue
        diff_dns = dns_intel.diff_dns_snapshots(old, new)
        if diff_dns["added"] or diff_dns["removed"]:
            report.dns_changes[domain] = diff_dns

    before_counts = prev.get("severity_counts")
    if not isinstance(before_counts, dict):
        before_counts = {}
    report.risk_trend = {}
    for sev in _SEV:
        before = before_counts.get(sev)
        report.risk_trend[sev] = report.severity_counts[sev] - (before if isinstance(before, int) else 0)

    if persist:
        _append_history(engagement.name, {
            "captured_at": report.captured_at,
            "findings": sum(report.severity_counts.values()),
            "severity": report.severity_counts,
            "new": len(report.new_findings),
            "resolved": len(report.resolved_findings),
            "assets": len(curr_assets),
            "added_assets": len(report.added_assets),
            "removed_assets": len(report.removed_assets),
        })
        capture(engagement)
    return report


def trend(name: str) -> list[dict]:
    """Return the stored risk/asset trend history for an engagement."""
    data = _read_json(_history_path(name), [])
    return data if isinstance(data, list) else []


def format_changes(report: ChangeReport) -> str:
    """Render a change report as a short notification-friendly summary."""
    lines = [f"Monitoring: {report.engagement} @ {report.captured_at}"]
    if report.baseline_created:
        lines.append("Baseline captured (first run).")
        return "\n".join(lines)
    lines.append(f"Findings: {len(report.new_findings)} new, {len(report.resolved_findings)} resolved")
    lines.append(f"Assets: {len(report.added_assets)} new, {len(report.removed_assets)} retired, "
                 f"{len(report.changed_assets)} changed")
    for domain, diff in report.dns_changes.items():
        lines.append(f"DNS {domain}: +{sum(len(v) for v in diff['added'].values())} "
                     f"-{sum(len(v) for v in diff['removed'].values())}")
    return "\n".join(lines)


def notify(report: ChangeReport, webhook: str | None) -> int | None:
    """Send the change summary to a webhook (no-op without a URL).

    Slack and Microsoft Teams URLs get their native payloads; every other URL
    receives the generic JSON notification. A malformed URL is reported as HTTP 0
    instead of raising.
    """
    if not webhook:
        return None
    from noxentra import integrations

    summary = format_changes(report)
    try:
        host = (urlsplit(webhook).hostname or "").lower()
    except ValueError:
        return 0
    if host == "hooks.slack.com" or host.endswith(".slack.com"):
        return integrations.push_chat(
            webhook, summary, kind="slack",
            engagement_name=report.engagement, event="monitoring_change",
        )
    if "webhook.office.com" in host or "outlook.office.com" in host:
        return integrations.push_chat(
            webhook, summary, kind="teams",
            engagement_name=report.engagement, event="monitoring_change",
        )
    return integrations.notify_webhook(
        webhook,
        event="monitoring_change",
        engagement_name=report.engagement,
        summary=summary,
        status="changed" if report.has_changes else "unchanged",
    )


# ── Schedules ────────────────────────────────────────────────────────────────

def _load_schedules() -> list[dict]:
    data = _read_json(_schedules_path(), [])
    return data if isinstance(data, list) else []


def schedule(name: str, engagement: str, every_hours: int, *, pipeline: str = "recon") -> Schedule:
    """Create or replace a recurring assessment schedule."""
    if every_hours < 1:
        raise ValueError("every_hours must be >= 1")
    entry = Schedule(
        name=name, engagement=engagement, every_hours=every_hours,
        pipeline=pipeline, created_at=_now(),
    )
    schedules = [s for s in _load_schedules() if s.get("name") != name]
    schedules.append(asdict(entry))
    MONITOR_ROOT.mkdir(parents=True, exist_ok=True)
    write_json(_schedules_path(), schedules, indent=2)
    return entry


def list_schedules() -> list[Schedule]:
    """Return every persisted schedule."""
    return [Schedule(**s) for s in _load_schedules() if isinstance(s, dict)]


def due(now: datetime | None = None) -> list[Schedule]:
    """Return schedules whose interval has elapsed."""
    now = now or datetime.now(timezone.utc)
    out: list[Schedule] = []
    for item in list_schedules():
        if not item.last_run:
            out.append(item)
            continue
        try:
            last = datetime.fromisoformat(item.last_run)
        except ValueError:
            out.append(item)
            continue
        if last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if (now - last).total_seconds() >= item.every_hours * 3600:
            out.append(item)
    return out


def mark_ran(name: str, *, at: datetime | None = None) -> bool:
    """Record that a schedule just ran."""
    schedules = _load_schedules()
    stamp = (at or datetime.now(timezone.utc)).isoformat()
    changed = False
    for entry in schedules:
        if entry.get("name") == name:
            entry["last_run"] = stamp
            changed = True
    if changed:
        write_json(_schedules_path(), schedules, indent=2)
    return changed
