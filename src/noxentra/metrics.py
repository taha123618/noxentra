"""Prometheus text-exposition metrics for Noxentra engagements."""

from __future__ import annotations

from noxentra import assets as assets_mod
from noxentra import evidence as evidence_mod
from noxentra.engagement import Engagement
from noxentra.findings import load_findings


def render_prometheus_metrics(e: Engagement) -> str:
    """Render Prometheus exposition lines for an engagement's findings, assets, evidence, and runs."""
    findings = load_findings(e.findings_file)
    asset_list, _ = assets_mod.load_assets(e.workspace / "assets.json")
    manifest = evidence_mod.load_manifest(e.workspace)

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev = f.severity.lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    asset_counts: dict[str, int] = {}
    for a in asset_list:
        asset_counts[a.kind] = asset_counts.get(a.kind, 0) + 1

    eng = e.name.replace('"', '\\"')
    lines = [
        "# HELP noxentra_findings_total Total deduplicated findings by severity.",
        "# TYPE noxentra_findings_total gauge",
    ]
    for sev, count in sorted(sev_counts.items()):
        lines.append(f'noxentra_findings_total{{engagement="{eng}",severity="{sev}"}} {count}')

    lines.extend([
        "# HELP noxentra_assets_total Total discovered assets by kind.",
        "# TYPE noxentra_assets_total gauge",
    ])
    for kind, count in sorted(asset_counts.items()):
        lines.append(f'noxentra_assets_total{{engagement="{eng}",kind="{kind}"}} {count}')

    lines.extend([
        "# HELP noxentra_evidence_records_total Total SHA-256 hashed evidence artifacts.",
        "# TYPE noxentra_evidence_records_total gauge",
        f'noxentra_evidence_records_total{{engagement="{eng}"}} {len(manifest)}',
        "# HELP noxentra_runs_total Total pipeline runs recorded for this engagement.",
        "# TYPE noxentra_runs_total counter",
        f'noxentra_runs_total{{engagement="{eng}"}} {len(e.runs)}',
    ])
    return "\n".join(lines) + "\n"
