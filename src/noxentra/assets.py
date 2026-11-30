"""Attack Surface Intelligence & Asset Graph built from engagement targets and findings."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from noxentra.findings import Finding
from noxentra.storage import write_json
from noxentra.urlutil import safe_urlsplit


@dataclass
class Asset:
    """Normalized discovered asset node."""

    kind: str  # domain | subdomain | ip | port | service | url | api | cert | repo | cloud
    value: str
    sources: list[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    metadata: dict = field(default_factory=dict)
    confidence: float = 0.8
    asn: str = ""
    retired: bool = False


@dataclass
class AssetEdge:
    """Directed relationship between two assets (`kind:value`)."""

    src: str
    dst: str
    relation: str  # has_subdomain | resolves_to | exposes | serves | hosts_api | has_cert


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _looks_like_local_path(value: str) -> bool:
    """True for POSIX, Windows-drive, and UNC path spellings (not a hostname)."""
    return (
        "/" in value
        or "\\" in value
        or (len(value) > 1 and value[1] == ":" and value[0].isalpha())
    )


def _root_domain(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _asset_key(kind: str, value: str) -> tuple[str, str]:
    return (kind, value)


def _node_id(kind: str, value: str) -> str:
    return f"{kind}:{value}"


def build_assets_from_findings(
    targets: list[str],
    findings: list[Finding],
    *,
    timestamp: str | None = None,
) -> tuple[list[Asset], list[AssetEdge]]:
    """Build a deduplicated asset inventory and relationship graph from targets + findings."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    nodes: dict[tuple[str, str], Asset] = {}
    edges: dict[tuple[str, str, str], AssetEdge] = {}

    def _add_asset(kind: str, value: str, source: str, seen_at: str, meta: dict | None = None) -> Asset:
        key = _asset_key(kind, value)
        existing = nodes.get(key)
        if existing is None:
            existing = Asset(
                kind=kind,
                value=value,
                sources=[source] if source else [],
                first_seen=seen_at,
                last_seen=seen_at,
                metadata=dict(meta or {}),
            )
            nodes[key] = existing
        else:
            if source and source not in existing.sources:
                existing.sources.append(source)
            if seen_at and (not existing.last_seen or seen_at > existing.last_seen):
                existing.last_seen = seen_at
            if meta:
                existing.metadata.update({k: v for k, v in meta.items() if v is not None})
        return existing

    def _add_edge(src_kind: str, src_val: str, dst_kind: str, dst_val: str, relation: str) -> None:
        s = _node_id(src_kind, src_val)
        d = _node_id(dst_kind, dst_val)
        edges[(s, d, relation)] = AssetEdge(src=s, dst=d, relation=relation)

    for raw_t in targets:
        t = raw_t.strip()
        if not t:
            continue
        if t.startswith(("http://", "https://")):
            parsed = safe_urlsplit(t)   # None on malformed authorities like "http://[bad"
            host = (parsed.hostname or "") if parsed else ""
            _add_asset("url", t, "target", ts)
            if host:
                kind = "ip" if _is_ip(host) else ("domain" if host == _root_domain(host) else "subdomain")
                _add_asset(kind, host, "target", ts)
                _add_edge(kind, host, "url", t, "serves")
        elif _is_ip(t):
            _add_asset("ip", t, "target", ts)
        elif _looks_like_local_path(t) and Path(t).exists():
            _add_asset("repo", t, "target", ts)
        else:
            root = _root_domain(t)
            if root != t:
                _add_asset("domain", root, "target", ts)
                _add_asset("subdomain", t, "target", ts)
                _add_edge("domain", root, "subdomain", t, "has_subdomain")
            else:
                _add_asset("domain", t, "target", ts)

    for f in findings:
        seen_at = f.timestamp or ts
        src = f.source_tool
        if f.kind == "subdomain":
            host = f.target.strip()
            if not host:
                continue
            root = _root_domain(host)
            _add_asset("subdomain" if root != host else "domain", host, src, seen_at)
            if root != host:
                _add_asset("domain", root, src, seen_at)
                _add_edge("domain", root, "subdomain", host, "has_subdomain")
            for ip in f.details.get("a") or []:
                if isinstance(ip, str) and ip:
                    _add_asset("ip", ip, src, seen_at)
                    _add_edge("subdomain" if root != host else "domain", host, "ip", ip, "resolves_to")
        elif f.kind == "service":
            tgt = f.target.strip()
            if tgt.startswith(("http://", "https://")):
                parsed = safe_urlsplit(tgt)
                host = (parsed.hostname or "") if parsed else ""
                path = (parsed.path or "").lower() if parsed else ""
                kind = "api" if "/api" in path else "url"
                _add_asset(kind, tgt, src, seen_at, {"status_code": f.details.get("status_code")})
                if host:
                    hkind = "ip" if _is_ip(host) else ("domain" if host == _root_domain(host) else "subdomain")
                    _add_asset(hkind, host, src, seen_at)
                    _add_edge(hkind, host, kind, tgt, "serves")
            elif f.source_tool == "nmap" and tgt:
                hkind = "ip" if _is_ip(tgt) else "subdomain"
                _add_asset(hkind, tgt, src, seen_at)
                port = f.details.get("port")
                proto = f.details.get("proto") or "tcp"
                if port:
                    port_val = f"{tgt}:{port}/{proto}"
                    _add_asset("port", port_val, src, seen_at, {"service": f.details.get("service")})
                    _add_edge(hkind, tgt, "port", port_val, "exposes")
            elif f.source_tool == "tlsx" and tgt:
                hkind = "ip" if _is_ip(tgt) else "subdomain"
                _add_asset(hkind, tgt, src, seen_at)
                cn = f.details.get("subject_cn") or tgt
                _add_asset("cert", cn, src, seen_at, {"sans": f.details.get("subject_an")})
                _add_edge(hkind, tgt, "cert", cn, "has_cert")
        elif f.kind in ("secret", "misconfiguration", "iam-risk"):
            if f.kind == "iam-risk" or f.source_tool in ("cloudsplaining", "terrascan", "kube-hunter", "kube-linter"):
                _add_asset("cloud", f.target, src, seen_at)
            elif ":" in f.target:
                repo_path = f.target.split(":", 1)[0]
                _add_asset("repo", repo_path, src, seen_at)

    sorted_assets = sorted(nodes.values(), key=lambda a: (a.kind, a.value))
    sorted_edges = sorted(edges.values(), key=lambda e: (e.src, e.relation, e.dst))
    return sorted_assets, sorted_edges


def diff_assets(previous: list[Asset], current: list[Asset]) -> dict[str, list[Asset]]:
    """Compare two asset snapshots and return `added` and `removed` assets."""
    prev_map = {_asset_key(a.kind, a.value): a for a in previous}
    curr_map = {_asset_key(a.kind, a.value): a for a in current}
    added = [curr_map[k] for k in sorted(curr_map.keys() - prev_map.keys())]
    removed = [prev_map[k] for k in sorted(prev_map.keys() - curr_map.keys())]
    return {"added": added, "removed": removed}


def _confidence(asset: Asset) -> float:
    """Score asset confidence from corroborating discovery sources (0.6-0.95)."""
    score = 0.6 + 0.1 * len(asset.sources) + (0.05 if asset.asn else 0.0)
    return round(min(score, 0.95), 2)


def merge_asset_history(
    previous: list[Asset],
    current: list[Asset],
    *,
    timestamp: str | None = None,
) -> list[Asset]:
    """Merge a fresh scan into prior inventory, preserving lifecycle history.

    Keeps the original `first_seen`, advances `last_seen`, unions discovery
    sources/ASN, re-activates reappearing assets, and marks assets absent from
    the new scan as retired (with `metadata["retired_at"]`).
    """
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    prev_map = {_asset_key(a.kind, a.value): a for a in previous}
    merged: dict[tuple[str, str], Asset] = {}

    for curr in current:
        key = _asset_key(curr.kind, curr.value)
        prev = prev_map.get(key)
        if prev is not None:
            curr.first_seen = prev.first_seen or curr.first_seen
            curr.last_seen = max(prev.last_seen, curr.last_seen or ts)
            curr.sources = sorted(set(prev.sources) | set(curr.sources))
            curr.asn = curr.asn or prev.asn
            curr.retired = False
            curr.metadata.pop("retired_at", None)
        elif not curr.first_seen:
            curr.first_seen = ts
        curr.confidence = _confidence(curr)
        merged[key] = curr

    for key, prev in prev_map.items():
        if key in merged:
            continue
        prev.retired = True
        prev.metadata.setdefault("retired_at", ts)
        prev.confidence = _confidence(prev)
        merged[key] = prev

    return sorted(merged.values(), key=lambda a: (a.kind, a.value))


def diff_assets_lifecycle(previous: list[Asset], current: list[Asset]) -> dict[str, list[Asset]]:
    """Lifecycle diff returning `added`, `removed`, `changed`, and `reappearing` assets."""
    prev_map = {_asset_key(a.kind, a.value): a for a in previous}
    curr_map = {_asset_key(a.kind, a.value): a for a in current}
    added = [curr_map[k] for k in sorted(curr_map.keys() - prev_map.keys())]
    removed = [prev_map[k] for k in sorted(prev_map.keys() - curr_map.keys())]
    changed: list[Asset] = []
    reappearing: list[Asset] = []
    for k in sorted(prev_map.keys() & curr_map.keys()):
        p, c = prev_map[k], curr_map[k]
        if p.retired and not c.retired:
            reappearing.append(c)
        elif p.metadata != c.metadata or p.sources != c.sources or p.asn != c.asn:
            changed.append(c)
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "reappearing": reappearing,
    }


def save_assets(path: Path, assets: list[Asset], edges: list[AssetEdge]) -> None:
    """Persist asset inventory and graph edges atomically."""
    write_json(
        path,
        {
            "assets": [asdict(a) for a in assets],
            "edges": [asdict(e) for e in edges],
        },
        indent=2,
    )


def _rebuild(cls, value) -> list:
    """Rebuild one dataclass per well-formed dict entry, skipping malformed ones."""
    out = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        try:
            out.append(cls(**item))
        except TypeError:
            continue
    return out


def load_assets(path: Path) -> tuple[list[Asset], list[AssetEdge]]:
    """Load persisted asset inventory and edges, returning empty lists if missing/invalid.

    Entries that no longer match the dataclasses (hand-edited or older files) are
    skipped rather than aborting the load.
    """
    if not path.exists():
        return [], []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return [], []
    if not isinstance(data, dict):
        return [], []
    asset_list = [a for a in _rebuild(Asset, data.get("assets"))
                  if isinstance(a.kind, str) and isinstance(a.value, str)]
    edge_list = [e for e in _rebuild(AssetEdge, data.get("edges"))
                 if isinstance(e.src, str) and isinstance(e.dst, str) and isinstance(e.relation, str)]
    return asset_list, edge_list


def render_graph_text(assets: list[Asset], edges: list[AssetEdge]) -> str:
    """Render a deterministic human-readable attack-surface graph summary."""
    lines = [f"Assets: {len(assets)} | Relationships: {len(edges)}"]
    for e in edges:
        lines.append(f"  {e.src} --[{e.relation}]--> {e.dst}")
    return "\n".join(lines)
