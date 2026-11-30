"""Plugin & Tool Adapter SDK for extending Noxentra without modifying core.

A plugin is a directory with `plugin.json` (metadata + integrity digest) and an
entry module exposing an adapter (`metadata`, `build_argv`, `parse_output`).
Nothing is imported or executed until the operator explicitly approves it.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from noxentra.findings import Finding

SDK_VERSION = "1.0"
VALID_RISK_LEVELS = ("low", "moderate", "high", "restricted")
# Windows reserves these device names, so a plugin directory with one cannot be
# created there. Reject them on every OS for a portable plugin directory.
_WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


@dataclass(frozen=True)
class PluginMetadata:
    """Declarative metadata and trust/compatibility declaration for an external adapter."""

    name: str
    version: str
    sdk_version: str
    binary: str
    risk_level: str = "moderate"
    tags: tuple[str, ...] = ()
    description: str = ""


class PluginAdapter(Protocol):
    """Standard interface for third-party tool adapters."""

    metadata: PluginMetadata

    def build_argv(self, target: str, options: dict | None = None) -> list[str]:
        ...

    def parse_output(self, raw: str, timestamp: str) -> list[Finding]:
        ...


@dataclass
class PluginRegistry:
    """In-memory registry enforcing SDK version compatibility and trust checks."""

    adapters: dict[str, PluginAdapter] = field(default_factory=dict)

    def register(self, adapter: PluginAdapter) -> None:
        meta = adapter.metadata
        if meta.sdk_version.split(".")[0] != SDK_VERSION.split(".")[0]:
            raise ValueError(
                f"Incompatible plugin SDK version {meta.sdk_version!r} for {meta.name!r} (expected {SDK_VERSION})"
            )
        if meta.risk_level not in VALID_RISK_LEVELS:
            raise ValueError(f"Invalid risk_level {meta.risk_level!r} for plugin {meta.name!r}")
        self.adapters[meta.name] = adapter

    def is_installed(self, name: str) -> bool:
        adapter = self.adapters.get(name)
        if adapter is None:
            return False
        return shutil.which(adapter.metadata.binary) is not None


@dataclass(frozen=True)
class PluginManifest:
    """On-disk plugin declaration: permissions, provenance, and integrity digest."""

    name: str
    version: str
    sdk_version: str
    entry: str
    binary: str
    sha256: str
    risk_level: str = "moderate"
    tags: tuple[str, ...] = ()
    description: str = ""
    signature: str = ""
    capabilities: tuple[str, ...] = ()

    def metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name=self.name, version=self.version, sdk_version=self.sdk_version,
            binary=self.binary, risk_level=self.risk_level, tags=self.tags,
            description=self.description,
        )


def validate_manifest(data: dict) -> PluginManifest:
    """Validate a plugin manifest dict, rejecting missing/incompatible fields."""
    required = ("name", "version", "sdk_version", "entry", "binary", "sha256")
    missing = [k for k in required if not str(data.get(k) or "").strip()]
    if missing:
        raise ValueError(f"Plugin manifest missing required field(s): {', '.join(missing)}")
    if str(data["sdk_version"]).split(".")[0] != SDK_VERSION.split(".")[0]:
        raise ValueError(
            f"Incompatible plugin SDK version {data['sdk_version']!r} (expected {SDK_VERSION})"
        )
    if data.get("risk_level", "moderate") not in VALID_RISK_LEVELS:
        raise ValueError(f"Invalid risk_level {data.get('risk_level')!r}")
    # The name becomes a directory under plugins_dir on install, so it must be a
    # single path segment on every OS ("/" and "\\" are both separators).
    name = str(data["name"]).strip()
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
        or name.split(".", 1)[0].lower() in _WINDOWS_RESERVED
    ):
        raise ValueError(
            f"Plugin name must be a portable directory name (letters, digits, ._-): {name!r}"
        )
    entry = str(data["entry"]).strip()
    if (
        entry.startswith(".")
        or "/" in entry
        or "\\" in entry
        or ":" in entry
        or Path(entry).name != entry
    ):
        raise ValueError("Plugin entry must be a file name inside the plugin directory")
    return PluginManifest(
        name=name, version=str(data["version"]),
        sdk_version=str(data["sdk_version"]), entry=entry,
        binary=str(data["binary"]), sha256=str(data["sha256"]).lower(),
        risk_level=str(data.get("risk_level", "moderate")),
        tags=tuple(str(t) for t in data.get("tags") or ()),
        description=str(data.get("description") or ""),
        signature=str(data.get("signature") or ""),
        capabilities=tuple(str(c) for c in data.get("capabilities") or ()),
    )


def load_manifest(path: Path) -> PluginManifest:
    """Load and validate `plugin.json` (a file path or a plugin directory)."""
    manifest_path = path / "plugin.json" if path.is_dir() else path
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"Unreadable plugin manifest {manifest_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"Invalid plugin manifest {manifest_path}")
    return validate_manifest(data)


def file_digest(path: Path) -> str:
    """SHA-256 of a plugin entry file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_plugin(plugin_dir: Path, manifest: PluginManifest | None = None) -> bool:
    """Verify the entry module matches the digest declared in the manifest."""
    manifest = manifest or load_manifest(plugin_dir)
    entry = plugin_dir / manifest.entry
    return entry.is_file() and file_digest(entry) == manifest.sha256


def install_plugin(
    source: Path,
    *,
    plugins_dir: Path,
    approved: bool = False,
) -> Path:
    """Copy a verified plugin into `plugins_dir`; requires explicit approval."""
    if not approved:
        raise PermissionError("Plugin installation requires explicit operator approval")
    manifest = load_manifest(source)
    if not verify_plugin(source, manifest):
        raise ValueError(f"Plugin {manifest.name!r} failed integrity verification")
    destination = plugins_dir / manifest.name
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)
    return destination


def discover(plugins_dir: Path) -> list[PluginManifest]:
    """List manifests for installed plugins, flagging integrity failures silently."""
    if not plugins_dir.is_dir():
        return []
    found: list[PluginManifest] = []
    for child in sorted(plugins_dir.iterdir()):
        if not child.is_dir() or not (child / "plugin.json").exists():
            continue
        try:
            manifest = load_manifest(child)
        except ValueError:
            continue
        if verify_plugin(child, manifest):
            found.append(manifest)
    return found


def run_adapter(
    adapter: PluginAdapter,
    target: str,
    *,
    approved: bool = False,
    timeout: int = 300,
) -> tuple[int, str, list[Finding]]:
    """Execute a plugin adapter list-form and parse its output; requires approval."""
    if not approved:
        raise PermissionError("Running a plugin requires explicit operator approval")
    argv = adapter.build_argv(target)
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) and a for a in argv)):
        raise ValueError("Plugin build_argv must return a non-empty list of strings")
    if any(tok in arg for arg in argv for tok in (";", "&&", "||", "|", "$(", "`")):
        raise ValueError("Plugin argv contains shell metacharacters; refusing to run")
    import subprocess
    from datetime import datetime, timezone

    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    ts = datetime.now(timezone.utc).isoformat()
    findings = adapter.parse_output(proc.stdout or "", ts)
    return proc.returncode, proc.stdout or "", findings


def load_adapter(plugin_dir: Path, *, approved: bool = False) -> PluginAdapter:
    """Import and return a plugin adapter's module-level `adapter` object.

    Importing executes third-party code, so this requires explicit approval and a
    passing integrity check.
    """
    if not approved:
        raise PermissionError("Loading plugin code requires explicit operator approval")
    manifest = load_manifest(plugin_dir)
    if not verify_plugin(plugin_dir, manifest):
        raise ValueError(f"Plugin {manifest.name!r} failed integrity verification")
    entry = plugin_dir / manifest.entry
    spec = importlib.util.spec_from_file_location(f"noxentra_plugin_{manifest.name}", entry)
    if spec is None or spec.loader is None:
        raise ValueError(f"Cannot load plugin entry {entry}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    adapter = getattr(module, "adapter", None)
    if adapter is None:
        raise ValueError(f"Plugin {manifest.name!r} exposes no `adapter` object")
    return adapter
