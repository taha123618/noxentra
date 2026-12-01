"""Custom assessment templates: reusable pipeline/profile bundles.

Templates are small JSON/YAML documents (`name`, `pipelines`, `profile`,
`checks`) that run existing pipelines in order. Built-ins cover common
assessments; users can drop their own into `~/.noxentra/templates/`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from noxentra.constants import USER_CONFIG_DIR
from noxentra.engagement import Engagement
from noxentra.findings import Finding, load_findings

TEMPLATES_DIR = USER_CONFIG_DIR / "templates"

_BUILTINS: dict[str, dict] = {
    "external-recon": {
        "description": "Passive-to-active external reconnaissance",
        "pipelines": ["recon", "web_enum"],
        "profile": "safe_active",
        "checks": ["dns", "assets", "tls"],
    },
    "web-review": {
        "description": "Deep web assessment with crawling and templates",
        "pipelines": ["web_enum", "web_deep"],
        "profile": "safe_active",
        "checks": ["web", "assets"],
    },
    "api-review": {
        "description": "API surface and JWT/spec review",
        "pipelines": ["web_enum", "passive_urls"],
        "profile": "safe_active",
        "checks": ["api", "assets"],
    },
    "cloud-review": {
        "description": "Cloud and container posture assessment",
        "pipelines": ["cloud_scan", "container_scan"],
        "profile": "safe_active",
        "checks": ["cloud", "container"],
    },
    "appsec-review": {
        "description": "SAST, secrets, IaC, and container analysis",
        "pipelines": ["sast_scan", "secret_scan", "iac_scan", "container_scan"],
        "profile": "defensive_forensic",
        "checks": ["sast", "secret", "iac", "container"],
    },
    "lab-full": {
        "description": "Full authorized lab/CTF sweep",
        "pipelines": ["full_recon", "web_deep"],
        "profile": "lab_ctf",
        "checks": ["dns", "web", "assets", "tls"],
    },
}


@dataclass
class AssessmentTemplate:
    """A reusable ordered pipeline plan with a policy profile."""

    name: str
    description: str = ""
    pipelines: list[str] = field(default_factory=list)
    profile: str = "safe_active"
    checks: list[str] = field(default_factory=list)
    source: str = "builtin"


def loads_template(text: str, *, source: str = "user") -> AssessmentTemplate:
    """Parse a template from JSON or YAML text."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid template {source}: {exc}") from exc
    if not isinstance(data, dict):
        raise TypeError(f"Template {source} must be a JSON/YAML object")
    name = str(data.get("name") or "").strip()
    if not name:
        raise ValueError("Template requires a name")
    pipelines = data.get("pipelines")
    if not isinstance(pipelines, list) or not pipelines:
        raise ValueError(f"Template {name!r} requires a non-empty pipelines list")
    return AssessmentTemplate(
        name=name, description=str(data.get("description") or ""),
        pipelines=[str(p) for p in pipelines],
        profile=str(data.get("profile") or "safe_active"),
        checks=[str(c) for c in data.get("checks") or []],
        source=source,
    )


def load_template(path: Path) -> AssessmentTemplate:
    """Load a single user template file."""
    return loads_template(path.read_text(encoding="utf-8-sig"), source=str(path))


def list_templates(user_dir: Path | None = None) -> list[AssessmentTemplate]:
    """Merge built-in templates with user templates (user wins on name clash)."""
    templates: dict[str, AssessmentTemplate] = {
        name: AssessmentTemplate(name=name, **spec) for name, spec in _BUILTINS.items()
    }
    directory = user_dir if user_dir is not None else TEMPLATES_DIR
    if directory.is_dir():
        for path in sorted(directory.glob("*")):
            if path.suffix.lower() not in (".json", ".yaml", ".yml"):
                continue
            try:
                tpl = load_template(path)
            except (ValueError, OSError, yaml.YAMLError):
                continue
            templates[tpl.name] = tpl
    return [templates[name] for name in sorted(templates)]


def run_template(
    e: Engagement,
    template: AssessmentTemplate,
    *,
    runner_fn=None,
) -> list[Finding]:
    """Execute a template's pipelines in order against an engagement."""
    run = runner_fn
    if run is None:
        from noxentra import orchestrator

        run = orchestrator.run_pipeline
    for pipeline in template.pipelines:
        run(e, pipeline, profile=template.profile)
    findings = load_findings(e.findings_file)
    e.add_run({"template": template.name, "pipelines": template.pipelines,
               "profile": template.profile})
    return findings
