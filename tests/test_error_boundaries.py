"""Regression tests for the error boundaries, redaction, and cross-OS guards.

Covers: notification/webhook failures, malformed persisted state, API spec
loading, secret redaction, template parsing, export integrity, untrusted
targets becoming argv options, and platform-specific CLI/privilege handling.
"""

from __future__ import annotations

import json
import os
import urllib.error

import pytest

from noxentra import (
    ai_goal,
    ai_recommend,
    api_assess,
    assets,
    cli,
    compliance,
    correlate,
    dfir,
    dns_intel,
    engagement,
    evidence,
    export,
    integrations,
    monitor,
    orchestrator,
    os_detect,
    policy,
    templates,
    urlutil,
    workflow,
)
from noxentra.findings import Finding


def _isolate(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path / "engagements")
    monkeypatch.setattr(monitor, "MONITOR_ROOT", tmp_path / "monitoring")


# ── Notifications never break an assessment ──────────────────────────────────

def test_notify_webhook_never_raises(monkeypatch):
    def boom(url, payload, headers, timeout=10):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(integrations, "_post_json", boom)
    assert integrations.notify_webhook(
        "https://hooks.example.com/x", event="done",
        engagement_name="acme", summary="ok") == 0

    monkeypatch.setattr(integrations, "_post_json", lambda *a, **k: 204)
    assert integrations.notify_webhook(
        "https://hooks.example.com/x", event="done",
        engagement_name="acme", summary="ok") == 204


def test_monitor_notify_rejects_malformed_url():
    report = monitor.ChangeReport(engagement="acme", captured_at="t")
    assert monitor.notify(report, "http://[bad") == 0


# ── Malformed persisted state degrades instead of raising ────────────────────

def test_monitor_changes_skips_malformed_snapshot(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("mon-bad", targets=["example.com"])
    monitor.MONITOR_ROOT.mkdir(parents=True, exist_ok=True)
    (monitor.MONITOR_ROOT / "mon-bad.snapshot.json").write_text(json.dumps({
        "engagement": "mon-bad", "captured_at": "t",
        "assets": [{"bad": 1}, "junk", {"kind": "domain", "value": "example.com"}],
        "findings": [{"bad": 1}],
        "severity_counts": {"high": "not-a-number"},
        "dns": {"example.com": {"bad": 2}},
    }), encoding="utf-8")

    report = monitor.changes(e)

    assert report.risk_trend["high"] == 0
    assert report.new_findings == []


def test_state_loaders_skip_malformed_entries(tmp_path):
    (tmp_path / "assets.json").write_text(json.dumps({
        "assets": [{"bad": 1}, "junk", {"kind": 5, "value": "x"},
                   {"kind": "ip", "value": "1.2.3.4"}],
        "edges": [{"src": "a", "dst": "b", "relation": "serves"}, {"bad": 2}, {"src": "a"}],
    }), encoding="utf-8")
    loaded_assets, loaded_edges = assets.load_assets(tmp_path / "assets.json")
    assert [a.value for a in loaded_assets] == ["1.2.3.4"]
    assert len(loaded_edges) == 1

    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "manifest.json").write_text(json.dumps([
        {"bad": 1}, "junk",
        {"id": "ev-1", "tool": "nuclei", "execution_id": "x", "artifact_type": "raw_output",
         "path": "evidence/ev-1.txt", "sha256": "0" * 64, "size_bytes": 3,
         "timestamp": "t", "target": "", "command": None},
    ]), encoding="utf-8")
    assert [r.id for r in evidence.load_manifest(tmp_path)] == ["ev-1"]

    snap = tmp_path / "dns.example.com.json"
    snap.write_text(json.dumps({"domain": "example.com", "captured_at": "t", "extra": 1}),
                    encoding="utf-8")
    assert dns_intel.load_dns_snapshot(snap) is None
    snap.write_text(json.dumps({"domain": "example.com", "captured_at": "t"}), encoding="utf-8")
    assert dns_intel.load_dns_snapshot(snap).domain == "example.com"


# ── API spec loading ─────────────────────────────────────────────────────────

def test_api_spec_errors_are_value_errors(tmp_path):
    with pytest.raises(ValueError):
        api_assess.audit_api_spec(tmp_path / "missing.yaml")
    with pytest.raises(ValueError):
        api_assess.audit_graphql(tmp_path / "missing.graphql")

    bad = tmp_path / "bad.yaml"
    bad.write_text("{not: yaml: [", encoding="utf-8")
    with pytest.raises(ValueError):
        api_assess.audit_api_spec(bad)


def test_api_spec_valid_still_parses(tmp_path):
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps({"openapi": "3.0.0", "paths": {"/users": {"get": {}}}}),
                    encoding="utf-8")
    endpoints, _findings = api_assess.audit_api_spec(spec)
    assert len(endpoints) == 1

    sdl = tmp_path / "schema.graphql"
    sdl.write_text("type Query {\n  users: [User]\n}\n", encoding="utf-8")
    inventory, _findings = api_assess.audit_graphql(sdl)
    assert inventory.queries == ["users"]


# ── Secret redaction on the way to a model ───────────────────────────────────

def test_evidence_brief_redacts_secrets():
    finding = Finding(
        "secret", "https://api.example.com/?token=AKIAIOSFODNN7EXAMPLE",
        "Leaked Authorization: Bearer abc123secret", "high", "gitleaks", {}, "", "t")
    brief = ai_goal._evidence_brief([finding])
    assert "AKIAIOSFODNN7EXAMPLE" not in brief
    assert "abc123secret" not in brief
    assert "api.example.com" in brief      # the target itself stays useful


def test_redact_secrets_masks_url_userinfo_only():
    assert compliance.redact_secrets("https://user:hunter2@example.com/api") == (
        "https://[REDACTED:URL_USERINFO]@example.com/api")
    assert compliance.redact_secrets("git+ssh://git@github.com/org/repo.git") == (
        "git+ssh://[REDACTED:URL_USERINFO]@github.com/org/repo.git")
    for untouched in (
        "https://example.com/path?email=a@b.com",
        "https://example.com/@handle",
        "mailto:someone@example.com",
    ):
        assert compliance.redact_secrets(untouched) == untouched


# ── Templates / export ───────────────────────────────────────────────────────

def test_templates_report_bad_yaml_as_value_error():
    with pytest.raises(ValueError):
        templates.loads_template("{not: yaml: [", source="bad.yaml")
    tpl = templates.loads_template(json.dumps({"name": "ok", "pipelines": ["recon"]}))
    assert tpl.name == "ok" and tpl.pipelines == ["recon"]


@pytest.mark.skipif(os.name == "nt", reason="relies on POSIX permission bits")
def test_export_aborts_when_evidence_is_unreadable(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("bundle-locked", targets=["example.com"])
    evidence_dir = e.workspace / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    locked = evidence_dir / "locked.bin"
    locked.write_bytes(b"evidence")
    os.chmod(locked, 0o000)
    try:
        with pytest.raises(ValueError):
            export.export_engagement(e)
    finally:
        os.chmod(locked, 0o600)
    ok, problems = export.verify_bundle(export.export_engagement(e))
    assert ok, problems


# ── Untrusted finding targets never become options ──────────────────────────

def test_followups_drop_option_like_targets():
    findings = [
        Finding("subdomain", "--config=/tmp/evil", "x", "info", "subfinder", {}, "", "t"),
        Finding("subdomain", "a.example.com", "a", "info", "subfinder", {}, "", "t"),
    ]
    followups = workflow.followups_from_findings(findings)
    assert followups and followups[0].argv[-1] == "a.example.com"
    assert not any(arg.startswith("--") for arg in followups[0].argv[4:])


# ── Malformed URLs degrade rather than raising ──────────────────────────────

# Values that make `urllib.parse` raise ValueError (invalid IPv6 authorities).
MALFORMED_URLS = ("http://[bad", "https://[::1", "http://[]:80/x")


def test_url_host_degrades_on_malformed_input():
    assert urlutil.url_host("https://Example.COM:8443/x") == "example.com"
    assert urlutil.url_host("example.com") == ""
    for bad in MALFORMED_URLS:
        assert urlutil.url_host(bad) == ""
        assert urlutil.safe_urlsplit(bad) is None


def test_host_extractors_survive_malformed_urls():
    for bad in MALFORMED_URLS:
        assert policy._host_of(bad) == bad.lower()
        assert correlate._host(bad) == bad.lower()
        assert orchestrator._host_of(bad) == bad


def test_asset_graph_survives_malformed_urls():
    nodes, _edges = assets.build_assets_from_findings(
        list(MALFORMED_URLS),
        [Finding("service", MALFORMED_URLS[0], "malformed", "info", "nuclei", {}, "", "t")],
        timestamp="t")
    # Unparseable hosts are still recorded as opaque url assets.
    assert any(n.kind == "url" for n in nodes)


def test_malformed_ai_base_url_falls_back_offline():
    assert ai_recommend._http_url(MALFORMED_URLS[0]) is None
    assert ai_recommend._http_url("https://api.example.com/v1/") == (
        "https://api.example.com/v1/chat/completions")


# ── Corrupt engagement/case state is skipped, not fatal ─────────────────────

def test_corrupt_engagement_json_is_skipped(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("broken", targets=["example.com"])
    cfg = e.workspace / "engagement.json"

    cfg.write_text("{not json", encoding="utf-8")
    assert engagement.load("broken") is None

    cfg.write_text("['not', 'a', 'mapping']", encoding="utf-8")
    assert engagement.load("broken") is None
    assert cfg.exists()   # left on disk for inspection/recovery

    # Re-creating must not destroy the unreadable file.
    engagement.create("broken", targets=["example.com"])
    preserved = cfg.with_name("engagement.json.corrupt")
    assert preserved.read_text(encoding="utf-8") == "['not', 'a', 'mapping']"
    assert engagement.load("broken") is not None


def test_corrupt_dfir_case_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(dfir, "CASES_ROOT", tmp_path / "cases")
    case = dfir.create_case("incident-9")
    path = case.workspace / "case.json"

    path.write_text("{oops", encoding="utf-8")
    assert dfir.load_case("incident-9") is None

    path.write_text('{"name": "incident-9", "artifacts": [1]}', encoding="utf-8")
    assert dfir.load_case("incident-9") is None
    assert path.exists()

    dfir.create_case("incident-9")
    assert path.with_name("case.json.corrupt").exists()
    assert dfir.load_case("incident-9") is not None


# ── Cross-OS: privileges, package managers, and CLI path handling ───────────

def test_detect_finds_chocolatey_on_windows(monkeypatch):
    import subprocess

    monkeypatch.setattr(os_detect.platform, "system", lambda: "Windows")
    monkeypatch.setattr(os_detect.shutil, "which",
                        lambda mgr: f"C:/ProgramData/chocolatey/bin/{mgr}.exe"
                        if mgr == "choco" else None)
    info = os_detect.detect()
    assert info.system == "windows" and info.pkg_manager == "choco"

    calls = []
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: (
        calls.append((argv, kw)) or subprocess.CompletedProcess(argv, 0)))
    assert os_detect.install_packages(["git", "curl"], os_info=info)
    assert calls == [(["choco", "install", "-y", "git", "curl"], {"check": False})]
    assert not any(arg in ("sudo", "doas") for arg in calls[0][0])


def test_priv_argv_never_uses_sudo_on_windows():
    windows = os_detect.OSInfo(system="windows", is_root=False)
    assert os_detect.priv_argv(["choco", "install", "git"], os_info=windows) == [
        "choco", "install", "git"]
    macos = os_detect.OSInfo(system="macos", is_root=False)
    assert os_detect.priv_argv(["brew", "install", "git"], os_info=macos) == [
        "brew", "install", "git"]


@pytest.mark.parametrize("spec", [
    "./targets.txt", "/tmp/targets", ".\\targets.txt", "C:\\tmp\\targets.txt", "targets.txt",
])
def test_cli_detects_list_file_arguments(spec):
    assert cli._looks_like_file_arg(spec)


@pytest.mark.parametrize("spec", [
    "example.com", "https://example.com", "a.com,b.com", "75.2.60.5",
])
def test_cli_does_not_mistake_targets_for_files(spec):
    assert not cli._looks_like_file_arg(spec)
    assert cli._load_targets(spec) == [s.strip() for s in spec.split(",")]


def test_cli_missing_list_file_exits_2(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        cli._load_list_arg(str(tmp_path / "nope.txt"))
    assert excinfo.value.code == 2
