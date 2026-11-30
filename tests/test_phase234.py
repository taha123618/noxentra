"""Tests for Phase 2 (AI/automation), Phase 3 (advanced security), Phase 4 (ecosystem)."""

from __future__ import annotations

import json
import os
import struct
import sys

import pytest

from noxentra import (
    ai_goal,
    api_assess,
    appsec,
    assets,
    capabilities,
    compliance,
    correlate,
    engagement,
    export,
    integrations,
    monitor,
    plugin_sdk,
    report,
    templates,
    traffic,
    workflow,
)
from noxentra import (
    findings as findings_mod,
)
from noxentra.findings import Finding


def _isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path / "engagements")
    monkeypatch.setattr(monitor, "MONITOR_ROOT", tmp_path / "monitoring")


# ── Phase 2 ──────────────────────────────────────────────────────────────────

def test_capability_selection_ranks_matching_tools():
    class Tool:
        def __init__(self, title, tags):
            self.TITLE = title
            self.TAGS = tags

    tools = [Tool("Nmap", ["port-scan"]), Tool("Subfinder", ["subdomain-enum", "dns"]),
             Tool("dnsx", ["dns"])]
    matches = capabilities.select_tools(tools, ["subdomain-enum", "dns-resolution"])
    assert [m.tool.TITLE for m in matches] == ["Subfinder", "dnsx"]
    assert matches[0].score == 2
    with pytest.raises(ValueError):
        capabilities.select_tools(tools, ["not-a-capability"])


def test_workflow_graph_ordering_and_cycle_detection():
    steps = [
        workflow.WorkflowStep("subfinder", ["subfinder", "-d", "x", "-o", "hosts.txt"]),
        workflow.WorkflowStep("httpx", ["httpx", "-l", "hosts.txt", "-o", "http.txt"]),
        workflow.WorkflowStep("nuclei", ["nuclei", "-l", "http.txt"]),
    ]
    graph = workflow.build_dependency_graph(steps)
    assert graph[1] == {0} and graph[2] == {1}
    assert workflow.topological_order(steps) == [0, 1, 2]
    assert workflow.execution_waves(steps) == [[0], [1], [2]]

    cyclic = [
        workflow.WorkflowStep("a", ["a", "-l", "b.txt", "-o", "a.txt"]),
        workflow.WorkflowStep("b", ["b", "-l", "a.txt", "-o", "b.txt"]),
    ]
    with pytest.raises(workflow.WorkflowCycleError):
        workflow.topological_order(cyclic)


def test_evidence_followups_are_deterministic():
    fs = [
        Finding("subdomain", "a.example.com", "a.example.com", "info", "subfinder", {}, "", "t"),
        Finding("subdomain", "b.example.com", "b.example.com", "info", "subfinder", {}, "", "t"),
    ]
    follow = workflow.followups_from_findings(fs)
    assert follow and follow[0].capability == "http-probe"
    assert follow[0].argv[0] == "httpx"

    plan = ai_goal.plan_followups("probe example.com", fs, use_ai=False)
    assert [s.tool for s in plan.steps] == ["httpx"]
    parsed = ai_goal.parse_step_findings(
        "subfinder", "a.example.com\nb.example.com\n", "2026-01-01T00:00:00Z")
    assert len(parsed) == 2


def test_correlation_groups_cve_host_and_duplicates():
    ts = "t"
    fs = [
        Finding("vulnerability", "https://a.example.com/x", "CVE-2024-1111 RCE", "high",
                "nuclei", {}, "CVE-2024-1111", ts),
        Finding("vulnerability", "https://b.example.com/y", "CVE-2024-1111 RCE", "high",
                "nuclei", {}, "CVE-2024-1111", ts),
        Finding("service", "a.example.com", "443/tcp", "info", "nmap", {"port": "443"}, "", ts),
    ]
    groups = correlate.correlate_findings(fs)
    keys = {g.key for g in groups}
    assert "cve:CVE-2024-1111" in keys
    assert "host:a.example.com" in keys
    assert correlate.summarize(groups)["cve"] == 1


# ── Phase 3: traffic ─────────────────────────────────────────────────────────

def _dns_payload(name: str) -> bytes:
    header = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def _ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    import socket

    total = 20 + len(payload)
    return (b"\x45\x00" + struct.pack("!H", total) + b"\x00\x00\x40\x00\x40"
            + bytes([proto]) + b"\x00\x00"
            + socket.inet_aton(src) + socket.inet_aton(dst) + payload)


def _udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def _tcp(sport: int, dport: int, payload: bytes) -> bytes:
    return (struct.pack("!HHII", sport, dport, 0, 0) + b"\x50\x18"
            + struct.pack("!HHH", 65535, 0, 0) + payload)


def _frame(ip: bytes) -> bytes:
    return b"\x00" * 12 + b"\x08\x00" + ip


def _write_pcap(path, frames):
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    body = b""
    for idx, frame in enumerate(frames):
        body += struct.pack("<IIII", 1_700_000_000 + idx * 60, 0, len(frame), len(frame)) + frame
    path.write_bytes(header + body)


def test_traffic_pcap_detectors(tmp_path):
    frames = []
    for i in range(10):
        name = f"x{i}7f3a91d8b2c4e6f0a1b3c5d7e9.tunnel.example.com"
        frames.append(_frame(_ipv4("10.0.0.9", "10.0.0.53", 17,
                                   _udp(53000 + i, 53, _dns_payload(name)))))
    for i in range(8):
        frames.append(_frame(_ipv4("10.0.0.9", "10.0.0.66", 6,
                                   _tcp(50000 + i, 4444, b""))))
    http = b"GET /admin HTTP/1.1\r\nHost: intranet.example\r\nAuthorization: Basic Zm9v\r\n\r\n"
    frames.append(_frame(_ipv4("10.0.0.9", "10.0.0.80", 6, _tcp(50100, 80, http))))
    hello = (b"\x03\x01" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 0)
             + b"\x00" + struct.pack("!H", 0))
    tls = b"\x16\x03\x01" + struct.pack("!H", 4 + len(hello)) + b"\x01" + \
        len(hello).to_bytes(3, "big") + hello
    frames.append(_frame(_ipv4("10.0.0.9", "10.0.0.90", 6, _tcp(50101, 443, tls))))

    pcap = tmp_path / "capture.pcap"
    _write_pcap(pcap, frames)
    summary, fs = traffic.analyze(pcap)
    assert len(summary.dns_queries) == 10
    assert len(summary.http_requests) == 1
    assert summary.tls_hellos and summary.tls_hellos[0].version == "TLS1.0"
    detectors = {f.details.get("detector") for f in fs}
    assert {"dns_tunneling", "beaconing", "cleartext_auth", "tls_version"} <= detectors
    beacons = [f.target for f in fs if f.details.get("detector") == "beaconing"]
    assert any(":4444/" in target for target in beacons)
    assert all(":53/" not in target for target in beacons)


def test_traffic_zeek_logs(tmp_path):
    (tmp_path / "dns.log").write_text(
        "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tquery\n"
        "1700000000.0\t10.0.0.9\t10.0.0.53\texample.com\n", encoding="utf-8")
    (tmp_path / "conn.log").write_text(
        "#separator \\x09\n#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\n"
        + "".join(f"{1700000000 + i * 60}.0\t10.0.0.9\t10.0.0.66\t4444\ttcp\n" for i in range(8)),
        encoding="utf-8")
    summary, fs = traffic.analyze(tmp_path)
    assert len(summary.dns_queries) == 1
    assert any(f.details.get("detector") == "beaconing" for f in fs)


# ── Phase 3: AppSec & API ────────────────────────────────────────────────────

def test_appsec_osv_moderate_severity_maps_to_medium():
    found = appsec.ingest_osv([{
        "id": "GHSA-xxxx", "summary": "prototype pollution",
        "affected": [{"package": {"name": "lodash"}}],
        "database_specific": {"severity": "MODERATE"},
    }])
    assert found and found[0].severity == "medium"


def test_appsec_ingest_and_summary(tmp_path):
    (tmp_path / "semgrep.json").write_text(json.dumps({"results": [{
        "check_id": "python.lang.security.audit.eval",
        "path": "app.py", "start": {"line": 4},
        "extra": {"severity": "ERROR", "message": "Avoid eval()"}}]}), encoding="utf-8")
    (tmp_path / "trivy.json").write_text(json.dumps({"Results": [{
        "Target": "image:latest",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-2222", "PkgName": "openssl",
                             "InstalledVersion": "1.0", "FixedVersion": "1.1",
                             "Severity": "HIGH", "Title": "OpenSSL issue"}]}]}), encoding="utf-8")
    (tmp_path / "osv.json").write_text(json.dumps([{
        "id": "GHSA-xxxx", "summary": "proto pollution",
        "affected": [{"package": {"name": "lodash"}}],
        "database_specific": {"severity": "MODERATE"}}]), encoding="utf-8")
    (tmp_path / "gitleaks.json").write_text(json.dumps([{
        "RuleID": "aws-access-token", "File": "cfg.py", "StartLine": 9,
        "Secret": "AKIAIOSFODNN7EXAMPLE", "Description": "AWS key"}]), encoding="utf-8")
    (tmp_path / "sbom.json").write_text(json.dumps({
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": "app"}},
        "components": [{"name": "leftpad", "version": "1.0",
                        "licenses": [{"license": {"id": "GPL-3.0"}}]}],
        "dependencies": [{"ref": "app", "dependsOn": ["leftpad"]}],
    }), encoding="utf-8")
    (tmp_path / "workflow.yml").write_text(
        "on: pull_request_target\njobs:\n  build:\n    permissions: write-all\n"
        "    steps:\n      - uses: actions/checkout@main\n", encoding="utf-8")

    found, summary = appsec.analyze([tmp_path])
    assert summary["scanned"]["sast"] == 1
    assert summary["components"] == 1
    assert summary["license_violations"] == 1
    kinds = {f.details.get("category") for f in found}
    assert {"sast", "container", "sca", "secret", "license", "cicd"} <= kinds
    assert any(f.source_tool == "trivy" and "CVE-2024-2222" in f.name for f in found)


def test_api_graphql_grpc_and_version_diff():
    graphql_sdl = "type Query {\n  users: [User]\n}\ntype Mutation {\n  deleteUser(id: ID!): Boolean\n}\n"
    inventory = api_assess.parse_graphql_sdl(graphql_sdl)
    assert inventory.queries == ["users"] and inventory.mutations == ["deleteUser"]

    proto = 'service Users {\n  rpc GetUser (Req) returns (Resp);\n  rpc Watch (Req) returns (stream Resp);\n}\n'
    services = api_assess.parse_grpc_proto(proto)
    assert services[0].name == "Users" and services[0].streaming == ["Watch"]

    old = [api_assess.ApiEndpoint("GET", "/users", ["bearer"]),
           api_assess.ApiEndpoint("DELETE", "/users/{id}", ["bearer"])]
    new = [api_assess.ApiEndpoint("GET", "/users"),
           api_assess.ApiEndpoint("POST", "/admin/import")]
    diffs = api_assess.diff_api_endpoints(old, new)
    names = " ".join(f.name for f in diffs)
    assert "Authentication removed" in names and "New API endpoint" in names

    buckets = api_assess.categorize_endpoints(new)
    assert "admin" in buckets and "data" in buckets
    sensitive = api_assess.sensitive_param_findings(
        [api_assess.ApiEndpoint("GET", "/login", parameters=["password", "user"])])
    assert sensitive and sensitive[0].severity == "medium"


def test_compliance_coverage_from_evidence():
    fs = [Finding("secret", "repo:a.py", "AWS key", "high", "gitleaks", {}, "CWE-798", "t")]
    coverage = compliance.coverage_report(fs)
    assert "CIS-3-Data Protection" in coverage["cis"]["controls"]
    assert coverage["cwe"]["controls"] == ["CWE-798"]
    markdown = compliance.render_compliance_markdown(
        type("E", (), {"name": "acme"})(), fs)
    assert "not a claim of compliance" in markdown


# ── Phase 3: monitoring ──────────────────────────────────────────────────────

def test_monitor_notify_routes_chat_webhooks(monkeypatch):
    from noxentra import integrations

    calls: list[tuple[str, str, dict]] = []

    def fake_chat(url, text, **kwargs):
        calls.append(("chat", url, kwargs))
        return 200

    def fake_json(url, **kwargs):
        calls.append(("json", url, kwargs))
        return 200

    monkeypatch.setattr(integrations, "push_chat", fake_chat)
    monkeypatch.setattr(integrations, "notify_webhook", fake_json)
    report = monitor.ChangeReport(engagement="acme", captured_at="2026-01-01T00:00:00Z")

    assert monitor.notify(report, "https://hooks.slack.com/services/T/B/X") == 200
    assert calls[-1][0] == "chat" and calls[-1][2]["kind"] == "slack"

    assert monitor.notify(report, "https://acme.webhook.office.com/webhookb2/abc") == 200
    assert calls[-1][0] == "chat" and calls[-1][2]["kind"] == "teams"

    assert monitor.notify(report, "https://example.com/hook") == 200
    assert calls[-1][0] == "json"


def test_monitoring_baseline_changes_and_schedules(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("mon", targets=["example.com"])
    findings_mod.save_findings(e.findings_file, [
        Finding("subdomain", "a.example.com", "a.example.com", "info", "subfinder", {}, "", "t")])
    nodes, edges = assets.build_assets_from_findings(
        e.targets, findings_mod.load_findings(e.findings_file), timestamp="2026-01-01T00:00:00Z")
    assets.save_assets(e.workspace / "assets.json", nodes, edges)

    first = monitor.changes(e)
    assert first.baseline_created is True

    findings_mod.save_findings(e.findings_file, [
        Finding("subdomain", "a.example.com", "a.example.com", "info", "subfinder", {}, "", "t"),
        Finding("vulnerability", "https://a.example.com", "Exposed .git", "high", "nuclei", {}, "", "t")])
    second = monitor.changes(e)
    assert [f["name"] for f in second.new_findings] == ["Exposed .git"]
    assert second.risk_trend["high"] == 1
    assert monitor.trend("mon")

    monitor.schedule("nightly", "mon", 24, pipeline="recon")
    assert [s.name for s in monitor.list_schedules()] == ["nightly"]
    assert monitor.due()
    assert monitor.mark_ran("nightly")
    assert monitor.due() == []


# ── Phase 4 ──────────────────────────────────────────────────────────────────

def _make_plugin(tmp_path, *, sha: str | None = None) -> object:
    plugin = tmp_path / "demo-plugin"
    plugin.mkdir()
    entry = plugin / "adapter.py"
    # Use the interpreter running the tests: `python3` does not exist on Windows.
    entry.write_text(
        "from noxentra.findings import Finding\n"
        "class A:\n"
        "    def build_argv(self, target, options=None):\n"
        f"        return [{sys.executable!r}, '-V']\n"
        "    def parse_output(self, raw, timestamp):\n"
        "        return [Finding('service', 'demo', 'plugin ran', 'info', 'demo', {}, '', timestamp)]\n"
        "adapter = A()\n", encoding="utf-8")
    manifest = {
        "name": "demo", "version": "1.0.0", "sdk_version": "1.0",
        "entry": "adapter.py", "binary": os.path.basename(sys.executable),
        "sha256": sha or plugin_sdk.file_digest(entry),
        "risk_level": "low", "tags": ["recon"],
    }
    (plugin / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    return plugin


def test_plugin_manifest_verification_and_approval(tmp_path):
    plugin = _make_plugin(tmp_path)
    manifest = plugin_sdk.load_manifest(plugin)
    assert manifest.name == "demo"
    assert plugin_sdk.verify_plugin(plugin, manifest) is True

    with pytest.raises(PermissionError):
        plugin_sdk.install_plugin(plugin, plugins_dir=tmp_path / "plugins")
    installed = plugin_sdk.install_plugin(plugin, plugins_dir=tmp_path / "plugins", approved=True)
    assert installed.is_dir()
    assert [m.name for m in plugin_sdk.discover(tmp_path / "plugins")] == ["demo"]

    with pytest.raises(PermissionError):
        plugin_sdk.load_adapter(installed)
    adapter = plugin_sdk.load_adapter(installed, approved=True)
    rc, _stdout, found = plugin_sdk.run_adapter(adapter, "example.com", approved=True)
    assert rc == 0 and found and found[0].name == "plugin ran"


def test_plugin_tamper_detection(tmp_path):
    plugin = _make_plugin(tmp_path, sha="0" * 64)
    with pytest.raises(ValueError):
        plugin_sdk.install_plugin(plugin, plugins_dir=tmp_path / "plugins", approved=True)


def test_templates_list_and_run(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    user_dir = tmp_path / "templates"
    user_dir.mkdir()
    (user_dir / "custom.json").write_text(json.dumps({
        "name": "custom", "pipelines": ["recon"], "profile": "safe_active",
        "description": "custom"}), encoding="utf-8")
    listed = templates.list_templates(user_dir)
    assert {"custom", "external-recon"} <= {t.name for t in listed}

    e = engagement.create("tpl", targets=["example.com"])
    findings_mod.save_findings(e.findings_file, [
        Finding("subdomain", "a.example.com", "a.example.com", "info", "subfinder", {}, "", "t")])
    calls = []

    def fake_run(engagement_obj, pipeline, profile=None):
        calls.append((pipeline, profile))
        return []

    found = templates.run_template(e, templates.AssessmentTemplate(
        "custom", pipelines=["recon", "web_enum"], profile="safe_active"), runner_fn=fake_run)
    assert calls == [("recon", "safe_active"), ("web_enum", "safe_active")]
    assert len(found) == 1
    assert e.runs[-1]["template"] == "custom"


def test_export_bundle_and_verification(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("bundle", targets=["example.com"])
    findings_mod.save_findings(e.findings_file, [
        Finding("secret", "repo:a.py", "Leaked key AKIAIOSFODNN7EXAMPLE", "high",
                "gitleaks", {}, "", "t")])
    path = export.export_engagement(e)
    assert path.exists()
    ok, problems = export.verify_bundle(path)
    assert ok, problems

    import zipfile

    with zipfile.ZipFile(path) as zf:
        names = set(zf.namelist())
        assert {"findings.json", "report.md", "compliance.md", "SHA256SUMS.txt"} <= names
        assert "AKIAIOSFODNN7EXAMPLE" not in zf.read("findings.json").decode()


def test_report_has_priority_compliance_and_remediation(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("rep", targets=["example.com"])
    text = report.render_report(e, findings=[
        Finding("vulnerability", "https://a.example.com", "SQLi CWE-89", "high", "nuclei",
                {"intel": {"risk_score": 9.0}}, "", "t")])
    assert "## Prioritized Risks" in text
    assert "## Compliance Coverage" in text
    assert "## Remediation Tracking" in text
    assert "CWE-89 (SQL Injection)" in text


def test_slack_and_teams_payloads():
    slack = integrations.build_slack_payload("changed", engagement_name="acme", event="monitor")
    teams = integrations.build_teams_payload("changed", engagement_name="acme", event="monitor")
    assert slack["blocks"][0]["type"] == "section"
    assert teams["@type"] == "MessageCard" and "acme" in teams["title"]
