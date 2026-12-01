"""Tests for DevOps observability metrics and container/Kubernetes manifest invariants."""

from __future__ import annotations

from pathlib import Path

import yaml

from noxentra import assets, engagement, evidence, findings, metrics

ROOT = Path(__file__).resolve().parent.parent


def test_prometheus_metrics_renders_engagement_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path / "engagements")
    e = engagement.create("acme-obs", targets=["example.com"])
    fs = [
        findings.Finding("vulnerability", "https://example.com", "XSS", "high", "nuclei", {}, "", "t"),
        findings.Finding("subdomain", "api.example.com", "api.example.com", "info", "subfinder", {}, "", "t"),
    ]
    findings.save_findings(e.findings_file, fs)
    node_list, edge_list = assets.build_assets_from_findings(e.targets, fs, timestamp="t")
    assets.save_assets(e.workspace / "assets.json", node_list, edge_list)
    evidence.record_evidence(e.workspace, tool="nuclei", execution_id="t", raw_output="raw")

    out = metrics.render_prometheus_metrics(e)
    assert 'noxentra_findings_total{engagement="acme-obs",severity="high"} 1' in out
    assert 'noxentra_findings_total{engagement="acme-obs",severity="info"} 1' in out
    assert 'noxentra_evidence_records_total{engagement="acme-obs"} 1' in out
    assert 'noxentra_runs_total{engagement="acme-obs"} 0' in out


def test_dockerfile_compose_and_k8s_manifest_invariants():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "HEALTHCHECK" in dockerfile
    assert "STOPSIGNAL SIGTERM" in dockerfile

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svc = compose["services"]["noxentra"]
    assert svc["init"] is True
    assert "no-new-privileges:true" in svc["security_opt"]

    k8s_docs = list(yaml.safe_load_all((ROOT / "infrastructure" / "kubernetes" / "cronjob.yaml").read_text(encoding="utf-8")))
    cron = next(d for d in k8s_docs if d["kind"] == "CronJob")
    assert cron["spec"]["concurrencyPolicy"] == "Forbid"
    c = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
    assert c["securityContext"]["allowPrivilegeEscalation"] is False
    assert ":latest" not in c["image"]


def test_cli_metrics_flag_outputs_prometheus_text(tmp_path, monkeypatch, capsys):
    import sys

    from noxentra import cli

    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path / "engagements")
    engagement.create("acme-cli-m", targets=["example.com"])
    monkeypatch.setattr(sys, "argv", ["noxentra", "--engagement", "acme-cli-m", "--metrics"])
    cli.main()
    out = capsys.readouterr().out
    assert 'noxentra_runs_total{engagement="acme-cli-m"} 0' in out
