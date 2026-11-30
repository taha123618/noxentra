"""Tests for Phase 1 Core Intelligence: DNS Security, OSI Mapping, and Asset Lifecycle."""

from __future__ import annotations

from noxentra import assets, dns_intel, osi
from noxentra.findings import Finding


def test_dns_security_and_snapshots(tmp_path):
    snap = dns_intel.DnsSnapshot(
        domain="example.org",
        captured_at="2026-11-28T00:00:00Z",
        records={
            "A": ["93.184.216.34"],
            "TXT": ["v=spf1 +all"],
            "CNAME": ["dead.cloudapp.net"],
        },
        dmarc=["v=DMARC1; p=none"],
    )
    findings = dns_intel.audit_dns_security(snap, resolver=lambda _h: [])
    names = [f.name for f in findings]
    assert any("Permissive SPF" in n for n in names)
    assert any("DMARC policy" in n for n in names)
    assert any("DNSSEC not enabled" in n for n in names)
    assert any("dangling CNAME" in n for n in names)

    p = tmp_path / "dns.example.org.json"
    dns_intel.save_dns_snapshot(p, snap)
    loaded = dns_intel.load_dns_snapshot(p)
    assert loaded is not None and loaded.domain == "example.org"

    newer = dns_intel.DnsSnapshot(
        domain="example.org",
        captured_at="2026-11-28T01:00:00Z",
        records={"A": ["93.184.216.34", "93.184.216.35"], "TXT": ["v=spf1 -all"]},
    )
    diff = dns_intel.diff_dns_snapshots(loaded, newer)
    assert diff["added"]["A"] == ["93.184.216.35"]
    assert "CNAME" in diff["removed"]


def test_osi_classification_coverage_and_tool_filter():
    m_dns = osi.classify_tags_osi(["dns", "subdomain-enum"], "dnsx")
    assert m_dns.primary == "L7"
    assert "DNS" in m_dns.protocols

    m_tls = osi.classify_tags_osi(["recon"], "tlsx TLS probe")
    assert m_tls.primary == "L6"

    fs = [
        Finding("service", "1.2.3.4", "443/tcp", "info", "nmap", {}, "", "t"),
        Finding("service", "example.com", "cert", "info", "tlsx", {}, "", "t"),
    ]
    cov = osi.osi_coverage(fs)
    assert cov["L1"]["status"] == "local_physical_only"
    assert cov["L4"]["status"] == "assessed"
    assert cov["L6"]["status"] == "assessed"
    assert cov["L2"]["status"] == "unassessed"

    class _DummyTool:
        def __init__(self, title, tags):
            self.TITLE = title
            self.TAGS = tags

    matched = osi.filter_tools_by_osi(
        [_DummyTool("dnsx", ["dns"]), _DummyTool("nmap", ["port-scan"])],
        layer="L4",
        protocol="TCP",
    )
    assert [t.TITLE for t in matched] == ["nmap"]


def test_dns_delegation_and_dkim_checks():
    empty = dns_intel.check_delegation("example.org", [])
    assert empty and empty[0].severity == "medium"

    lame = dns_intel.check_delegation(
        "example.org", ["ns1.example.org", "ns2.example.org"],
        addresses={"ns1.example.org": ["192.0.2.1"], "ns2.example.org": []},
    )
    assert [f.severity for f in lame] == ["medium"]
    assert "Lame delegation" in lame[0].name

    assert dns_intel.check_dkim("example.org", resolver=lambda _n: ["v=DKIM1; k=rsa; p=abc"]) == []
    missing = dns_intel.check_dkim("example.org", resolver=lambda _n: [])
    assert missing and missing[0].details["check"] == "dkim"


def test_asset_history_merge_preserves_lifecycle():
    ts = "2026-02-01T00:00:00Z"
    prev = [
        assets.Asset("subdomain", "a.example.com", sources=["subfinder"],
                     first_seen="2026-01-01T00:00:00Z", last_seen="2026-01-02T00:00:00Z"),
        assets.Asset("ip", "1.2.3.4", sources=["dnsx"], first_seen="2026-01-01T00:00:00Z"),
    ]
    curr = [
        assets.Asset("subdomain", "a.example.com", sources=["amass"]),
        assets.Asset("domain", "example.com", sources=["target"]),
    ]
    merged = {a.value: a for a in assets.merge_asset_history(prev, curr, timestamp=ts)}
    kept = merged["a.example.com"]
    assert kept.first_seen == "2026-01-01T00:00:00Z"
    assert kept.last_seen == ts
    assert kept.sources == ["amass", "subfinder"]
    assert kept.retired is False
    assert merged["1.2.3.4"].retired is True
    assert merged["1.2.3.4"].metadata["retired_at"] == ts
    assert merged["example.com"].first_seen == ts
    assert 0.6 <= merged["example.com"].confidence <= 0.95


def test_report_includes_osi_coverage(tmp_path, monkeypatch):
    from noxentra import engagement, report

    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path)
    e = engagement.create("osi", targets=["example.com"])
    text = report.render_report(e, findings=[
        Finding("service", "1.2.3.4", "443/tcp", "info", "nmap", {}, "", "T"),
    ])
    assert "## OSI Layer Coverage" in text
    assert "| L4 | assessed | 1 |" in text


def test_asset_lifecycle_diff_detects_changed_and_reappearing():
    prev = [
        assets.Asset("subdomain", "old.example.com", sources=["subfinder"], retired=True),
        assets.Asset("ip", "1.2.3.4", sources=["dnsx"], asn="AS100"),
    ]
    curr = [
        assets.Asset("subdomain", "old.example.com", sources=["subfinder"], retired=False),
        assets.Asset("ip", "1.2.3.4", sources=["dnsx"], asn="AS200"),
        assets.Asset("domain", "example.com", sources=["target"]),
    ]
    diff = assets.diff_assets_lifecycle(prev, curr)
    assert [a.value for a in diff["added"]] == ["example.com"]
    assert [a.value for a in diff["changed"]] == ["1.2.3.4"]
    assert [a.value for a in diff["reappearing"]] == ["old.example.com"]
