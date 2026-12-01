"""SQA regression tests for security boundaries, URL validation, and error handling."""

from __future__ import annotations

import pytest

from noxentra import ai_recommend, api_assess, cicd, dfir, dns_intel, integrations


def test_integrations_rejects_non_http_schemes(monkeypatch):
    def _fail(*args, **kwargs):
        raise AssertionError("urlopen must not be called for non-HTTP(S) URLs")

    monkeypatch.setattr("urllib.request.urlopen", _fail)
    with pytest.raises(ValueError, match="Unsupported integration URL"):
        integrations._post_json("file:///etc/passwd", {}, {})
    with pytest.raises(ValueError, match="Unsupported integration URL"):
        integrations._post_json("javascript:alert(1)", {}, {})
    assert integrations.notify_webhook(
        "file:///etc/passwd",
        event="done",
        engagement_name="acme",
        summary="test",
    ) == 0


def test_ollama_url_rejects_non_http_schemes(monkeypatch):
    from noxentra import config

    monkeypatch.setattr(config, "ai_base_url", lambda: "file:///etc/passwd")
    assert ai_recommend._ollama_url() == "http://127.0.0.1:11434/api/generate"


def test_dns_query_rejects_dig_option_prefixes(monkeypatch):
    called = False

    def _fail(*args, **kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr(dns_intel.subprocess, "run", _fail)
    assert dns_intel.query_record("-f/etc/passwd", "A") == []
    assert dns_intel.query_record("+trace", "A") == []
    assert called is False


def test_dfir_create_case_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(dfir, "CASES_ROOT", tmp_path / "cases")
    with pytest.raises(ValueError, match="Invalid case name"):
        dfir.create_case("../escape")
    with pytest.raises(ValueError, match="Invalid case name"):
        dfir.create_case("sub/dir")


def test_api_assess_rejects_non_dict_spec(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('["not", "an", "object"]', encoding="utf-8")
    with pytest.raises(TypeError):
        api_assess.audit_api_spec(bad)


def test_cicd_gate_empty_and_baseline():
    res = cicd.evaluate_gate([])
    assert res.passed is True
    assert res.exit_code == 0


def test_export_engagement_rejects_path_traversal(tmp_path, monkeypatch):
    from noxentra import engagement, export

    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path / "engagements")
    e = engagement.create("acme-sec", targets=["example.com"])
    for bad in ("../escape.zip", "/tmp/abs.zip", "sub/nested.zip", ".."):
        with pytest.raises(ValueError, match="Invalid export filename"):
            export.export_engagement(e, filename=bad)


def test_core_install_url_rejects_non_http_scheme(monkeypatch):
    from noxentra.core import Noxentra

    class _Dummy(Noxentra):
        TITLE = "Dummy"
        INSTALL_URL = "file:///etc/passwd"
        INSTALL_SHA256 = "0" * 64

    called = False

    def _fail(*args, **kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr("urllib.request.urlopen", _fail)
    _Dummy(installable=False, runnable=False)._url_install()
    assert called is False
