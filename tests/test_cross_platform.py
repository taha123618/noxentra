"""Cross-platform guarantees: paths, encodings, and byte-stable writes.

These assertions pass on POSIX today and would fail on Windows if the code
regressed to platform-dependent behaviour (CRLF translation, backslash ZIP
members, POSIX-only path detection).
"""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from noxentra import api_assess, assets, cli, engagement, evidence, export, plugin_sdk
from noxentra import findings as findings_mod
from noxentra.findings import Finding
from noxentra.storage import write_text


def _isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path / "engagements")


def test_write_text_keeps_lf_newlines(tmp_path):
    path = tmp_path / "out.txt"
    write_text(path, "line1\nline2\n")
    # Must not become CRLF on Windows: evidence hashes the source string.
    assert path.read_bytes() == b"line1\nline2\n"


def test_evidence_roundtrip_verifies(tmp_path):
    record = evidence.record_evidence(
        tmp_path,
        tool="subfinder",
        execution_id="exec-1",
        raw_output="a.example.com\nb.example.com\n",
        target="example.com",
    )
    assert evidence.verify_evidence(tmp_path, record) is True
    assert record.size_bytes == len(b"a.example.com\nb.example.com\n")


def test_export_zip_members_always_use_forward_slashes(tmp_path, monkeypatch):
    _isolate(tmp_path, monkeypatch)
    e = engagement.create("zip", targets=["example.com"])
    findings_mod.save_findings(e.findings_file, [
        Finding("subdomain", "a.example.com", "a.example.com", "info", "subfinder", {}, "", "t")])
    nested = e.workspace / "evidence" / "nested" / "raw.txt"
    nested.parent.mkdir(parents=True, exist_ok=True)
    nested.write_text("payload\n", encoding="utf-8")

    bundle = export.export_engagement(e)
    with zipfile.ZipFile(bundle) as zf:
        names = zf.namelist()
    assert "evidence/nested/raw.txt" in names
    assert not any("\\" in name for name in names)
    assert export.verify_bundle(bundle) == (True, [])


@pytest.mark.parametrize(
    "name",
    ["../evil", "..\\evil", "a/b", "a\\b", ".", "..", "C:evil", "bad*name", "CON", "nul.txt"],
)
def test_plugin_rejects_non_portable_names(name):
    with pytest.raises(ValueError):
        plugin_sdk.validate_manifest({
            "name": name, "version": "1.0", "sdk_version": "1.0",
            "entry": "adapter.py", "binary": "python", "sha256": "0" * 64,
        })


def test_plugin_rejects_windows_separator_in_entry():
    with pytest.raises(ValueError):
        plugin_sdk.validate_manifest({
            "name": "demo", "version": "1.0", "sdk_version": "1.0",
            "entry": "..\\adapter.py", "binary": "python", "sha256": "0" * 64,
        })


@pytest.mark.parametrize("name", ["acme", "eng space", "eng-1", "a.b"])
def test_engagement_names_accept_portable_names(name):
    assert engagement._validate_name(name) == name


@pytest.mark.parametrize(
    "name",
    ["bad:name", "bad*name", "bad?name", 'bad"name', "bad<name", "bad>name", "bad|name",
     "trailing.", "trailing ", "CON", "com1", "nul.txt"],
)
def test_engagement_names_reject_non_portable_names(name):
    with pytest.raises(ValueError):
        engagement._validate_name(name)


def test_cli_rejects_non_portable_engagement_name(monkeypatch):
    monkeypatch.setattr(cli.sys, "argv", ["noxentra", "--engagement", "bad:name", "--report"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 2


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "a\\b", "con", "bad.", "bad ", "a:b"])
def test_dfir_case_names_reject_non_portable_names(tmp_path, monkeypatch, name):
    from noxentra import dfir

    monkeypatch.setattr(dfir, "CASES_ROOT", tmp_path / "cases")
    with pytest.raises(ValueError):
        dfir.create_case(name)
    assert dfir.load_case(name) is None


def test_dns_query_rejects_option_injection():
    from noxentra import dns_intel

    assert dns_intel.query_record("-x", "A") == []
    assert dns_intel.query_record("", "A") == []


def test_dns_snapshot_path_is_traversal_safe(tmp_path):
    from noxentra import dns_intel

    assert dns_intel.snapshot_path(tmp_path, "example.com").name == "dns.example.com.json"
    for domain in ["../../evil", "a/b\\c", "a:b", "con", "", ".."]:
        path = dns_intel.snapshot_path(tmp_path, domain)
        assert path.parent == tmp_path
        assert "/" not in path.name and "\\" not in path.name
        assert ":" not in path.name


def test_dfir_case_roundtrip_accepts_portable_name(tmp_path, monkeypatch):
    from noxentra import dfir

    monkeypatch.setattr(dfir, "CASES_ROOT", tmp_path / "cases")
    case = dfir.create_case("incident-1")
    assert case.name == "incident-1"
    assert dfir.load_case("incident-1") is not None


def test_assets_detects_windows_and_unc_paths():
    assert assets._looks_like_local_path("C:\\work\\repo")
    assert assets._looks_like_local_path("\\\\server\\share\\repo")
    assert assets._looks_like_local_path("/tmp/repo")
    assert assets._looks_like_local_path("relative/repo")
    assert not assets._looks_like_local_path("example.com")
    assert not assets._looks_like_local_path("sub.example.com")


def test_assets_recognizes_local_repo_path(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    nodes, _edges = assets.build_assets_from_findings([str(repo)], [])
    assert any(a.kind == "repo" and a.value == str(repo) for a in nodes)


def test_graphql_sdl_single_line_is_parsed():
    inventory = api_assess.parse_graphql_sdl(
        "type Query { users: [User] user(id: ID!): User } "
        "type Mutation { deleteUser(id: ID!): Boolean }"
    )
    assert inventory.queries == ["users", "user"]
    assert inventory.mutations == ["deleteUser"]


def test_graphql_sdl_multiline_and_extend_are_parsed():
    inventory = api_assess.parse_graphql_sdl(
        'type Query {\n  users: [User]\n  """docs""" user(id: ID!): User\n}\n'
        "extend type Mutation {\n  deleteUser(id: ID!): Boolean\n}\n"
    )
    assert inventory.queries == ["users", "user"]
    assert inventory.mutations == ["deleteUser"]


def test_grpc_proto_single_line_is_parsed():
    services = api_assess.parse_grpc_proto(
        "service Users { rpc GetUser (Req) returns (Resp); "
        "rpc Watch (Req) returns (stream Resp); }"
    )
    assert services[0].name == "Users"
    assert services[0].methods == ["GetUser", "Watch"]
    assert services[0].streaming == ["Watch"]


def test_api_spec_tolerates_utf8_bom(tmp_path):
    spec = tmp_path / "openapi.json"
    spec.write_bytes(b"\xef\xbb\xbf" + json.dumps({
        "openapi": "3.0.0", "info": {"title": "t", "version": "1"},
        "paths": {"/users": {"get": {}}},
    }).encode("utf-8"))
    endpoints, _findings = api_assess.audit_api_spec(spec)
    assert [ep.path for ep in endpoints] == ["/users"]


def test_targets_file_tolerates_utf8_bom(tmp_path):
    path = tmp_path / "targets.txt"
    path.write_bytes(b"\xef\xbb\xbfexample.com\napi.example.com\n")
    assert cli._load_list_arg(str(path)) == ["example.com", "api.example.com"]


def test_appsec_artifact_tolerates_utf8_bom(tmp_path):
    from noxentra import appsec

    path = tmp_path / "semgrep.json"
    payload = {"results": [{
        "check_id": "rule", "path": "app.py", "start": {"line": 3},
        "extra": {"severity": "ERROR", "message": "bad"},
    }]}
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(payload).encode("utf-8"))
    found, summary = appsec.analyze([path])
    assert [f.name for f in found] == ["bad"]
    assert summary["scanned"]["sast"] == 1


def test_config_tolerates_utf8_bom(tmp_path, monkeypatch):
    from noxentra import config

    cfg = tmp_path / "config.json"
    cfg.write_bytes(b"\xef\xbb\xbf" + json.dumps({"ai_model": "custom-model"}).encode("utf-8"))
    monkeypatch.setattr(config, "USER_CONFIG_FILE", cfg)
    assert config.load()["ai_model"] == "custom-model"


def test_set_ai_key_tolerates_utf8_bom(tmp_path, monkeypatch):
    from noxentra import config

    monkeypatch.setattr(config, "USER_CONFIG_FILE", tmp_path / "config.json")
    env_file = tmp_path / ".env"
    env_file.write_bytes(
        b"\xef\xbb\xbfNOXENTRA_AI_KEY=old\nNOXENTRA_GITHUB_TOKEN=x\n")
    monkeypatch.setenv("NOXENTRA_AI_KEY", "sentinel")

    ok, _msg = config.set_ai_key("new-key")
    assert ok
    text = env_file.read_text(encoding="utf-8")
    assert text.count("NOXENTRA_AI_KEY=") == 1
    assert "NOXENTRA_AI_KEY=new-key" in text
    assert "NOXENTRA_GITHUB_TOKEN=x" in text
    assert "\ufeff" not in text


def test_ensure_utf8_output_tolerates_plain_and_broken_streams(monkeypatch):
    calls: list[dict] = []

    class Reconfigurable(io.StringIO):
        def reconfigure(self, **kwargs):
            calls.append(kwargs)

    class Broken(io.StringIO):
        def reconfigure(self, **kwargs):
            raise OSError("cannot reconfigure")

    out, err = Reconfigurable(), Broken()
    monkeypatch.setattr(cli.sys, "stdout", out)
    monkeypatch.setattr(cli.sys, "stderr", err)
    cli._ensure_utf8_output()
    assert calls == [{"encoding": "utf-8", "errors": "replace"}]
