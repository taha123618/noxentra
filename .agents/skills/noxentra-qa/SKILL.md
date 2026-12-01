---
name: noxentra-qa
description: Senior SQA standards, testing strategy, security invariants, and Definition of Done for Noxentra. Use when writing, reviewing, or debugging tests, fixtures, CI checks, or bug fixes in src/noxentra/ and tests/.
---

# Noxentra QA & Testing Skill

## 1. Architecture & Test Stack
- **Stack**: Python >=3.10, `uv`-managed (`pyproject.toml`), `ruff` for lint/hygiene/typing, `pytest` for unit/integration/TUI/conformance tests.
- **Single verification gate**: `./scripts/check.sh` (or `make check`) runs `ruff check .` then `pytest -q`. Always run it locally and in CI.

## 2. Testing Strategy by Layer
- **Unit & Domain Logic**: Test `findings.py`, `assets.py`, `policy.py`, `vuln_intel.py`, `dns_intel.py`, `osi.py`, `api_assess.py`, `cicd.py`, `compliance.py`, `correlate.py`, `workflow.py` deterministically with no live network calls.
- **Execution & Process Lifecycle**: Test `runner.py` (`run_streaming`) for stdout/stderr capture, timeout escalation (`SIGTERM` -> `SIGKILL`), and `stop_event` cancellation. Never run `shell=True` on user/tool-built `argv`.
- **CLI & Headless Orchestration**: Monkeypatch `engagement.ENGAGEMENTS_ROOT` (and `dfir.CASES_ROOT` / `monitor.MONITOR_ROOT`) to `tmp_path`, stub `shutil.which` and `subprocess.run`, and verify `findings.json`, `assets.json`, `evidence/manifest.json`, and exit codes.
- **TUI (`src/noxentra/tui/`)**: Use Textual's async `app.run_test()` pilot; stub `banner.update_check.latest_if_newer` to avoid async layout shifts. Guard Unix-only PTY or Win32-console tests with `@pytest.mark.skipif(sys.platform == "win32", ...)`.
- **Catalog & Conformance**: `tests/test_discover.py`, `tests/test_registry.py`, and `tests/test_cli.py::test_legacy_overlay_titles_match_real_tools` enforce taxonomy tags, `catalog_owners.py` currency, and overlay title exactness.

## 3. Security Testing Requirements
- **URL validation**: All outbound HTTP(S) callers (`integrations._post_json`, `ai_recommend._ollama_url`, `_http_url`) must reject `file://`, `javascript:`, or missing `netloc` via `urlutil.safe_urlsplit`.
- **Command & option injection**: Reject `sudo`/`doas`, shell `-c` wrappers, and metacharacters in `ai_goal._validate`; reject leading `-` / `+` in `dns_intel.query_record`.
- **Scope & path traversal**: Verify upfront + per-step `scope_out` filtering in `orchestrator.run_pipeline` and name validation (`engagement.validate_name`, `dfir._validate_case_name`).
- **Secrets**: Never commit real tokens; verify `compliance.redact_secrets` strips credentials before AI requests or exports.

## 4. Conventions & Pitfalls
- **Naming**: `tests/test_<module>.py` and `test_<behavior>_<condition>()`.
- **Fixtures**: Isolate filesystem state with `tmp_path` + `monkeypatch`; always pass `encoding="utf-8"` when reading/writing text in tests (Windows `cp1252` pitfall).
- **Pre-PR / Definition of Done**:
  1. Positive, negative, and boundary/error-path tests added for every fix or feature.
  2. If GitHub URLs in `src/noxentra/` changed, run `uv run python scripts/gen_catalog_owners.py`.
  3. `./scripts/check.sh` passes with zero `ruff` warnings and zero `pytest` failures.
