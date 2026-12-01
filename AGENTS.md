# Noxentra — Agent Guidelines

Noxentra (`src/noxentra/`) is a Python >=3.10 CLI/TUI security & reconnaissance framework (`uv`-managed, `pyproject.toml`).

## Commands

- **Run full gate** (ruff + pytest + catalog/taxonomy conformance): `./scripts/check.sh` (or `make check`)
- **Run tests**: `uv run --group dev pytest -q`
- **Run CLI / TUI**: `uv run noxentra` (TUI) or `uv run noxentra --classic` (REPL)
- **Regenerate catalog owners** (required after adding/editing GitHub URLs in `src/noxentra/`): `uv run python scripts/gen_catalog_owners.py`

## Architecture

- **Entry & UI**: `cli.py` (classic REPL + headless flags) and `tui/` (`NoxentraApp` Textual TUI, `app.tcss`, screens, widgets).
- **Catalog & Tools**: `toolbox.py` owns `all_tools`, `tool_definitions`, and `RECOMMENDATIONS`; YAML-first entries in `src/noxentra/catalog/*.yaml` loaded by `registry.py` (`CatalogTool`) merge with legacy Python classes in `src/noxentra/tools/*.py`. Tags must come from `TAXONOMY` in `src/noxentra/tags.py`.
- **AI Layer**: `ai_recommend.py`, `ai_command.py`, `ai_goal.py`, `ai_summary.py`, `ai_report.py`, governed by `skill.py` and `skill/OPERATOR.md`.
- **Headless Orchestrator**: `orchestrator.py`, `engagement.py`, `findings.py` (20 normalized parsers + `diff_findings`), `report.py` (Markdown, HTML, SARIF v2.1.0, prioritized risks, compliance coverage, remediation tracking, OSI coverage), and `pipelines/*.yaml` (`recon`, `full_recon`, `web_enum`, `dns_enum`, `web_deep`, `passive_urls`, `tls_recon`, `cloud_scan`, `container_scan`, `iac_scan`, `k8s_scan`, `secret_scan`, `sast_scan`).
- **Intelligence & AppSec**: `dns_intel.py` (records, DNSSEC, SPF/DMARC/DKIM, delegation, snapshots), `osi.py` (L1–L7 mapping), `assets.py` lifecycle/history, `capabilities.py`, `correlate.py`, `workflow.py` (dependency graphs + deterministic follow-ups), `appsec.py` (Semgrep/Trivy/OSV/Gitleaks/CycloneDX/CI ingestion), `api_assess.py` (OpenAPI/Postman/GraphQL/gRPC/JWT), `traffic.py` (PCAP/Zeek analysis, never sends traffic), and `compliance.py`.
- **Ecosystem**: `templates.py`, `plugin_sdk.py` (manifest SHA-256 + explicit approval), `monitor.py` (baselines/trends/schedules), `export.py` (redacted, checksummed ZIP bundles), and `integrations.py` (Jira, DefectDojo, Slack/Teams webhooks).

## Invariants

- **List-form `subprocess` for built commands** — never pass `shell=True` when argv is built from user/tool output; the sole exception is `core._run_shell`, which executes user-selected catalog shell one-liners (documented in-code). Never use `curl | bash` install commands.
- **No forced `sudo`**, no hardcoded home paths (use `constants.USER_CONFIG_DIR`), secrets only in `~/.noxentra/.env` (mode 600).
- **AI grounding**: untrusted tool output goes inside `<scan_data>` delimiters (`skill.py`), never auto-execute AI-generated commands, and always provide a deterministic offline fallback.
- **Catalog owners**: whenever a GitHub URL in `src/noxentra/` changes, run `uv run python scripts/gen_catalog_owners.py` so `tests/test_discover.py::test_generated_owners_file_is_current` stays green.
- **Plugin execution**: install/run only through `plugin_sdk` with explicit approval and a verified entry digest; plugin argv must be list-form and shell metacharacters are rejected.
- **Exports & notifications**: redact secrets with `compliance.redact_secrets` before findings leave the workspace; bundle raw evidence as sensitive and keep `SHA256SUMS.txt` intact.

## Mandatory Engineering Gates (Every Feature & Change)

Whenever adding a new feature, endpoint, CLI flag, tool, or infrastructure change, you **MUST** apply and verify all three engineering disciplines before finishing:

1. **Senior SQA Gate** (`.agents/skills/noxentra-qa/SKILL.md`):
   - Add positive, negative, and boundary/error-path tests in `tests/` using isolated `tmp_path` + `monkeypatch` and explicit `encoding="utf-8"`.
   - Verify CLI/TUI changes end-to-end (`noxentra` CLI flags or Textual `run_test()` pilot) and run `./scripts/check.sh`.
2. **Senior Cybersecurity Gate** (`.agents/skills/noxentra-security/SKILL.md`):
   - Enforce list-form `subprocess` (`shell=False`), `os_detect.priv_argv()`, `urlutil.safe_urlsplit` (`http`/`https` + `netloc`) on all outbound URLs, `Path.resolve().is_relative_to(...)` on user-supplied filenames/names, and `compliance.redact_secrets()` + `<scan_data>` isolation on AI/exports.
   - Add security regression tests for untrusted inputs, injection, and path traversal.
3. **Senior DevOps & Cloud Infrastructure Gate** (`.agents/skills/noxentra-devops/SKILL.md`):
   - Keep infrastructure right-sized to Noxentra's single-container CLI/batch architecture (`Dockerfile`, `docker-compose.yml`, `infrastructure/kubernetes/cronjob.yaml`, `.github/workflows/`).
   - Expose engagement metrics via `metrics.py` without high-cardinality labels, keep `docs/OPERATIONS.md` / `README.md` / `.agents/skills/*` in sync, and verify `./scripts/check.sh` passes before completion.

## Project Skills (`.agents/skills/`)

- Adding or editing a tool in the catalog → `.agents/skills/noxentra-add-tool/SKILL.md`
- Editing Textual TUI screens, widgets, or `app.tcss` → `.agents/skills/noxentra-tui-dev/SKILL.md`
- Modifying AI modules (`ai_*.py`, `skill.py`) → `.agents/skills/noxentra-ai-feature/SKILL.md`
- Writing, reviewing, or debugging tests and QA checks → `.agents/skills/noxentra-qa/SKILL.md`
- Security reviews, trust boundaries, and secure coding standards → `.agents/skills/noxentra-security/SKILL.md`
- Docker, Kubernetes CronJob, metrics, CI/CD, and operations → `.agents/skills/noxentra-devops/SKILL.md`
