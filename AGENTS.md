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

## Project Skills (`.agents/skills/`)

- Adding or editing a tool in the catalog → `.agents/skills/noxentra-add-tool/SKILL.md`
- Editing Textual TUI screens, widgets, or `app.tcss` → `.agents/skills/noxentra-tui-dev/SKILL.md`
- Modifying AI modules (`ai_*.py`, `skill.py`) → `.agents/skills/noxentra-ai-feature/SKILL.md`
