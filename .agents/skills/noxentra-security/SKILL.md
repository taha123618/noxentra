---
name: noxentra-security
description: Cybersecurity engineering standards, trust boundaries, secure coding checklist, and verification commands for Noxentra. Use when reviewing or modifying subprocess execution, URL/network calls, file I/O, AI prompts, plugins, or exports.
---

# Noxentra Cybersecurity Engineering Standards

## 1. Trust Boundaries & Attack Surface
- **Process execution**: List-form `subprocess` (`shell=False`) via `runner.py` (`SIGTERM` -> `0.3s` -> `SIGKILL`). Never pass `shell=True` with user or AI input; never use `curl | bash`.
- **Privilege escalation**: Use `os_detect.priv_argv()` (`doas`/`sudo` only when non-root on Linux); never hardcode `["sudo", ...]`.
- **AI & prompt injection**: Untrusted tool output is stripped of control chars (`skill.sanitize`), secret-redacted (`compliance.redact_secrets`), and wrapped in `<scan_data>` delimiters. `ai_goal._validate` rejects `sudo`/`doas`, shell `-c` wrappers, and metacharacters. Never auto-execute AI-generated commands.
- **Scope enforcement**: `orchestrator.run_pipeline` filters initial `e.targets` and between-step `forward` items against `e.scope_out` (`e.is_excluded`), and `policy.evaluate_execution` enforces risk-level profiles (`passive_recon`, `safe_active`, `full_authorized`, `lab_ctf`, `defensive_forensic`).

## 2. File, Path & Archive Safety
- Validate engagement and case names (`engagement.validate_name`, `dfir._validate_case_name`) and export filenames (`export.export_engagement`) with `Path.resolve().is_relative_to(...)` to block `../` traversal and Windows reserved names.
- Persist state (`engagement.json`, `findings.json`, `assets.json`, `evidence/manifest.json`) atomically via `storage.write_json` (`mkstemp` + `fsync` + `os.replace`).
- Verify evidence integrity via SHA-256 (`evidence.verify_evidence` and `export.py` `SHA256SUMS.txt`).

## 3. Network, URL & Secrets Hygiene
- Validate all outbound URLs with `urlutil.safe_urlsplit` and require `scheme in ("http", "https")` and non-empty `netloc` (`integrations._post_json`, `ai_recommend._ollama_url`, `ai_recommend._http_url`, `core._install_url_sha256`). Always set explicit `timeout` values.
- Store optional API keys solely in `~/.noxentra/.env` with mode `0o600` (`config.set_ai_key`). Never log or commit secrets.

## 4. Plugins & Supply Chain
- `plugin_sdk` requires manifest validation, SHA-256 verification of the entry script, explicit user approval (`approved=True`), and list-form binary execution with shell metacharacter rejection.
- Releases generate SLSA build provenance and CycloneDX SBOMs (`.github/workflows/release.yml`).

## 5. Pre-Commit / Pre-PR Security Checklist
1. No new `shell=True`, hardcoded `sudo`, unvalidated `urlopen`, or bare `Path` joins on user-supplied filenames.
2. Positive and negative security tests added in `tests/test_security_fixes.py` or `tests/test_sqa_regressions.py`.
3. Run `./scripts/check.sh` (`ruff` + `pytest` + catalog/taxonomy conformance) and verify zero failures.
