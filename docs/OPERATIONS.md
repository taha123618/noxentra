# Noxentra Operations, Deployment & Recovery Runbook

## 1. Architecture Fit
Noxentra is a single-container CLI, Textual TUI, and headless security assessment runner (`~/.noxentra/` local workspace). It does **not** run a persistent HTTP API server, database, or Redis cluster; scheduled automation runs as batch jobs (`docker compose`, CI/CD, or Kubernetes `CronJob`).

## 2. Docker & Docker Compose
- **Build & run TUI**: `docker compose run --rm noxentra`
- **Headless scan**: `docker compose run --rm noxentra --engagement acme --targets example.com --profile safe_active --pipeline recon --report --format all`
- **Hardening**: `Dockerfile` sets `PYTHONUNBUFFERED=1`, `NOXENTRA_NO_UPDATE_CHECK=1`, `STOPSIGNAL SIGTERM`, and `HEALTHCHECK`; `docker-compose.yml` enables `init: true` for child-process reaping and `no-new-privileges:true`.

## 3. Kubernetes (Scheduled Batch Scans)
- Manifest: [infrastructure/kubernetes/cronjob.yaml](file:///Users/taha/projects/Noxentra/infrastructure/kubernetes/cronjob.yaml)
- Uses `batch/v1` `CronJob` with `concurrencyPolicy: Forbid`, `activeDeadlineSeconds: 3600`, `terminationGracePeriodSeconds: 30`, `PersistentVolumeClaim` (`5Gi`), `ConfigMap`, and `allowPrivilegeEscalation: false`.

## 4. Observability & Diagnostics
- **Environment health**: `noxentra doctor` checks Python, OS, `git`, `tmux`, `~/.noxentra/.env` (`0o600`), and core pipeline binaries.
- **Prometheus metrics**: `noxentra.metrics.render_prometheus_metrics(e)` exports `noxentra_findings_total`, `noxentra_assets_total`, `noxentra_evidence_records_total`, and `noxentra_runs_total` in Prometheus text exposition format.
- **Logs**: Engagement logs (`run.log`), goal logs (`~/.noxentra/goals/*/run.log`), and command logs redact secrets via `compliance.redact_secrets`.

## 5. Backup, Restore & Rollback
- **Backup**: `noxentra export` (`export.export_engagement(e)`) creates a checksummed ZIP under `workspace/exports/` containing `engagement.json`, redacted `findings.json`, reports, `assets.json`, `evidence/`, and `SHA256SUMS.txt`.
- **Integrity verification**: `export.verify_export(zip_path)` validates every member against `SHA256SUMS.txt`.
- **RPO / RTO**: For scheduled daily scans (`0 2 * * *`), RPO is 24h (or per-run if exported after each CI/CronJob run); RTO is <5 minutes by pulling a pinned immutable release tag (`ghcr.io/taha123618/noxentra:3.1.0`) and restoring `~/.noxentra/engagements/`.
- **Rollback**: Re-deploy the previous immutable container tag or `pipx install noxentra==<previous_version>`.
