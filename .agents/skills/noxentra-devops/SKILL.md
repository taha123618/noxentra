---
name: noxentra-devops
description: DevOps, Docker, Compose, Kubernetes CronJob, Prometheus metrics, CI/CD, and backup/recovery standards for Noxentra. Use when editing Dockerfile, docker-compose.yml, .dockerignore, infrastructure/, .github/workflows/, or metrics.py.
---

# Noxentra DevOps & Infrastructure Standards

## 1. Architecture & Scope
- Noxentra is a CLI/TUI/headless assessment runner (`~/.noxentra/`), not a multi-tier HTTP microservice. Do not add Postgres, Redis, Ingress, or HTTP HPA deployments unless an actual persistent API server is introduced.
- Batch automation uses GitHub Actions (`.github/workflows/noxentra-scan.yml`), GitLab CI (`templates/gitlab-ci.noxentra.yml`), Docker Compose (`docker-compose.yml`), or Kubernetes `batch/v1` `CronJob` (`infrastructure/kubernetes/cronjob.yaml`).

## 2. Container & Kubernetes Conventions
- `Dockerfile`: Keep `PYTHONUNBUFFERED=1`, `NOXENTRA_NO_UPDATE_CHECK=1`, `STOPSIGNAL SIGTERM`, and `HEALTHCHECK`. Never embed secrets or `.env` files in images.
- `docker-compose.yml`: Keep `init: true` (reaps child scanner processes) and `security_opt: ["no-new-privileges:true"]`.
- `infrastructure/kubernetes/cronjob.yaml`: Pin immutable release image tags (never `:latest` in production), keep `concurrencyPolicy: Forbid`, bounded `resources`, `activeDeadlineSeconds`, and `allowPrivilegeEscalation: false`.

## 3. Observability, CI/CD & Recovery
- Export Prometheus text metrics via `noxentra.metrics.render_prometheus_metrics(e)` without high-cardinality labels (use `engagement`, `severity`, `kind`).
- Keep `./scripts/check.sh` as the single local + CI gate (`checks.yml`).
- Back up engagements via `export.export_engagement(e)` and verify with `export.verify_export(zip_path)`.

## 4. Required Validation
1. Validate Python/CI changes with `./scripts/check.sh`.
2. Verify `tests/test_devops.py` passes for metrics, Compose, Dockerfile, and Kubernetes manifest invariants.
3. Never commit plaintext `.env` or production API keys.
