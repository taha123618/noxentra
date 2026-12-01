# Noxentra Kubernetes Deployment

Noxentra is a CLI/headless security assessment runner (not a long-running HTTP API server), so it runs in Kubernetes as a scheduled `batch/v1` `CronJob` rather than a `Deployment` + `Ingress`.

## Apply

```bash
kubectl apply -f infrastructure/kubernetes/cronjob.yaml
```

## Notes
- Pin an immutable release tag (`ghcr.io/taha123618/noxentra:3.1.0`) rather than `:latest`.
- `concurrencyPolicy: Forbid` prevents overlapping scans against the same `PersistentVolumeClaim`.
- `activeDeadlineSeconds: 3600` bounds total job runtime; `terminationGracePeriodSeconds: 30` allows child tools to receive `SIGTERM`.
- Store optional API tokens (`NOXENTRA_AI_KEY`, `GITHUB_TOKEN`) in an external Secret referenced via `envFrom.secretRef` — never commit plaintext secrets.
