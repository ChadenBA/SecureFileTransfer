# SecureFileTransfer

Secure file upload/download platform with threat detection, integrity verification,
runtime intrusion detection and a full DevSecOps toolchain.

| Layer | What it does | Tech |
|---|---|---|
| App | Upload / download / verify / delete, metadata tracking, quarantine | FastAPI, Next.js, PostgreSQL (SQLite for dev/tests) |
| Threat detection | SHA-256 blocklist → YARA rules → ClamAV (clamd `INSTREAM`) on every upload | yara-python, ClamAV |
| Integrity | Browser computes SHA-256 before upload (server rejects a mismatch); stored files are re-hashed on every download and on `/verify` | Web Crypto, hashlib |
| Runtime security | Custom Falco rules: shells, recon tools, executing uploaded files, unexpected writes | Falco (modern eBPF) + Falcosidekick |
| Observability | Prometheus metrics + alert rules, JSON audit log → Vector → Loki, provisioned Grafana dashboard and alerts | Prometheus, Loki, Vector, Grafana |
| Delivery | Docker Compose, Ansible, Kubernetes (Kustomize) + Argo CD, GitHub Actions with SonarCloud, Snyk, Trivy | |

```
browser ──► frontend (Next.js :3000) ──/api──► backend (FastAPI :8000) ──► PostgreSQL
                                                   │  ├─ hash blocklist
                                                   │  ├─ YARA rules
                                                   │  └─ clamd :3310
                                                   ├─ /metrics ──► Prometheus ──┐
                                                   └─ JSON logs ─► Vector ─► Loki ┤──► Grafana :3001
                    Falco (eBPF) ─► Falcosidekick ─► Loki + /metrics ───────────┘
```

## Quick start (Docker Compose)

```bash
docker compose up -d --build                 # app, scanners, monitoring
docker compose --profile falco up -d         # + Falco (Linux host with BTF kernel, privileged)
```

| URL | |
|---|---|
| http://localhost:3000 | Web UI |
| http://localhost:8000/docs | API (OpenAPI) |
| http://localhost:3001 | Grafana (admin / admin) → *SecureFileTransfer - Security Overview* |
| http://localhost:9090 | Prometheus (Status → Rules / Alerts) |

ClamAV downloads its signatures on first start (can take a few minutes). Until then
`/ready` reports `"clamav": false` and uploads are accepted with `scan_status=error`
(set `SCAN_FAIL_CLOSED=true` to quarantine instead).

## Testing

```bash
# unit/API tests (21 tests, ~94% coverage)
cd backend && pip install -r requirements-dev.txt && ruff check . && pytest --cov=app

# end-to-end against the running compose stack (36 checks)
python3 scripts/smoke_test.py --falco
```

The smoke test exercises the whole chain through the frontend proxy: clean round-trip,
hash-mismatch rejection, at-rest tampering detection, EICAR (caught by all three
engines), zipped EICAR (ClamAV only), PHP webshell (YARA), path traversal, Prometheus
metrics and firing alerts, audit events in Loki, Grafana datasources/dashboard/alert
rules, and a Falco alert triggered by `docker compose exec backend sh`.

Try it by hand: upload the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/)
in the UI and watch it get quarantined, the Grafana panels move and the
*Malicious upload quarantined* alert fire.

## API

| Method | Path | |
|---|---|---|
| POST | `/upload` | multipart `file`, optional `expected_sha256` |
| GET | `/files`, `/files/{id}` | metadata incl. scan results |
| POST | `/files/{id}/verify` | re-hash the stored file |
| GET | `/download/{id}` | 403 if quarantined, 409 if tampered; `X-File-SHA256` header |
| DELETE | `/files/{id}` | |
| GET | `/health`, `/ready`, `/metrics` | |

Configuration (env): `DATABASE_URL`, `STORAGE_DIR`, `QUARANTINE_DIR`, `MAX_UPLOAD_MB`,
`YARA_RULES_DIR`, `BAD_HASHES_FILE`, `CLAMAV_ENABLED`, `CLAMAV_HOST`, `CLAMAV_PORT`,
`SCAN_FAIL_CLOSED`, `CORS_ORIGINS`. Add YARA rules in `backend/rules/yara/*.yar` and
hashes in `backend/rules/bad_hashes.txt`.

## Ansible

```bash
cd ansible
ansible-galaxy collection install -r requirements.yml
# edit inventory.ini, put secrets in group_vars/prod/vault.yml (ansible-vault)
ansible-playbook playbooks/provision.yml        # Docker + compose plugin, ufw, auto-updates
ansible-playbook playbooks/deploy_compose.yml   # sync repo, write .env, compose up, wait for /ready
```

## Kubernetes + Argo CD

`k8s/base` is a Kustomize base (namespace, PostgreSQL StatefulSet, ClamAV, backend with
PVC, frontend, Ingress, NetworkPolicies, restricted security contexts).

```bash
kubectl apply -k k8s/base                         # direct
kubectl apply -n argocd -f argocd/application.yaml  # GitOps: Argo CD syncs k8s/base from master

# Falco on the cluster
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm upgrade --install falco falcosecurity/falco -n falco --create-namespace \
  -f k8s/falco/values.yaml --set-file 'customRules.sft_rules\.yaml=falco/custom_rules.yaml'
```

The `secretGenerator` in `k8s/base/kustomization.yaml` holds a demo password: use
SealedSecrets / External Secrets for anything real.

## CI/CD (`.github/workflows/ci.yml`)

backend lint+tests → frontend typecheck+build+audit → IaC checks (compose, kubeconform,
promtool, vector, ansible, Trivy config) → SonarCloud + Snyk → build images, Trivy scan
(SARIF to GitHub Security, gate on fixable HIGH/CRITICAL), push to GHCR → bump image
tags in `k8s/base` so Argo CD rolls out.

Repository secrets: `SONAR_TOKEN` (also check `sonar-project.properties`), `SNYK_TOKEN`.
Without them those two jobs are skipped with a warning.

## Known limitations

- No authentication / per-user access control yet: anyone who can reach the UI can upload, download and delete.
- Grafana alerts are evaluated but go to the default (email) contact point, which has no SMTP configured; add a Slack/webhook contact point to receive them.
- ClamAV keeps a writable root filesystem in Kubernetes (freshclam fails otherwise); the exception is documented in `.trivyignore.yaml`.
