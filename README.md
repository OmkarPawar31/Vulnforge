# VulnForge Light

Authorised vulnerability-assessment tool for a Docker lab (v1). See `docs/`.

## Status
- V0: Compose stack (mongo, api, scanner, zap, frontend + lab profile), auth/RBAC/CSRF/audit log/bootstrap.
- V1: scope validator (IPv4/CIDR/URL, lab allowlist+deny-list), target registry with attestation, validate preview, E1 fixture/fuzz suite.
- V2: scan jobs API (create/list/get/cancel), worker claim+lease/heartbeat+expired-lease=`worker_lost`, scope re-validation before tool run, Nmap quick/standard profiles (fixed args, no shell), XML parsing (open/closed/filtered ports + host state), scan results/coverage/stats, Scans UI.
- V3: passive ZAP web scans for URL targets (scanner-executed), NVD CPE->CVE lookup with Mongo cache, CISA KEV enrichment, risk scoring, findings lifecycle (suspected/validated/resolved/false_positive), retest compare API/UI, markdown/JSON scan report.
- V4: active ZAP scan gate exists in API model but active execution is still not enabled; browser-printable report UI (`/reports/{scan_id}` with Print/Save PDF) plus markdown/JSON report endpoints; Docker lab acceptance and E1/E2/E3/E5 evaluations verified.

## Latest verification (2027-01-01, local Docker)
- Stack up/healthy (mongo/api/scanner/zap/frontend + lab targets). API health OK.
- Unit tests (docker, no-deps): `168 passed`.
- Lint: `ruff check` passed.
- Eval E1: `5 passed`. Live E2/E3/E5 against running API: E2 precision/recall/F1=1.0 (nmap+ZAP pass), E3 16/16 checks pass, E5 7/7 scenarios pass. Artifacts refreshed in `eval/results/`.

## Quick start

```bash
cp .env.example .env
# set JWT_SECRET to a random >=32-byte value
docker compose up --build -d
docker compose run --rm api python -m vulnforge.db.bootstrap
docker compose run --rm api python /app/scripts/seed_admin.py --username admin --password 'ChangeMeNow123!' --role admin
```

Open http://127.0.0.1:3000

## Verify (local)
- `python -m pytest -q`
- `python -m ruff check --config backend/pyproject.toml backend/vulnforge scripts tests`

## Verify V2/V3 (Docker lab, required for DoD)
```bash
docker compose --profile lab up --build -d
docker compose run --rm api python -m vulnforge.db.bootstrap
docker compose run --rm api python /app/scripts/seed_admin.py --username admin --password 'ChangeMeNow123!' --role admin
# register targets (UI or API): 172.28.0.10 (juice-shop), 172.28.0.11 (old-apache), 172.28.0.12 (nginx)
# create quick/standard scans and confirm they progress: queued -> running -> scanned -> completed
# confirm findings are created after completion (scan stats/findings page)
# run a second scan with parent_scan_id to compare (API /api/v1/scans/{id}/compare?baseline=... or UI Compare)
# fetch report: /api/v1/reports/scan/{scan_id}?format=md
# cancel a running scan and confirm job becomes cancelled / process terminated
# tamper a target to out-of-scope value in DB, then confirm next scan fails with scope_violation audit
```

## Isolation checks (document commands + outputs)
```bash
# scanner should not reach the internet (lab is internal) - expect failure/timeout
docker compose exec scanner python -c "import socket; s=socket.create_connection(('1.1.1.1',80),3)"

# ZAP API should not be published on host (only localhost:3000/8000 are published)
docker compose ps

# API should not reach lab addresses (API is not on lab network)
docker compose exec api python -c "import socket; socket.create_connection(('172.28.0.10',3000),2)"
```

## Notes
- Targets allowed in v1: IPv4/CIDR/URL inside `172.28.0.0/24` only (enforced at registration, scan create, and scanner).
- No public IPs, hostnames, IPv6, exploitation, brute force, or user-supplied tool args.
- Scanner performs scan execution; API performs NVD/KEV enrichment + analysis after scan reaches `scanned`.
- Real end-to-end verification against the Docker lab was executed; see `eval/results/` for `docker_acceptance.json`, `isolation_checks.json`, and `e1`/`e2`/`e3`/`e5` evaluations.
- PDF output is produced via the browser Print/Save PDF action on `/reports/{scan_id}`; there is no server-side PDF generator.
- Set `NVD_API_KEY` to enable live NVD lookups for CPEs absent from the local cache; CISA KEV catalog is bundled/loaded via `scripts/download_kev.py`.
