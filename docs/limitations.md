# Limitations (living document)

## V0
- Auth uses a single JWT in HttpOnly cookie (no refresh token); login limiter/lockout is in-memory per process.
- Lab target containers are defined under the `lab` compose profile with fixed IPs.
- ZAP telemetry/add-on auto-update are not explicitly disabled beyond default image behavior; verify before production use (lab-only v1).
- No automated compose-level isolation test yet; isolation is enforced by compose network config (`lab` internal, no published ZAP port, API not on lab) and must be verified with the commands in README.

## V1
- The E1 property/fuzz test is deterministic and stdlib-based; no Hypothesis dependency was added.
- Network/broadcast rejection covers `.0`/`.255` markers; per-subnet network/broadcast hardening is future work.
- API tests use in-memory fakes (not real MongoDB through Compose).
- `docker compose build/up` and README isolation commands were not executed in this local verification pass.
- Local mypy cannot run on this Windows host because Application Control blocks the mypy DLL.

## V2/V3 (current)
- Scan jobs + Nmap quick/standard profiles + worker lease/heartbeat/cancel + parser/results storage are implemented.
- Scanner re-validates target/scope from its own config before tool run (check 3) and marks tampered/out-of-scope jobs as `scope_violation`.
- Parser keeps open/closed/filtered ports and host states; Nmap version is taken from XML when available (fallback `unknown`).
- Passive ZAP scans run in scanner (URL targets only). Active ZAP remains disabled by API gate.
- NVD/KEV enrichment and finding generation run in the API analyser loop after scanner marks a scan `scanned`; final state is `completed` (or `failed` on analysis error).
- CVE matching depends on Nmap service CPE/product/version evidence and NVD availability; missing CPE yields `unassessed_services` rather than guessed CVEs.
- Retest comparison and markdown/JSON report endpoints are implemented, plus a browser-printable report page (`/reports/{scan_id}`) with Print/Save PDF. There is no server-side PDF generator; PDFs depend on the browser print dialog.
- `NVD_API_KEY` is not configured in the lab by default; cached CPE lookups work, but newly seen CPEs without a key are reported as `nvd_status: skipped` rather than guessed.
- Version/CPE-derived CVE findings remain `suspected` until manual validation because distribution backports may fix a flaw without changing the version string.

## Verified Docker lab acceptance (2026-12-30)
- `eval/results/docker_acceptance.json`: 11/11 checks pass (API/system health, Nmap vs `lab/ground_truth.yaml` on all three IP targets, passive ZAP coverage on juice-web, live cancel, out-of-scope registration/scan denial, repeated analysis idempotence, KEV enrichment).
- `eval/results/isolation_checks.json`: scanner cannot reach `1.1.1.1:80`, API cannot reach `172.28.0.10:3000`, ZAP API restricted to `127.0.0.1|172.28.0.2|172.28.0.3`, backend/lab compose networks are internal.
- `eval/results/e2_discovery_accuracy.json`: Nmap open-port precision/recall/F1 = 1.0 (3/3 hosts); passive ZAP complete with 95 alerts.
- `eval/results/e3_finding_quality.json`: 16/16 report-quality checks across a CVE scan and a ZAP scan, 10 manual-review samples, finding state transition and history verified.
- `eval/results/e5_retest_correctness.json`: 7/7 retest scenarios plus live `/scans/{id}/compare` check.
- Local `python -m mypy` is still blocked on Windows by Application Control; Docker `api` container mypy passes (`Success: no issues found in 42 source files`).
