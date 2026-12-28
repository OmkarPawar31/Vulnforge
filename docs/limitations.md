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
- Retest comparison and a minimal markdown/JSON report endpoint are implemented; no PDF export.
- No real-Mongo integration tests; worker/Nmap/ZAP execution is not exercised by full Docker-lab E2E in this environment. Docker lab DoD (discovery vs ground truth, live cancel kill, isolation commands, real ZAP/NVD behaviour) still needs execution evidence.
