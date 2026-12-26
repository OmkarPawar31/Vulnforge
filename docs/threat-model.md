# Threat Model (STRIDE, v0)

| Threat | Example | Mitigation |
|---|---|---|
| Spoofing | Stolen session cookie | HttpOnly+SameSite Strict JWT cookie, short TTL, lockout/rate limit |
| Tampering | Tampered scan job/target in DB | Scanner re-validates target/scope from own config; audit scope violations |
| Repudiation | User denies action | Append-only audit_log for auth/target/scan/finding actions |
| Information disclosure | Raw banners/evidence leak secrets | Truncate/redact sensitive headers; minimal health response; no secrets in logs |
| Denial of service | Scan flood / runaway tool | Global scan lock, per-target active limit, timeouts/output caps (V2+) |
| Elevation of privilege | Viewer performs admin action | RBAC dependency on every route + route/role matrix tests |
| Tool misuse | Scanner used against third parties | Allowlist+deny-list+internal lab network+no user args+no Docker socket |
| Hostile target response | Malicious banner/XSS payload | defusedxml parsing, text-only rendering, control-char stripping, truncation |
