# Rules of Engagement (v1)

- Scope: only assets explicitly registered in VulnForge and authorised by the owner.
- v1 technical scope: IPv4 targets inside `172.28.0.0/24` Docker lab network only.
- No public IPs, hostnames, IPv6, exploitation, brute-forcing, credential attacks, payload generation, Nmap scripts, UDP scans, or user-supplied tool arguments.
- Active web scanning only for targets tagged `intentionally_vulnerable`, with explicit tester/admin confirmation.
- Every scan must have a recorded authorisation attestation and audit-log entries.
- Stop and report if scope validation fails or a target appears out of scope.
