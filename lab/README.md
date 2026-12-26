# VulnForge Lab

Fixed-address Docker lab targets (profile `lab`, network `172.28.0.0/24`, internal):

- `172.28.0.10` juice-shop (`bkimminich/juice-shop:v17.1.1`)
- `172.28.0.11` old-apache (`httpd:2.4.49`)
- `172.28.0.12` nginx (`nginx:1.27-alpine`)

`ground_truth.yaml` is **expected** (pre-scan) documentation, not a measured result. Verify by running real scans and record any drift in `eval/`/docs.

Safety: scan only these lab IPs; never public targets. See `../docs/rules-of-engagement.md`.
