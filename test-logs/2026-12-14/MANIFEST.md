# AgentLensLinux Protocol v2 Verification Log Archive (2026-12-14)

Sanitized, gzip-compressed snapshot of `/var/log/agentlens` collected from the local
Ubuntu 22.04.5 / Linux `6.8.0-149-generic` verification host (driver protocol/ABI v2,
30 probes, 25 event types). Raw logs remain on the host under `/var/log/agentlens/`.

## Storage and sanitization

- All log files in this archive are gzip-compressed: `*.jsonl.gz`, `*.jsonl.N.gz`, `*.log.gz`.
- JSONL files remain one JSON object per line after decompression.
- Command-line credentials and tokens are redacted to `[REDACTED]` / `[REDACTED_TOKEN]`.
- Numeric telemetry fields (timestamps, sequence numbers, counters) are preserved unchanged.
- Logs may still contain host-specific paths, hostnames, IP addresses, and command lines.
  Review repository visibility before publishing.

## Archive statistics

- Source snapshot: `/var/log/agentlens` (326,328,830 bytes uncompressed source)
- Compressed files: 53 gzip files, 55,644,861 bytes (~53.1 MiB)
- Log lines validated: 1,553,533
- Invalid JSONL lines after redaction: 0
- Secret/token/private-key scan: 0 matches
- Largest compressed file: `events.jsonl.3.gz` (2.67 MiB)

## Contents

| Path | Description |
| --- | --- |
| `events.jsonl.gz`, `events.jsonl.N.gz`, `alerts.jsonl.gz`, `agentlensd.log.gz` | Point-in-time live-service snapshot and rotated backups present at copy time |
| `final-run-1-20261214/` | Main verification run plus rotated backups (`.1.gz`–`.9.gz`), including mount, module-load, Agent-context, ptrace, memfd, DNS, and telemetry-gap evidence |
| `ring-full-20261214/` | Ring-full test with `ring_kib=64`, separate critical/normal drop counters, and `telemetry.gap` records |
| `stress-20261214/` | High-throughput stress burst (55,881 events consumed, `dropped=0`) |
| `verification-live-20261214/` | Mount/module/credential checks, kernel fast-filter counters, and rule hot-reload verification |
| `controlled-1-20261214/`, `controlled-2-20261214/` | Controlled event coverage and rule-alert checks |
| `precheck-20261214/`, `precheck2-20261214/`, `volume-20261214/` | Intermediate volume, journald, and pre-check runs |
| `archive-v1-20261214/` | Archived earlier v1 protocol logs |

## Inspection examples

```bash
# Inspect active snapshot events
zcat test-logs/2026-12-14/events.jsonl.gz | head -n 5

# Inspect one records from the archived verification rotations
zcat test-logs/2026-12-14/final-run-1-20261214/events.jsonl.5.gz | head -n 5

# Count telemetry gaps
zgrep '"event_type":"telemetry.gap"'   test-logs/2026-12-14/final-run-1-20261214/*.gz   test-logs/2026-12-14/ring-full-20261214/*.gz | wc -l

# Find mount events
zgrep '"event_type":"file.mount"' test-logs/2026-12-14/final-run-1-20261214/*.gz | head

# Find Agent context events
zgrep '"agent_session_id":1001' test-logs/2026-12-14/final-run-1-20261214/*.gz | head
```
