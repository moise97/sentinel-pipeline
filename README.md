# Sentinel Pipeline — Mini-SIEM Log Analysis Platform

A security data pipeline that ingests raw Linux authentication logs, detects attack patterns, and stores structured incidents in a SQL database — mirroring the daily workflow of a Tier 1/2 SOC analyst.

**Phase 1 (current):** ingestion, detection engine, SQLite storage, CLI.
**Roadmap:** threat-intel enrichment (AbuseIPDB) → FastAPI service + tests + Docker → Streamlit dashboard + CI.

## Architecture

```
 auth.log ──> parser.py ──> events (SQLite) ──> detect.py ──> incidents (SQLite)
 (raw text)   (regex ETL)    [evidence]          (3 rules)      [alerts/tickets]
                                          └──────────> CLI report (main.py)
```

## Detection rules (MITRE ATT&CK mapped)

| Rule | Severity | Technique | Logic |
|------|----------|-----------|-------|
| `ssh_brute_force` | High | T1110.001 | ≥5 failed logins from one IP within 10 min |
| `username_enumeration` | Medium | T1110.003 | ≥4 distinct non-existent usernames probed by one IP |
| `success_after_failures` | Critical | T1078 | Successful login from an IP after ≥3 consecutive failures |

## Usage

```bash
# Analyze a log file (ingest + detect + report)
python -m sentinel.main analyze sample_logs/auth.log

# Review stored incidents
python -m sentinel.main incidents
python -m sentinel.main incidents --severity critical
```

## Investigating with SQL

Incidents point at raw evidence; drill down with SQL:

```sql
SELECT timestamp, event_type, user
FROM events
WHERE source_ip = '203.0.113.45'
ORDER BY timestamp;
```

## Project layout

```
sentinel/
  parser.py   # Stage 1: ingestion — regex ETL from raw syslog to structured events
  db.py       # Stage 2: storage — SQLite schema (events + incidents)
  detect.py   # Stage 3: detection — rule engine, one function per rule
  main.py     # Orchestrator + CLI
sample_logs/
  auth.log    # Simulated attack scenario (brute force, enumeration, compromise)
```

## Adding a new detection rule

1. Write a function in `detect.py` that takes `events` and returns incident dicts.
2. Register it in `ALL_RULES`.
3. Re-run `analyze`.
