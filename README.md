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

## Drill mode — the practice arena

```bash
python -m sentinel.main drill
```

Deals a random mystery log from `scenarios/` (8 scenarios: clean days, fast/slow/distributed brute force, enumeration, false positives, active compromise, multi-actor days). Read the log, commit to a diagnosis, get graded with a full debrief: what actually happened, what the automated rules caught vs missed, and a mentor note. Two scenarios are deliberately invisible to the current rules — finding those blind spots is the point.

## Threat-intel enrichment (Phase 2)

```bash
export ABUSEIPDB_API_KEY='your-key'        # free at abuseipdb.com

python -m sentinel.main enrich             # enrich all incident IPs
python -m sentinel.main lookup 1.2.3.4     # check any single IP
python -m sentinel.main report             # write Markdown SOC tickets to reports/
```

Enrichment queries AbuseIPDB for each attacker IP's community abuse score, country, and ISP. Results are cached in SQLite for 24h to respect free-tier rate limits. Private and reserved IPs (RFC 1918 / RFC 5737) are never sent to the API. Without an API key, the pipeline degrades gracefully and marks reputation as unavailable.

Reports are full SOC-style tickets: summary, threat intel, evidence table, raw log chain-of-evidence, and severity-based recommended actions.

## API service (Phase 3)

```bash
pip install -r requirements.txt
uvicorn sentinel.api:app --reload
```

Then open http://127.0.0.1:8000/docs for interactive Swagger documentation.

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Liveness probe |
| `GET /incidents?severity=` | All incidents, optional severity filter |
| `GET /incidents/{id}` | One incident + full supporting evidence |
| `GET /top-attackers?limit=` | IPs ranked by failed-login volume |
| `GET /stats` | Summary counts for dashboards |
| `GET /ip/{ip}/reputation` | Cache-first AbuseIPDB lookup |

The API is read-only by design: ingestion and detection stay in the CLI, so the write path and read path are isolated.

## Tests

```bash
pytest -v
```

21 tests cover the parser, all three detection rules (including a test that documents the slow-brute-force blind spot), enrichment filtering/caching/degradation, and every API endpoint against a temporary database.

## Docker

```bash
docker build -t sentinel-pipeline .
docker run -p 8000:8000 sentinel-pipeline
```
