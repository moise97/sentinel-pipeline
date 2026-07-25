# 🛡️ Sentinel Pipeline

> A mini-SIEM that ingests Linux authentication logs, detects attacks, enriches attacker IPs with live threat intelligence, and serves everything through a REST API and analyst dashboard.

**📺 [Watch the 3-minute walkthrough](https://www.youtube.com/) · 🌐 [Repo](https://github.com/moise97/sentinel-pipeline)**

[![CI](https://github.com/moise97/sentinel-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/moise97/sentinel-pipeline/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11+-blue)
![Tests](https://img.shields.io/badge/tests-21%20passing-brightgreen)

---

## The problem

A single Linux server produces thousands of authentication log lines a day. Somewhere in that noise there's usually an attacker — a brute-force script hammering `root`, a botnet spraying usernames, or worst of all, one whose password guess finally worked. A human can't read every line. Real security operations centers use SIEMs (Security Information and Event Management platforms — Splunk, Elastic, Chronicle) to do this at scale. Sentinel Pipeline is a small, honest version of that system, built end-to-end in Python to prove I understand how it works.

## The system

```
┌───────────┐   parse    ┌─────────────┐   detect    ┌─────────────┐
│ auth.log  │───────────▶│   events    │────────────▶│  incidents  │
│ (raw text)│            │  (SQLite)   │             │  (SQLite)   │
└───────────┘            └─────────────┘             └─────┬───────┘
                                                           │ enrich
                                                           ▼
                                                    ┌──────────────┐
                                                    │  AbuseIPDB   │
                                                    │  (cached)    │
                                                    └──────┬───────┘
                                                           │
              ┌────────────────────────────────────────────┼────────────┐
              ▼                                            ▼            ▼
     ┌──────────────────┐                       ┌──────────────┐  ┌───────────┐
     │ Markdown reports │                       │  FastAPI     │  │ Streamlit │
     │ (SOC tickets)    │                       │  service     │◀─│ dashboard │
     └──────────────────┘                       └──────────────┘  └───────────┘
```

## What it does

**Parses** raw syslog lines into structured events using regex with named capture groups. Every raw line is preserved — chain of evidence matters.

**Detects** three attack patterns, each mapped to MITRE ATT&CK:
- `ssh_brute_force` (T1110.001) — sliding-window failure counter
- `username_enumeration` (T1110.003) — distinct-user probing detector
- `success_after_failures` (T1078) — the "possible compromise" trigger

**Stores** events and incidents in separate SQLite tables. Analysts work *from* incidents but must drill back *into* events — separating conclusions from evidence is a deliberate design decision.

**Enriches** attacker IPs against AbuseIPDB, the community threat-intel database — abuse score, country, ISP, community report count. Private and reserved IPs are never sent to the API. Results cache in SQLite for 24h to respect free-tier rate limits. The API key is read from an environment variable, never committed.

**Reports** each incident as a Markdown SOC ticket: summary, threat intel, evidence table, chain-of-evidence raw logs, severity-mapped recommended actions.

**Serves** everything through a read-only FastAPI service with auto-generated Swagger documentation. Read-only by design: a bug in the API can never corrupt evidence.

**Visualizes** through a Streamlit dashboard that consumes the API — not the database — so the storage layer could be swapped without changing the UI.

**Practices** through drill mode: 8 mystery scenario logs the tool randomly deals for triage, with graded diagnosis and mentor-style debriefs. Two scenarios are designed to slip past current detection rules — documented as passing tests.

## Try it

```bash
# 1. Install
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. Analyze the sample log
python -m sentinel.main analyze sample_logs/auth.log

# 3. Enrich (get a free key at abuseipdb.com)
export ABUSEIPDB_API_KEY='your-key'
python -m sentinel.main enrich

# 4. Generate SOC reports
python -m sentinel.main report

# 5. Serve via API + Swagger docs
uvicorn sentinel.api:app --reload
# → http://127.0.0.1:8000/docs

# 6. Launch the analyst dashboard (new terminal, venv active)
streamlit run sentinel/dashboard.py

# 7. Practice with drill mode
python -m sentinel.main drill
```

Or, with Docker:

```bash
docker build -t sentinel-pipeline . && docker run -p 8000:8000 sentinel-pipeline
```

## Tech stack

| Layer | Choice | Why |
|-------|--------|-----|
| Language | Python 3.11+ | Stdlib for parsing, minimal deps for portability |
| Storage | SQLite | Zero-config, single-file, indexed queries |
| API | FastAPI + Uvicorn | Auto-generated Swagger docs, dependency injection |
| Dashboard | Streamlit + Plotly | Rapid interactive UI, pure Python |
| Threat intel | AbuseIPDB REST API | Real community reputation data |
| Tests | pytest + TestClient | 21 tests, isolated temp DBs, fake API fetcher |
| CI | GitHub Actions | Every push tested on Python 3.11 and 3.12 |
| Packaging | Docker (layer-cached) | One-command deploy anywhere |

## Design decisions to interview me on

- **Write path / read path isolation** — Ingestion is CLI-only; the API is read-only. A bug in `/incidents` can never corrupt evidence.
- **Cache-first enrichment** — Private-IP filtering → SQLite cache (24h) → env-var key check → API call → graceful degrade. Every rung has a reason.
- **Documented blind spots** — `test_slow_brute_force_evades_window` asserts the current rule does NOT fire on a slow attack. When I fix the rule, the test flips.
- **Two-table schema** — `events` is evidence, `incidents` is conclusions. The schema enforces the drill-down separation.
- **Dependency injection for tests** — The API takes its DB via `Depends(get_db)`; tests swap `DB_PATH` to a temp file. No test ever touches real data.

## Roadmap — the honest limits

Written up as issues, not hidden:

1. **Slow-brute-force detector** — count failures per IP per day, not per 10-min window
2. **Distributed-attack detector** — group by target user across all IPs, not by source IP
3. **Pagination and filters** on `/incidents` — currently returns everything
4. **API auth** — endpoints are open; add API-key middleware for public deploy
5. **Second threat-intel source** — VirusTotal or GreyNoise for cross-verification

## About

Built by [Michaud Moise](https://github.com/moise97) — CS student at WGU with an AI externship at Pfizer building RAG pipelines and a cybersecurity externship at Hydroficient. Part of a portfolio series building resume-grade projects that mirror real SOC and engineering workflows.
