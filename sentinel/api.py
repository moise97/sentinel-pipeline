"""
api.py — Stage 6 of the pipeline: THE SERVICE LAYER.

Wraps the SQLite database in a REST API so *other programs* can consume
our security data — a dashboard (Phase 4), a Slack bot, another team's
tooling. This is the difference between a script and a service: scripts
serve one human at a keyboard; services serve anything that speaks HTTP.

Design decisions worth being able to defend in an interview:

  READ-ONLY BY DESIGN — this API only exposes GET endpoints. Ingestion
  and detection stay in the CLI. Separating the write path (pipeline)
  from the read path (API) means a bug in the API can never corrupt
  evidence. Real SIEMs work the same way.

  DEPENDENCY INJECTION FOR THE DB — get_db() is a FastAPI dependency
  that opens a connection per request. Tests override it to point at a
  temporary database, so the test suite never touches real data.

Run it:
    uvicorn sentinel.api:app --reload
Then open http://127.0.0.1:8000/docs for the auto-generated Swagger UI.
"""

import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Query

from . import db as db_mod
from . import enrich

DB_PATH = "sentinel.db"  # overridden in tests

app = FastAPI(
    title="Sentinel Pipeline API",
    description="Read-only API over the Sentinel mini-SIEM: incidents, "
                "events, attacker stats, and threat-intel reputation.",
    version="3.0",
)


def get_db():
    """
    FastAPI dependency: one DB connection per request, always closed.
    `yield` hands the connection to the endpoint; the finally block
    runs after the response is sent.
    """
    conn = db_mod.get_connection(DB_PATH)
    try:
        yield conn
    finally:
        conn.close()


@app.get("/health")
def health():
    """Liveness probe — monitoring systems poll this to confirm the service is up."""
    return {"status": "ok", "service": "sentinel-pipeline"}


@app.get("/incidents")
def list_incidents(
    severity: str | None = Query(None, pattern="^(low|medium|high|critical)$"),
    conn: sqlite3.Connection = Depends(get_db),
):
    """All incidents, newest first. Optional ?severity= filter."""
    query = "SELECT * FROM incidents"
    params: list = []
    if severity:
        query += " WHERE severity = ?"
        params.append(severity)
    query += " ORDER BY id DESC"
    rows = conn.execute(query, params).fetchall()
    return {"count": len(rows), "incidents": [dict(r) for r in rows]}


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: int, conn: sqlite3.Connection = Depends(get_db)):
    """One incident plus its full supporting evidence (the drill-down)."""
    inc = conn.execute(
        "SELECT * FROM incidents WHERE id = ?", (incident_id,)
    ).fetchone()
    if inc is None:
        raise HTTPException(status_code=404, detail="incident not found")
    evidence = conn.execute(
        """SELECT timestamp, event_type, user, source_ip, raw FROM events
           WHERE source_ip = ? AND timestamp BETWEEN ? AND ?
           ORDER BY timestamp""",
        (inc["source_ip"], inc["first_seen"], inc["last_seen"]),
    ).fetchall()
    return {"incident": dict(inc), "evidence": [dict(e) for e in evidence]}


@app.get("/top-attackers")
def top_attackers(
    limit: int = Query(10, ge=1, le=100),
    conn: sqlite3.Connection = Depends(get_db),
):
    """Source IPs ranked by failed-login volume — the analyst's hit list."""
    rows = conn.execute(
        """SELECT source_ip,
                  COUNT(*) AS failed_attempts,
                  COUNT(DISTINCT user) AS users_targeted,
                  MIN(timestamp) AS first_seen,
                  MAX(timestamp) AS last_seen
           FROM events
           WHERE event_type IN ('failed_login', 'invalid_user')
           GROUP BY source_ip
           ORDER BY failed_attempts DESC
           LIMIT ?""",
        (limit,),
    ).fetchall()
    return {"top_attackers": [dict(r) for r in rows]}


@app.get("/stats")
def stats(conn: sqlite3.Connection = Depends(get_db)):
    """Summary numbers — what a dashboard's header tiles would show."""
    events = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]
    incidents = conn.execute("SELECT COUNT(*) AS n FROM incidents").fetchone()["n"]
    by_sev = conn.execute(
        "SELECT severity, COUNT(*) AS n FROM incidents GROUP BY severity"
    ).fetchall()
    by_type = conn.execute(
        "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type"
    ).fetchall()
    return {
        "total_events": events,
        "total_incidents": incidents,
        "incidents_by_severity": {r["severity"]: r["n"] for r in by_sev},
        "events_by_type": {r["event_type"]: r["n"] for r in by_type},
    }


@app.get("/ip/{ip}/reputation")
def ip_reputation(ip: str, conn: sqlite3.Connection = Depends(get_db)):
    """Threat-intel lookup via the Phase 2 enrichment layer (cache-first)."""
    rep = enrich.get_reputation(conn, ip)
    rep["verdict"] = enrich.verdict(rep["abuse_score"])
    return rep
