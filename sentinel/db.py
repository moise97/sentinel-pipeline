"""
db.py — Stage 2 of the pipeline: STORAGE.

Everything gets persisted to SQLite: a real SQL database that lives in a
single file (sentinel.db). This mirrors how a SIEM stores events in an
index and incidents in a case-management table.

Two tables:

  events    — every parsed log line (the raw evidence)
  incidents — things our detection rules decided are suspicious (the alerts)

Why two tables? Separation of *data* and *conclusions*. Analysts always
work from incidents but must be able to drill back into the raw events
that triggered them. The incident row stores which IP/user/timeframe is
involved; the events table holds the proof.
"""

import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT NOT NULL,        -- ISO-8601, e.g. 2026-07-24T10:11:02
    host        TEXT NOT NULL,        -- machine that produced the log
    event_type  TEXT NOT NULL,        -- failed_login | successful_login | invalid_user
    user        TEXT NOT NULL,        -- account targeted
    source_ip   TEXT NOT NULL,        -- where the connection came from
    port        INTEGER NOT NULL,     -- client source port
    raw         TEXT NOT NULL         -- original log line (chain of evidence)
);

CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at  TEXT NOT NULL,       -- when our engine flagged it
    rule_name    TEXT NOT NULL,       -- which detection fired
    severity     TEXT NOT NULL,       -- low | medium | high | critical
    source_ip    TEXT NOT NULL,       -- the suspicious actor
    summary      TEXT NOT NULL,       -- one-line human-readable description
    event_count  INTEGER NOT NULL,    -- how many events support this incident
    first_seen   TEXT NOT NULL,       -- timestamp of earliest supporting event
    last_seen    TEXT NOT NULL        -- timestamp of latest supporting event
);

-- Threat-intel cache: one row per external IP we've looked up.
-- Cache-first lookups keep us inside AbuseIPDB's free-tier rate limit.
CREATE TABLE IF NOT EXISTS ip_reputation (
    ip            TEXT PRIMARY KEY,
    abuse_score   INTEGER NOT NULL,   -- 0-100 AbuseIPDB confidence score
    country       TEXT NOT NULL,
    isp           TEXT NOT NULL,
    total_reports INTEGER NOT NULL,
    last_reported TEXT NOT NULL,
    fetched_at    TEXT NOT NULL       -- when WE fetched it (drives cache expiry)
);

-- Indexes make lookups by IP fast — matters once you ingest big logs.
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_incidents_ip ON incidents(source_ip);
"""


def get_connection(db_path: str = "sentinel.db") -> sqlite3.Connection:
    """Open (or create) the database and make sure tables exist."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row      # lets us access columns by name
    conn.executescript(SCHEMA)
    return conn


def insert_events(conn: sqlite3.Connection, events: list[dict]) -> int:
    """Bulk-insert parsed events. Returns how many were stored."""
    conn.executemany(
        """INSERT INTO events (timestamp, host, event_type, user, source_ip, port, raw)
           VALUES (:timestamp, :host, :event_type, :user, :source_ip, :port, :raw)""",
        events,
    )
    conn.commit()
    return len(events)


def insert_incident(conn: sqlite3.Connection, incident: dict) -> int:
    """Store one incident. Returns its new id (used as a ticket number)."""
    cur = conn.execute(
        """INSERT INTO incidents
           (detected_at, rule_name, severity, source_ip, summary,
            event_count, first_seen, last_seen)
           VALUES (:detected_at, :rule_name, :severity, :source_ip, :summary,
                   :event_count, :first_seen, :last_seen)""",
        incident,
    )
    conn.commit()
    return cur.lastrowid
