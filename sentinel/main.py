"""
main.py — the ORCHESTRATOR and your command-line interface.

Wires the stages together:  parse -> store -> detect -> report.

Usage:
    python -m sentinel.main analyze sample_logs/auth.log
    python -m sentinel.main incidents            # list stored incidents
    python -m sentinel.main incidents --severity critical
"""

import argparse
import sys

from . import parser as log_parser
from . import db
from . import detect

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def cmd_analyze(args):
    """Full pipeline run on one log file."""
    print(f"[*] Ingesting {args.logfile} ...")
    events = log_parser.parse_file(args.logfile)
    print(f"[+] Parsed {len(events)} events")

    conn = db.get_connection(args.db)
    db.insert_events(conn, events)
    print(f"[+] Stored events in {args.db}")

    print("[*] Running detection rules ...")
    incidents = detect.run_all(events)

    if not incidents:
        print("[+] No incidents detected. All clear.")
        return

    incidents.sort(key=lambda i: SEV_ORDER[i["severity"]])
    print(f"[!] {len(incidents)} incident(s) detected:\n")
    for inc in incidents:
        ticket = db.insert_incident(conn, inc)
        print(f"  [{inc['severity'].upper():8}] Ticket #{ticket}  {inc['rule_name']}")
        print(f"            {inc['summary']}")
        print(f"            window: {inc['first_seen']} -> {inc['last_seen']}"
              f"  ({inc['event_count']} events)\n")


def cmd_incidents(args):
    """Read stored incidents back out of the database (case review)."""
    conn = db.get_connection(args.db)
    query = "SELECT * FROM incidents"
    params = []
    if args.severity:
        query += " WHERE severity = ?"
        params.append(args.severity)
    query += " ORDER BY id DESC"

    rows = conn.execute(query, params).fetchall()
    if not rows:
        print("No incidents on file.")
        return
    for r in rows:
        print(f"#{r['id']} [{r['severity'].upper()}] {r['rule_name']} — {r['source_ip']}")
        print(f"   {r['summary']}")


def build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentinel", description="Mini-SIEM log analysis pipeline")
    p.add_argument("--db", default="sentinel.db", help="path to SQLite database")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="ingest a log file and run detections")
    a.add_argument("logfile")
    a.set_defaults(func=cmd_analyze)

    i = sub.add_parser("incidents", help="list stored incidents")
    i.add_argument("--severity", choices=["low", "medium", "high", "critical"])
    i.set_defaults(func=cmd_incidents)
    return p


if __name__ == "__main__":
    args = build_cli().parse_args()
    args.func(args)
