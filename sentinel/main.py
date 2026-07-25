"""
main.py — the ORCHESTRATOR and your command-line interface.

Wires the stages together:  parse -> store -> detect -> report.

Usage:
    python -m sentinel.main analyze sample_logs/auth.log
    python -m sentinel.main incidents            # list stored incidents
    python -m sentinel.main incidents --severity critical
"""

import argparse
import json
import os
import random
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


VALID_LABELS = ["clean", "brute_force", "enumeration", "compromise"]


def cmd_drill(args):
    """
    DRILL MODE — the practice arena.

    Deals you a random mystery log. You investigate and commit to a
    diagnosis; the drill then grades you, explains the real story, and
    shows what the automated rules caught vs missed. Investigate first,
    answer second — no peeking at the scenario filenames.
    """
    scenario_dir = args.scenarios
    logs = sorted(f for f in os.listdir(scenario_dir) if f.endswith(".log"))
    with open(os.path.join(scenario_dir, "answers.json")) as f:
        answer_key = json.load(f)

    chosen = random.choice(logs)
    path = os.path.join(scenario_dir, chosen)

    print("=" * 62)
    print(" INCIDENT DRILL — you are the on-call analyst")
    print("=" * 62)
    print("A log has landed in your queue. Read it. Investigate.\n")

    with open(path) as f:
        print(f.read())

    print("-" * 62)
    print("Diagnosis options: " + ", ".join(VALID_LABELS))
    print("(comma-separate if more than one applies, e.g. 'brute_force,compromise')")
    answer = input("\nYour diagnosis> ").strip().lower()
    guessed = {a.strip() for a in answer.replace(";", ",").split(",") if a.strip()}
    if "none" in guessed or "nothing" in guessed:
        guessed = {"clean"}

    key = answer_key[chosen]
    truth = set(key["labels"])

    correct = guessed & truth
    missed = truth - guessed
    extra = guessed - truth

    print("\n" + "=" * 62)
    if not missed and not extra:
        print(" VERDICT: CORRECT — full marks.")
    elif correct:
        print(" VERDICT: PARTIAL CREDIT.")
    else:
        print(" VERDICT: MISS — read the debrief carefully.")
    print("=" * 62)
    if correct:
        print(f"  You caught:   {', '.join(sorted(correct))}")
    if missed:
        print(f"  You missed:   {', '.join(sorted(missed))}")
    if extra:
        print(f"  Overcalled:   {', '.join(sorted(extra))}")

    print("\n--- WHAT ACTUALLY HAPPENED " + "-" * 34)
    print(key["story"])

    print("\n--- WHAT THE AUTOMATED RULES SAW " + "-" * 28)
    events = log_parser.parse_file(path)
    incidents = detect.run_all(events)
    if incidents:
        for inc in sorted(incidents, key=lambda i: SEV_ORDER[i["severity"]]):
            print(f"  [{inc['severity'].upper()}] {inc['rule_name']}: {inc['summary']}")
    else:
        print("  (no rules fired)")

    print("\n--- MENTOR NOTE " + "-" * 45)
    print(key["rules_note"])
    print(f"\nScenario was: {chosen}  — re-run 'drill' for a new deal.")
    print("Bring your reasoning back to Claude to debrief how you got there.")


def cmd_enrich(args):
    """Enrich all stored incident IPs with AbuseIPDB reputation."""
    from . import enrich
    conn = db.get_connection(args.db)
    ips = [r["source_ip"] for r in conn.execute(
        "SELECT DISTINCT source_ip FROM incidents").fetchall()]
    if not ips:
        print("No incidents to enrich — run 'analyze' first.")
        return
    if not enrich.get_api_key():
        print("[!] ABUSEIPDB_API_KEY not set — reputation will show as unavailable.")
        print("    export ABUSEIPDB_API_KEY='your-key'   (get one free at abuseipdb.com)")
    for ip in ips:
        rep = enrich.get_reputation(conn, ip)
        score = rep["abuse_score"] if rep["abuse_score"] >= 0 else "n/a"
        print(f"  {ip:16} score={score:>4}  {rep['country']:8} "
              f"[{rep.get('status')}]  {enrich.verdict(rep['abuse_score'])}")


def cmd_report(args):
    """Generate Markdown incident reports (SOC tickets)."""
    from . import report as report_mod
    conn = db.get_connection(args.db)
    if args.id:
        ids = [args.id]
    else:
        ids = [r["id"] for r in conn.execute("SELECT id FROM incidents").fetchall()]
    if not ids:
        print("No incidents on file — run 'analyze' first.")
        return
    for iid in ids:
        path = report_mod.write_report(conn, iid)
        print(f"  [+] wrote {path}")


def cmd_lookup(args):
    """Check any single IP's reputation directly (live-fire test / daily use)."""
    from . import enrich
    conn = db.get_connection(args.db)
    rep = enrich.get_reputation(conn, args.ip)
    score = rep["abuse_score"] if rep["abuse_score"] >= 0 else "n/a"
    print(f"IP:              {rep['ip']}")
    print(f"Abuse score:     {score}/100 — {enrich.verdict(rep['abuse_score'])}")
    print(f"Country:         {rep['country']}")
    print(f"ISP:             {rep['isp']}")
    print(f"Reports (90d):   {rep['total_reports']}")
    print(f"Last reported:   {rep['last_reported']}")
    print(f"Source:          AbuseIPDB [{rep.get('status')}]")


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

    d = sub.add_parser("drill", help="practice arena: diagnose a random mystery log")
    d.add_argument("--scenarios", default="scenarios", help="path to scenario library")
    d.set_defaults(func=cmd_drill)

    e = sub.add_parser("enrich", help="look up incident IPs on AbuseIPDB")
    e.set_defaults(func=cmd_enrich)

    r = sub.add_parser("report", help="write Markdown incident reports to reports/")
    r.add_argument("--id", type=int, help="report a single incident id")
    r.set_defaults(func=cmd_report)

    lk = sub.add_parser("lookup", help="check one IP's reputation on AbuseIPDB")
    lk.add_argument("ip")
    lk.set_defaults(func=cmd_lookup)
    return p


if __name__ == "__main__":
    args = build_cli().parse_args()
    args.func(args)
