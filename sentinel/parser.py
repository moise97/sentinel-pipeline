"""
parser.py — Stage 1 of the pipeline: INGESTION.

Takes a raw Linux auth.log file (unstructured text) and turns each line
into a structured event (a Python dict) that the rest of the system can
work with. This is classic ETL "Extract + Transform" — the same thing
Splunk or Elastic does when it ingests logs.

Log line anatomy (what we're parsing):

  Jul 24 10:11:02 webserver01 sshd[1400]: Failed password for root from 203.0.113.45 port 40122 ssh2
  |___________|  |_________| |________|   |______________________________________________________|
   timestamp        host      process              message (this part varies by event type)
"""

import re
from datetime import datetime

# ---------------------------------------------------------------------------
# Regex patterns. Each pattern matches one *type* of SSH event.
# (?P<name>...) is a "named capture group" — it grabs a piece of the line
# and labels it, so we can pull it out by name afterward.
# ---------------------------------------------------------------------------

# The common prefix every syslog line starts with: "Jul 24 10:11:02 webserver01 sshd[1400]: "
PREFIX = r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>[\d:]{8})\s(?P<host>\S+)\ssshd\[\d+\]:\s"

PATTERNS = {
    # "Failed password for root from 203.0.113.45 port 40122 ssh2"
    "failed_login": re.compile(
        PREFIX + r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
    ),
    # "Accepted password for mo from 10.0.0.5 port 52344 ssh2"
    "successful_login": re.compile(
        PREFIX + r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
    ),
    # "Invalid user oracle from 198.51.100.7 port 33001"  (username doesn't exist)
    "invalid_user": re.compile(
        PREFIX + r"Invalid user (?P<user>\S+) from (?P<ip>[\d.]+) port (?P<port>\d+)"
    ),
}

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_line(line: str, year: int = 2026) -> dict | None:
    """
    Try each pattern against one log line.
    Returns a structured event dict if a pattern matches, else None
    (lines we don't recognize are simply skipped — same as real SIEMs
    dropping unparsed events into a 'catch-all' bucket).
    """
    for event_type, pattern in PATTERNS.items():
        match = pattern.match(line)
        if match:
            g = match.groupdict()
            # syslog timestamps have no year, so we supply one.
            ts = datetime(
                year, MONTHS[g["month"]], int(g["day"]),
                *[int(x) for x in g["time"].split(":")]
            )
            return {
                "timestamp": ts.isoformat(),
                "host": g["host"],
                "event_type": event_type,
                "user": g["user"],
                "source_ip": g["ip"],
                "port": int(g["port"]),
                "raw": line.strip(),   # always keep the original line — analysts need evidence
            }
    return None


def parse_file(path: str) -> list[dict]:
    """Parse an entire log file into a list of structured events."""
    events = []
    with open(path, "r") as f:
        for line in f:
            event = parse_line(line)
            if event:
                events.append(event)
    return events
