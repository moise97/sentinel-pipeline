"""
detect.py — Stage 3 of the pipeline: DETECTION (the SOC brain).

Each function here is a *detection rule*: it scans the structured events
and decides whether a pattern of behavior is suspicious. This is exactly
what correlation rules do in Splunk (SPL searches) or Elastic (detection
rules) — we're just writing them in plain Python so you can see the logic.

Phase 1 ships three rules, each mapped to a real attacker technique
(MITRE ATT&CK IDs included — drop these in interviews):

  RULE 1  ssh_brute_force        T1110.001  Password guessing
  RULE 2  username_enumeration   T1110.003  Credential stuffing / user probing
  RULE 3  success_after_failures T1078      Valid accounts (likely compromise!)

Every rule returns a list of incident dicts shaped for db.insert_incident().
"""

from collections import defaultdict
from datetime import datetime

# Tunable thresholds — in a real SOC these live in a config and get tuned
# to reduce false positives. We keep them here, visible and honest.
BRUTE_FORCE_THRESHOLD = 5      # failed logins from one IP...
BRUTE_FORCE_WINDOW_MIN = 10    # ...within this many minutes
ENUM_THRESHOLD = 4             # distinct invalid usernames tried by one IP


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _group_by_ip(events: list[dict], event_type: str) -> dict[str, list[dict]]:
    """Helper: bucket events of one type by source IP."""
    buckets = defaultdict(list)
    for e in events:
        if e["event_type"] == event_type:
            buckets[e["source_ip"]].append(e)
    return buckets


# ---------------------------------------------------------------------------
# RULE 1 — SSH brute force
# Logic: if one IP produces >= 5 failed logins inside a 10-minute sliding
# window, that's not a user fat-fingering a password — it's a script.
# ---------------------------------------------------------------------------
def detect_brute_force(events: list[dict]) -> list[dict]:
    incidents = []
    for ip, fails in _group_by_ip(events, "failed_login").items():
        fails.sort(key=lambda e: e["timestamp"])
        times = [datetime.fromisoformat(e["timestamp"]) for e in fails]

        # Sliding window: for each failure, count failures in the next 10 min.
        for i in range(len(times)):
            in_window = [
                j for j in range(i, len(times))
                if (times[j] - times[i]).total_seconds() <= BRUTE_FORCE_WINDOW_MIN * 60
            ]
            if len(in_window) >= BRUTE_FORCE_THRESHOLD:
                window_events = [fails[j] for j in in_window]
                users = sorted({e["user"] for e in window_events})
                incidents.append({
                    "detected_at": _now(),
                    "rule_name": "ssh_brute_force",
                    "severity": "high",
                    "source_ip": ip,
                    "summary": (
                        f"{len(window_events)} failed SSH logins from {ip} in "
                        f"{BRUTE_FORCE_WINDOW_MIN} min targeting user(s): {', '.join(users)}"
                    ),
                    "event_count": len(window_events),
                    "first_seen": window_events[0]["timestamp"],
                    "last_seen": window_events[-1]["timestamp"],
                })
                break  # one incident per IP is enough — don't spam duplicates
    return incidents


# ---------------------------------------------------------------------------
# RULE 2 — Username enumeration
# Logic: an IP trying several usernames that don't even exist (oracle,
# postgres, jenkins...) is scanning for weak service accounts.
# ---------------------------------------------------------------------------
def detect_username_enumeration(events: list[dict]) -> list[dict]:
    incidents = []
    for ip, probes in _group_by_ip(events, "invalid_user").items():
        distinct_users = sorted({e["user"] for e in probes})
        if len(distinct_users) >= ENUM_THRESHOLD:
            probes.sort(key=lambda e: e["timestamp"])
            incidents.append({
                "detected_at": _now(),
                "rule_name": "username_enumeration",
                "severity": "medium",
                "source_ip": ip,
                "summary": (
                    f"{ip} probed {len(distinct_users)} non-existent accounts: "
                    f"{', '.join(distinct_users)}"
                ),
                "event_count": len(probes),
                "first_seen": probes[0]["timestamp"],
                "last_seen": probes[-1]["timestamp"],
            })
    return incidents


# ---------------------------------------------------------------------------
# RULE 3 — Successful login after repeated failures  (the scary one)
# Logic: an IP fails several times and then SUCCEEDS. The brute force
# may have worked. This is a potential account compromise -> critical.
# ---------------------------------------------------------------------------
def detect_success_after_failures(events: list[dict], min_failures: int = 3) -> list[dict]:
    incidents = []
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["source_ip"]].append(e)

    for ip, evts in by_ip.items():
        evts.sort(key=lambda e: e["timestamp"])
        fail_streak = 0
        for e in evts:
            if e["event_type"] == "failed_login":
                fail_streak += 1
            elif e["event_type"] == "successful_login":
                if fail_streak >= min_failures:
                    incidents.append({
                        "detected_at": _now(),
                        "rule_name": "success_after_failures",
                        "severity": "critical",
                        "source_ip": ip,
                        "summary": (
                            f"POSSIBLE COMPROMISE: {ip} succeeded logging in as "
                            f"'{e['user']}' after {fail_streak} consecutive failures"
                        ),
                        "event_count": fail_streak + 1,
                        "first_seen": evts[0]["timestamp"],
                        "last_seen": e["timestamp"],
                    })
                fail_streak = 0  # streak resets after any success
    return incidents


# Registry of all active rules. Adding a detection = write a function,
# add it here. (This is your daily-rep extension point.)
ALL_RULES = [
    detect_brute_force,
    detect_username_enumeration,
    detect_success_after_failures,
]


def run_all(events: list[dict]) -> list[dict]:
    """Run every registered rule and collect all incidents."""
    incidents = []
    for rule in ALL_RULES:
        incidents.extend(rule(events))
    return incidents
