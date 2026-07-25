"""
enrich.py — Stage 4 of the pipeline: THREAT INTELLIGENCE ENRICHMENT.

Takes the attacker IPs from our incidents and asks AbuseIPDB (a real
community threat-intel service): "has anyone else on the internet
reported this IP as malicious?" The answer transforms an alert from
"some IP failed logins" into "an IP with a 100% abuse score, reported
4,000 times, hosted in a known bulletproof-hosting ASN, failed logins."
Same event — very different urgency.

This is exactly what enrichment playbooks do in Splunk SOAR / Cortex
XSOAR at real SOCs. Three professional practices are baked in:

  1. SECRETS MANAGEMENT — the API key comes from an environment
     variable (ABUSEIPDB_API_KEY), never from the code. Hardcoded and
     committed API keys are the #1 junior security mistake on GitHub.

  2. PRIVATE IP FILTERING — internal addresses (10.x.x.x, 192.168.x.x,
     etc., defined in RFC 1918) never get sent to an external service.
     They'd return nothing useful, and leaking your internal address
     space to third parties is bad practice.

  3. CACHING — results are stored in the database and reused for 24h.
     The free tier allows 1,000 checks/day; a SIEM that re-queries the
     same IP on every run would burn that in an hour. Cache-first is
     how real enrichment pipelines respect rate limits.
"""

import ipaddress
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timedelta

API_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_HOURS = 24


def get_api_key() -> str | None:
    """Read the API key from the environment. Returns None if unset."""
    return os.environ.get("ABUSEIPDB_API_KEY")


def is_private_ip(ip: str) -> bool:
    """
    True for any address that should never be sent to an external intel
    service: RFC 1918 private ranges (10.x, 192.168.x, 172.16-31.x),
    loopback, link-local, and reserved/documentation ranges (RFC 5737).
    `is_global` is the strictest check: only publicly routable IPs pass.
    ipaddress is stdlib and knows all the reserved ranges — never
    reimplement this with string checks.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # unparseable -> treat as unsendable
    return not addr.is_global


def _http_get(url: str, headers: dict) -> dict:
    """
    Minimal stdlib HTTP GET returning parsed JSON.
    Kept as a separate function so tests can swap it out for a fake —
    a pattern called dependency injection (Phase 3's pytest will use it).
    """
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode())


def check_ip(ip: str, api_key: str, fetcher=_http_get) -> dict:
    """
    Query AbuseIPDB for one IP. Returns a normalized reputation dict.
    Raises on network/auth errors — caller decides how to degrade.
    """
    params = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    data = fetcher(
        f"{API_URL}?{params}",
        headers={"Key": api_key, "Accept": "application/json"},
    )["data"]
    return {
        "ip": ip,
        "abuse_score": data.get("abuseConfidenceScore", 0),
        "country": data.get("countryCode") or "??",
        "isp": data.get("isp") or "unknown",
        "total_reports": data.get("totalReports", 0),
        "last_reported": data.get("lastReportedAt") or "never",
        "fetched_at": datetime.now().isoformat(timespec="seconds"),
    }


def get_reputation(conn, ip: str, fetcher=_http_get) -> dict:
    """
    Cache-first reputation lookup:
      private IP        -> synthetic 'internal' record, no API call
      fresh cache hit   -> return stored record, no API call
      cache miss/stale  -> call AbuseIPDB, store, return
      no key / API down -> synthetic 'unavailable' record (degrade gracefully)
    """
    if is_private_ip(ip):
        return {"ip": ip, "abuse_score": 0, "country": "n/a",
                "isp": "private or reserved range", "total_reports": 0,
                "last_reported": "n/a", "fetched_at": "n/a",
                "status": "not_routable"}

    row = conn.execute(
        "SELECT * FROM ip_reputation WHERE ip = ?", (ip,)
    ).fetchone()
    if row:
        fetched = datetime.fromisoformat(row["fetched_at"])
        if datetime.now() - fetched < timedelta(hours=CACHE_HOURS):
            rep = dict(row)
            rep["status"] = "cached"
            return rep

    api_key = get_api_key()
    if not api_key:
        return {"ip": ip, "abuse_score": -1, "country": "??", "isp": "?",
                "total_reports": 0, "last_reported": "?", "fetched_at": "n/a",
                "status": "no_api_key"}

    try:
        rep = check_ip(ip, api_key, fetcher=fetcher)
    except Exception as exc:
        return {"ip": ip, "abuse_score": -1, "country": "??", "isp": "?",
                "total_reports": 0, "last_reported": "?", "fetched_at": "n/a",
                "status": f"error: {exc}"}

    conn.execute(
        """INSERT INTO ip_reputation
           (ip, abuse_score, country, isp, total_reports, last_reported, fetched_at)
           VALUES (:ip, :abuse_score, :country, :isp, :total_reports,
                   :last_reported, :fetched_at)
           ON CONFLICT(ip) DO UPDATE SET
               abuse_score=excluded.abuse_score, country=excluded.country,
               isp=excluded.isp, total_reports=excluded.total_reports,
               last_reported=excluded.last_reported, fetched_at=excluded.fetched_at""",
        rep,
    )
    conn.commit()
    rep["status"] = "live"
    return rep


def verdict(abuse_score: int) -> str:
    """Translate a 0-100 abuse confidence score into analyst language."""
    if abuse_score < 0:
        return "reputation unavailable"
    if abuse_score >= 75:
        return "KNOWN MALICIOUS — confirmed attacker infrastructure"
    if abuse_score >= 25:
        return "SUSPICIOUS — multiple community reports"
    if abuse_score > 0:
        return "low reports — possibly opportunistic scanner"
    return "no abuse reports on record"
