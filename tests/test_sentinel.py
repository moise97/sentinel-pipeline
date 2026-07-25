"""
test_sentinel.py — the test suite (run with: pytest -v)

Tests are the difference between "it worked when I tried it" and
"it works, provably, every time anyone changes anything." Each test
follows arrange-act-assert: set up inputs, run the code, check results.

Structure mirrors the pipeline:
  TestParser      — does raw text become correct structured events?
  TestDetection   — do rules fire when they should and stay quiet when not?
  TestEnrichment  — filtering, caching, graceful degradation (fake API)
  TestAPI         — do endpoints return correct JSON? (temp DB, no real data)
"""

import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sentinel import api, db, detect, enrich
from sentinel import parser as log_parser

FAILED = "Jul 24 10:11:02 web01 sshd[100]: Failed password for root from 45.155.204.13 port 40122 ssh2"
ACCEPTED = "Jul 24 10:12:00 web01 sshd[101]: Accepted password for mo from 10.0.0.5 port 50000 ssh2"
INVALID = "Jul 24 10:13:00 web01 sshd[102]: Invalid user oracle from 91.240.118.29 port 33001"
GARBAGE = "Jul 24 10:14:00 web01 CRON[999]: pam_unix(cron:session): session opened for user root"


def make_failed(ts: str, ip: str = "45.155.204.13", user: str = "root") -> dict:
    """Test helper: build a failed_login event without regex round-trips."""
    return {"timestamp": ts, "host": "web01", "event_type": "failed_login",
            "user": user, "source_ip": ip, "port": 40122, "raw": "x"}


class TestParser:
    def test_failed_login_parsed(self):
        e = log_parser.parse_line(FAILED)
        assert e["event_type"] == "failed_login"
        assert e["user"] == "root"
        assert e["source_ip"] == "45.155.204.13"
        assert e["timestamp"] == "2026-07-24T10:11:02"

    def test_accepted_login_parsed(self):
        e = log_parser.parse_line(ACCEPTED)
        assert e["event_type"] == "successful_login"
        assert e["user"] == "mo"

    def test_invalid_user_parsed(self):
        e = log_parser.parse_line(INVALID)
        assert e["event_type"] == "invalid_user"
        assert e["user"] == "oracle"

    def test_unrecognized_line_returns_none(self):
        assert log_parser.parse_line(GARBAGE) is None

    def test_raw_line_preserved(self):
        assert log_parser.parse_line(FAILED)["raw"] == FAILED


class TestDetection:
    def test_brute_force_fires_at_threshold(self):
        events = [make_failed(f"2026-07-24T10:11:{s:02d}") for s in range(0, 25, 5)]
        incidents = detect.detect_brute_force(events)
        assert len(incidents) == 1
        assert incidents[0]["severity"] == "high"

    def test_brute_force_quiet_below_threshold(self):
        events = [make_failed(f"2026-07-24T10:11:{s:02d}") for s in range(0, 20, 5)]
        assert detect.detect_brute_force(events) == []

    def test_slow_brute_force_evades_window(self):
        # Documents the KNOWN blind spot: 12 fails spread 30 min apart.
        events = [make_failed(f"2026-07-24T{8 + i // 2:02d}:{(i % 2) * 30:02d}:00")
                  for i in range(12)]
        assert detect.detect_brute_force(events) == []

    def test_success_after_failures_is_critical(self):
        events = [make_failed(f"2026-07-24T10:11:{s:02d}") for s in (0, 5, 10)]
        events.append({**make_failed("2026-07-24T10:11:15"),
                       "event_type": "successful_login"})
        incidents = detect.detect_success_after_failures(events)
        assert len(incidents) == 1
        assert incidents[0]["severity"] == "critical"

    def test_enumeration_counts_distinct_users(self):
        events = [{**make_failed(f"2026-07-24T10:11:{s:02d}", ip="91.240.118.29",
                                 user=f"svc{s}"), "event_type": "invalid_user"}
                  for s in range(4)]
        incidents = detect.detect_username_enumeration(events)
        assert len(incidents) == 1


class TestEnrichment:
    def test_private_ips_never_sent(self):
        for ip in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "203.0.113.45"):
            assert enrich.is_private_ip(ip) is True

    def test_public_ip_is_routable(self):
        assert enrich.is_private_ip("45.155.204.13") is False

    def test_cache_prevents_second_api_call(self, monkeypatch):
        conn = db.get_connection(":memory:")
        monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
        calls = []

        def fake(url, headers):
            calls.append(url)
            return {"data": {"abuseConfidenceScore": 90, "countryCode": "VN",
                             "isp": "x", "totalReports": 5,
                             "lastReportedAt": "2026-07-24"}}

        enrich.get_reputation(conn, "45.155.204.13", fetcher=fake)
        enrich.get_reputation(conn, "45.155.204.13", fetcher=fake)
        assert len(calls) == 1  # second lookup answered from cache

    def test_no_key_degrades_gracefully(self, monkeypatch):
        conn = db.get_connection(":memory:")
        monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
        rep = enrich.get_reputation(conn, "45.155.204.13")
        assert rep["status"] == "no_api_key"
        assert rep["abuse_score"] == -1


@pytest.fixture
def client(tmp_path, monkeypatch):
    """API test client wired to a throwaway database with known contents."""
    test_db = str(tmp_path / "test.db")
    monkeypatch.setattr(api, "DB_PATH", test_db)
    conn = db.get_connection(test_db)
    db.insert_events(conn, [
        make_failed("2026-07-24T10:11:00"),
        make_failed("2026-07-24T10:11:05"),
    ])
    db.insert_incident(conn, {
        "detected_at": "2026-07-24T12:00:00", "rule_name": "ssh_brute_force",
        "severity": "high", "source_ip": "45.155.204.13",
        "summary": "test incident", "event_count": 2,
        "first_seen": "2026-07-24T10:11:00", "last_seen": "2026-07-24T10:11:05",
    })
    conn.close()
    return TestClient(api.app)


class TestAPI:
    def test_health(self, client):
        assert client.get("/health").json()["status"] == "ok"

    def test_list_incidents(self, client):
        data = client.get("/incidents").json()
        assert data["count"] == 1
        assert data["incidents"][0]["rule_name"] == "ssh_brute_force"

    def test_severity_filter(self, client):
        assert client.get("/incidents?severity=critical").json()["count"] == 0
        assert client.get("/incidents?severity=high").json()["count"] == 1

    def test_incident_detail_includes_evidence(self, client):
        data = client.get("/incidents/1").json()
        assert data["incident"]["id"] == 1
        assert len(data["evidence"]) == 2

    def test_missing_incident_is_404(self, client):
        assert client.get("/incidents/999").status_code == 404

    def test_top_attackers(self, client):
        data = client.get("/top-attackers").json()
        assert data["top_attackers"][0]["source_ip"] == "45.155.204.13"
        assert data["top_attackers"][0]["failed_attempts"] == 2

    def test_stats(self, client):
        data = client.get("/stats").json()
        assert data["total_events"] == 2
        assert data["incidents_by_severity"] == {"high": 1}
