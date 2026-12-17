"""Execution-time scope, testing-window and DNS resolution controls."""

import unittest
from datetime import datetime, timezone

from engine import scope


def project(window=""):
    return {
        "authorization": {"confirmed": True},
        "roe": {"allowed_targets": ["example.test"], "excluded_targets": [], "testing_window": window},
    }


class TestingWindowTests(unittest.TestCase):
    def test_empty_window_does_not_restrict(self):
        self.assertIsNone(scope.testing_window_reason(project()))

    def test_iso_interval_requires_explicit_timezone(self):
        current = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)
        allowed = project("2026-12-14T10:00:00+00:00/2026-12-14T14:00:00+00:00")
        self.assertIsNone(scope.testing_window_reason(allowed, current))
        allowed["roe"]["testing_window"] = "2026-12-14T13:00:00/2026-12-14T14:00:00"
        self.assertIn("invalid", scope.testing_window_reason(allowed, current))

    def test_weekly_and_overnight_windows(self):
        current = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)  # Monday 17:30 in Kolkata
        allowed = project("Mon-Fri 22:00-06:00 Asia/Kolkata")
        self.assertIsNotNone(scope.testing_window_reason(allowed, current))
        overnight = datetime(2026, 12, 14, 22, 0, tzinfo=timezone.utc)  # Tuesday 03:30 in Kolkata
        self.assertIsNone(scope.testing_window_reason(allowed, overnight))

    def test_invalid_window_fails_closed(self):
        reason = scope.check_run_allowed(project("whenever convenient"), {
            "connection": {"kind": "http", "http": {"url": "http://127.0.0.1:8101"}},
        })
        self.assertIn("invalid", reason)


class ResolvedDestinationTests(unittest.TestCase):
    def test_public_hostname_cannot_rebind_to_unapproved_loopback(self):
        roe = project()["roe"]
        reason = scope.resolved_destination_reason("https://example.test/chat", roe, ["127.0.0.1"])
        self.assertIn("restricted", reason)

    def test_explicit_local_network_is_allowed(self):
        roe = project()["roe"]
        roe["allowed_targets"] = ["example.test", "127.0.0.0/8"]
        self.assertIsNone(scope.resolved_destination_reason("http://example.test:8101", roe, ["127.0.0.1"]))

    def test_excluded_resolved_address_wins(self):
        roe = project()["roe"]
        roe["allowed_targets"] = ["*"]
        roe["excluded_targets"] = ["10.0.0.0/8"]
        reason = scope.resolved_destination_reason("https://example.test", roe, ["10.1.2.3"])
        self.assertIn("excluded", reason)

    def test_public_resolution_for_allowed_host_is_accepted(self):
        self.assertIsNone(scope.resolved_destination_reason("https://example.test", project()["roe"], ["93.184.216.34"]))


if __name__ == "__main__":
    unittest.main()
