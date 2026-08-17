#!/usr/bin/env python3

"""Offline tests for consumer-fetch health.  Zero network, zero Telegram."""

import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_fetch_health as health  # noqa: E402


GITHUB = "raw.githubusercontent.com"
ARKADIYT = ("yeswehack", "intigriti", "bugcrowd", "federacy")
ALL_SOURCES = ARKADIYT + ("catalog",)
START = datetime(2026, 8, 17, 14, 0, 0, tzinfo=timezone.utc)


def code_of(module):
    """The module's code with comments and docstrings removed.

    Forbidden-substring assertions kept catching the prose that promised the
    property they were checking.  Test the code.
    """

    import ast
    source = Path(module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and isinstance(
                    body[0].value, ast.Constant) and isinstance(
                    body[0].value.value, str):
                docstrings.add(id(body[0]))
    kept = []
    for line in source.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        kept.append(line)
    text = "\n".join(kept)
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and id(node) in docstrings:
            value = node.value.value
            text = text.replace(value, "")
    return text


class Sender:
    """Stands in for Telegram.  Records, never sends."""

    def __init__(self):
        self.messages = []

    def __call__(self, text, *, env_file, transport=None):
        self.messages.append(text)


class FetchHealthFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-fetch-health.")
        self.parent = Path(self._temporary.name)
        self.evidence = self.parent / "evidence"
        self.state_root = self.parent / "state"
        (self.evidence / "v2" / "runs").mkdir(parents=True)
        self.state_root.mkdir(mode=0o700)
        self.env_file = self.parent / "telegram.env"
        self.env_file.write_text("TELEGRAM_TOKEN=x\nTG_PROGRAMS=-100\n")
        self.sender = Sender()
        self.tick = 0
        self.addCleanup(self._temporary.cleanup)

    def prime(self):
        """First invocation adopts the newest run silently."""

        self.write_run(self.run_id(-10))
        summary = self.check(minutes=-10)
        assert summary["primed"], summary
        assert not summary["alert_sent"], summary
        return summary

    def write_run(self, run_id, *, failed=(), origins=None, http_code=429,
                  reason="http_non_2xx", sources=ALL_SOURCES,
                  with_receipt=True):
        directory = self.evidence / "v2" / "runs" / run_id
        (directory / "sources").mkdir(parents=True)
        rows = []
        for partition in sources:
            broken = partition in failed
            origin = (origins or {}).get(partition, GITHUB)
            rows.append({
                "evidence": f"sources/{partition}/evidence.json",
                "partition": partition,
                "reason_code": reason if broken else "complete_candidate",
                "transport_status": ("SOURCE_UNAVAILABLE" if broken
                                     else health.TRANSPORT_FETCHED),
            })
            if with_receipt:
                receipt = directory / "sources" / partition
                receipt.mkdir(parents=True)
                (receipt / "evidence.json").write_text(json.dumps({
                    "endpoint": f"https://{origin}/arkadiyt/data/{partition}.json",
                    "http_code": http_code if broken else 200,
                    "partition": partition,
                }))
        (directory / "run.json").write_text(json.dumps({
            "run_id": run_id, "source_count": len(sources), "sources": rows,
        }))
        return run_id

    def run_id(self, minutes):
        return (START + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H-%M-%SZ")

    def check(self, *, minutes=None):
        self.tick += 1
        moment = START + timedelta(minutes=minutes if minutes is not None
                                   else self.tick * 10)
        return health.run_check(
            evidence_root=self.evidence, state_root=self.state_root,
            env_file=self.env_file, clock=lambda: moment, sender=self.sender)

    def state(self):
        return health.read_state(self.state_root)


class TransitionTests(FetchHealthFixture):
    def test_a_healthy_cycle_reports_healthy_and_says_nothing(self):
        self.prime()
        self.write_run(self.run_id(0))
        summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_HEALTHY)
        self.assertFalse(summary["alert_sent"])
        self.assertEqual(self.sender.messages, [])

    def test_one_failed_cycle_does_not_alert(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        self.write_run(self.run_id(10), failed=ALL_SOURCES)
        summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_FAILED)
        self.assertEqual(summary["consecutive_failed_cycles"], 1)
        self.assertFalse(summary["alert_sent"])

    def test_two_consecutive_failures_alert_exactly_once(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        self.write_run(self.run_id(10), failed=ALL_SOURCES)
        self.check()
        self.write_run(self.run_id(20), failed=ALL_SOURCES)
        summary = self.check()
        self.assertTrue(summary["alert_sent"])
        self.assertEqual(len(self.sender.messages), 1)
        self.assertIn("degraded", self.sender.messages[0])

    def test_a_continuing_outage_never_repeats_the_alert(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in range(10, 90, 10):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.assertEqual(len(self.sender.messages), 1)
        self.assertEqual(self.state()["consecutive_failed_cycles"], 8)

    def test_recovery_alerts_exactly_once(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20, 30):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.write_run(self.run_id(40))
        summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_RECOVERED)
        self.assertTrue(summary["alert_sent"])
        self.assertEqual(len(self.sender.messages), 2)
        self.assertIn("recovered", self.sender.messages[1])

    def test_a_second_healthy_cycle_settles_without_another_message(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20, 30):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.write_run(self.run_id(40))
        self.check()
        self.write_run(self.run_id(50))
        summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_HEALTHY)
        self.assertEqual(len(self.sender.messages), 2)

    def test_an_unannounced_blip_produces_no_recovery_message(self):
        """Telling somebody it recovered when they never heard it broke."""

        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        self.write_run(self.run_id(10), failed=ALL_SOURCES)
        self.check()
        self.write_run(self.run_id(20))
        summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_RECOVERED)
        self.assertFalse(summary["alert_sent"])
        self.assertEqual(self.sender.messages, [])

    def test_a_repeated_outage_after_recovery_alerts_again(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.write_run(self.run_id(30))
        self.check()
        for minute in (40, 50):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.assertEqual(len(self.sender.messages), 3)
        self.assertIn("degraded", self.sender.messages[2])


class ShapeTests(FetchHealthFixture):
    def test_all_sources_of_one_origin_failing_is_one_shared_outage(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            summary = self.check()
        self.assertEqual(summary["failure_shape"], health.SHAPE_SHARED_ORIGIN)
        self.assertEqual(len(self.sender.messages), 1)
        message = self.sender.messages[0]
        self.assertIn(GITHUB, message)
        self.assertIn("5/5", message)

    def test_one_source_failing_stays_representable_and_is_not_shared(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=("federacy",))
            summary = self.check()
        self.assertEqual(summary["failure_shape"], health.SHAPE_PARTIAL)
        self.assertEqual(summary["sources_affected"], 1)
        self.assertIn("1/5", self.sender.messages[0])
        self.assertIn("federacy", self.sender.messages[0])
        self.assertNotIn("shared origin", self.sender.messages[0])

    def test_a_partial_failure_across_two_origins_is_not_shared(self):
        origins = {"catalog": "other.example"}
        self.prime()
        self.write_run(self.run_id(0), origins=origins)
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=("catalog", "federacy"),
                           origins=origins)
            summary = self.check()
        self.assertEqual(summary["failure_shape"], health.SHAPE_PARTIAL)

    def test_per_source_health_is_tracked_independently(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        self.write_run(self.run_id(10), failed=("federacy",))
        self.check()
        sources = self.state()["sources"]
        self.assertEqual(sources["federacy"]["status"], health.FETCH_FAILED)
        self.assertEqual(sources["bugcrowd"]["status"], health.FETCH_HEALTHY)
        self.assertEqual(sources["federacy"]["consecutive_failures"], 1)

    def test_one_message_per_transition_never_one_per_source(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20, 30):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.assertEqual(len(self.sender.messages), 1)


class EvidenceTests(FetchHealthFixture):
    def test_the_monitor_makes_no_provider_request(self):
        """Test the imports, not the prose that promises it."""

        code = code_of(health)
        for forbidden in ("import urllib.request", "import socket",
                          "import http.client", "import requests",
                          "urlopen(", "subprocess"):
            self.assertNotIn(forbidden, code)
        self.assertIn("import urllib.parse", code)

    def test_http_class_and_reason_reach_the_message(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES,
                           http_code=429, reason="http_non_2xx")
            self.check()
        message = self.sender.messages[0]
        self.assertIn("http_non_2xx", message)
        self.assertIn("429", message)

    def test_a_5xx_is_recorded_as_its_own_code(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES,
                           http_code=504)
            self.check()
        self.assertIn("504", self.sender.messages[0])

    def test_a_missing_receipt_still_detects_the_outage(self):
        """A transport exception can leave no receipt; detection must survive."""

        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES,
                           with_receipt=False)
            summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_FAILED)
        self.assertTrue(summary["alert_sent"])

    def test_every_run_is_processed_exactly_once(self):
        self.prime()
        for minute in (0, 10, 20):
            self.write_run(self.run_id(minute))
        first = self.check()
        self.assertEqual(first["runs_processed"], 3)
        second = self.check()
        self.assertEqual(second["runs_processed"], 0)
        self.assertFalse(second["alert_sent"])

    def test_the_first_invocation_adopts_one_run_and_stays_silent(self):
        """Hundreds of historical runs are on disk; none of them are news."""

        for minute in range(-100, 10, 10):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
        summary = self.check(minutes=10)
        self.assertTrue(summary["primed"])
        self.assertEqual(summary["runs_processed"], 1)
        self.assertEqual(self.sender.messages, [])
        self.assertEqual(self.state()["consecutive_failed_cycles"], 1)

    def test_a_batch_emits_the_transitions_the_timer_would_have(self):
        """An outage that starts and ends between invocations is still news."""

        self.prime()
        for minute in (0, 10, 20, 30):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
        self.write_run(self.run_id(40))
        summary = self.check(minutes=50)
        self.assertEqual(summary["runs_processed"], 5)
        self.assertEqual(summary["alerts_sent"], 2)
        self.assertIn("degraded", self.sender.messages[0])
        self.assertIn("recovered", self.sender.messages[1])

    def test_a_batch_of_healthy_runs_says_nothing(self):
        self.prime()
        for minute in (0, 10, 20, 30):
            self.write_run(self.run_id(minute))
        summary = self.check(minutes=40)
        self.assertEqual(summary["runs_processed"], 4)
        self.assertEqual(summary["alerts_sent"], 0)

    def test_the_backlog_is_bounded(self):
        self.assertLessEqual(health.MAX_RUNS_PER_INVOCATION, 50)

    def test_a_malformed_run_manifest_fails_closed(self):
        directory = self.evidence / "v2" / "runs" / self.run_id(0)
        directory.mkdir(parents=True)
        (directory / "run.json").write_text("{not json")
        with self.assertRaises(health.FetchHealthError):
            self.check()

    def test_an_empty_source_list_is_refused(self):
        directory = self.evidence / "v2" / "runs" / self.run_id(0)
        directory.mkdir(parents=True)
        (directory / "run.json").write_text(json.dumps({"sources": []}))
        with self.assertRaises(health.FetchHealthError):
            self.check()


class IndependenceTests(FetchHealthFixture):
    """Publisher health and consumer fetch health are separate dimensions."""

    def test_publisher_healthy_with_consumer_failed_is_representable(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        # The publisher sentinel is a different module with its own state file.
        self.assertEqual(self.state()["aggregate_status"], health.FETCH_FAILED)
        self.assertNotEqual(health.STATE_FILE_NAME,
                            __import__("source_health").STATE_FILE_NAME)

    def test_publisher_stale_with_consumer_healthy_is_representable(self):
        self.prime()
        self.write_run(self.run_id(0))
        summary = self.check()
        self.assertEqual(summary["aggregate_status"], health.FETCH_HEALTHY)
        # Nothing in this record can express or contradict publisher freshness.
        for field in health.STATE_FIELDS:
            self.assertNotIn("heartbeat", field)
            self.assertNotIn("publisher", field)
            self.assertNotIn("commit", field)

    def test_the_two_monitors_never_share_a_state_file(self):
        import source_health
        self.assertNotEqual(health.STATE_FILE_NAME, source_health.STATE_FILE_NAME)

    def test_all_four_combinations_have_distinct_representations(self):
        import source_health
        consumer = set(health.FETCH_STATUSES)
        publisher = set(source_health.HEARTBEAT_STATUSES)
        self.assertFalse(consumer & publisher)
        self.assertGreaterEqual(len(consumer) * len(publisher), 4)


class SafetyTests(FetchHealthFixture):
    def test_the_monitor_touches_no_provider_or_accepted_state(self):
        code = code_of(health)
        for forbidden in ("provider-observations", "observation_store",
                          "bugcrowd-reconciliation", "intigriti-account-shadow",
                          "/var/lib"):
            self.assertNotIn(forbidden, code)

    def test_a_fetch_failure_never_concludes_anything_about_provider_data(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        message = self.sender.messages[0]
        self.assertIn("no removals inferred", message)
        for forbidden in ("removed", "disappeared", "deleted"):
            self.assertNotIn(forbidden + " ", message.lower())

    def test_messages_carry_no_secret_or_internal_path(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        for minute in (10, 20):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check()
        self.write_run(self.run_id(30))
        self.check()
        for message in self.sender.messages:
            for forbidden in ("TELEGRAM_TOKEN", "/var/lib", "/tmp/", "sha256",
                              "bot", str(self.state_root)):
                self.assertNotIn(forbidden, message)

    def test_the_state_file_is_owner_only(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check()
        path = self.state_root / health.STATE_FILE_NAME
        self.assertEqual(stat.S_IMODE(path.lstat().st_mode) & 0o077, 0)
        self.assertEqual(stat.S_IMODE(self.state_root.lstat().st_mode), 0o700)

    def test_a_relative_state_root_is_refused(self):
        with self.assertRaises(health.FetchHealthError):
            health.write_state(Path("relative"), health.initial_state())

    def test_a_corrupt_state_record_is_refused_not_ignored(self):
        (self.state_root / health.STATE_FILE_NAME).write_text('{"a":1}')
        with self.assertRaises(health.FetchHealthError):
            self.check()

    def test_the_confirmation_threshold_is_a_simple_constant(self):
        self.assertEqual(health.CONFIRM_AFTER_FAILED_CYCLES, 2)
        code = code_of(health).lower()
        for forbidden in ("backoff", "exponential", "retry(", "sleep("):
            self.assertNotIn(forbidden, code)

    def test_the_outage_window_is_reported_in_the_recovery_message(self):
        self.prime()
        self.write_run(self.run_id(0))
        self.check(minutes=0)
        for minute in (10, 20, 30):
            self.write_run(self.run_id(minute), failed=ALL_SOURCES)
            self.check(minutes=minute)
        self.write_run(self.run_id(130))
        self.check(minutes=130)
        recovery = self.sender.messages[1]
        self.assertIn("2h", recovery)
        self.assertIn("failed cycles: 3", recovery)


if __name__ == "__main__":
    unittest.main()
