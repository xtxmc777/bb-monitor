#!/usr/bin/env python3

"""Offline tests for the upstream publication heartbeat sentinel (2A-2b.8a).

Zero network: the freshness oracle and the Telegram transport are both injected.
"""

import datetime
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import source_health as health  # noqa: E402


FAKE_TOKEN = "1234567890:FAKE-TOKEN-VALUE-FOR-TESTS-ONLY-AAAA"
FAKE_PROGRAMS_CHAT = "-1009999999999"
FAKE_ASSETS_CHAT = "-1001234567890"

NOW = datetime.datetime(2026, 8, 15, 18, 0, 0, tzinfo=datetime.timezone.utc)
SHA_A = "395d01e9e3de" + "0" * 28
SHA_B = "a58ccd65e861" + "1" * 28


def commit_body(sha, moment):
    return json.dumps(
        [
            {
                "sha": sha,
                "commit": {
                    "committer": {"date": health.format_timestamp(moment)},
                    "message": "Oversend Dingdong",
                },
            }
        ]
    ).encode("utf-8")


class Oracle:
    """One injected GET.  Records every call so cadence can be asserted."""

    def __init__(self, status=200, body=None, raises=None):
        self.status = status
        self.body = body
        self.raises = raises
        self.calls = []

    def __call__(self, url, *, timeout):
        self.calls.append({"url": url, "timeout": timeout})
        if self.raises is not None:
            raise self.raises
        return self.status, self.body


class Telegram:
    """One injected POST.  Never touches the network, records metadata only."""

    def __init__(self, ok=True, status=200, raises=None):
        self.ok = ok
        self.status = status
        self.raises = raises
        self.calls = []

    def __call__(self, url, payload, *, timeout):
        self.calls.append({"payload": payload, "timeout": timeout, "url": url})
        if self.raises is not None:
            raise self.raises
        return self.status, json.dumps({"ok": self.ok}).encode("utf-8")

    @property
    def messages(self):
        return [call["payload"]["text"] for call in self.calls]


class HealthFixture(unittest.TestCase):
    """Shared setup only.  Carries no tests, so counts stay honest."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state_root = self.root / "source-health"
        self.env_file = self.root / "telegram.env"
        self.env_file.write_text(
            f"{health.TOKEN_VARIABLE}={FAKE_TOKEN}\n"
            f"TG_ASSETS={FAKE_ASSETS_CHAT}\n"
            f"{health.DESTINATION_VARIABLE}={FAKE_PROGRAMS_CHAT}\n",
            encoding="utf-8",
        )
        os.chmod(self.env_file, 0o600)

    # ------------------------------------------------------------- helpers

    def check(self, *, age_seconds=None, now=NOW, sha=SHA_A, oracle=None,
              telegram=None, committed_at=None):
        if oracle is None:
            if committed_at is None:
                committed_at = now - datetime.timedelta(seconds=age_seconds)
            oracle = Oracle(body=commit_body(sha, committed_at))
        telegram = telegram if telegram is not None else Telegram()
        summary = health.run_check(
            state_root=self.state_root,
            env_file=self.env_file,
            oracle=oracle,
            transport=telegram,
            clock=lambda: now,
        )
        return summary, telegram, oracle


class SourceHealthTestCase(HealthFixture):
    # ------------------------------------------------- A / B / C thresholds

    def test_a_recent_commit_is_a_recent_heartbeat(self):
        summary, telegram, _ = self.check(age_seconds=30 * 60)
        self.assertEqual(summary["health_status"], health.HEARTBEAT_RECENT)
        self.assertEqual(telegram.messages, [])

    def test_b_just_under_the_threshold_is_still_recent(self):
        summary, _, _ = self.check(age_seconds=6 * 3600 - 60)
        self.assertEqual(summary["health_status"], health.HEARTBEAT_RECENT)

    def test_c_six_hours_without_publication_is_stale_suspected(self):
        summary, telegram, _ = self.check(age_seconds=6 * 3600)
        self.assertEqual(summary["health_status"], health.HEARTBEAT_STALE)
        self.assertTrue(summary["alert_sent"])
        self.assertEqual(len(telegram.messages), 1)

    def test_the_threshold_is_six_documented_intervals(self):
        self.assertEqual(health.EXPECTED_CADENCE_SECONDS, 3600)
        self.assertEqual(
            health.STALE_AFTER_SECONDS, 6 * health.EXPECTED_CADENCE_SECONDS
        )

    # --------------------------------------------------- D / I no duplicates

    def test_d_a_repeated_stale_check_does_not_alert_again(self):
        first, telegram_one, _ = self.check(age_seconds=7 * 3600)
        self.assertTrue(first["alert_sent"])
        later = NOW + datetime.timedelta(hours=1)
        second, telegram_two, _ = self.check(
            now=later, committed_at=NOW - datetime.timedelta(hours=7)
        )
        self.assertEqual(second["health_status"], health.HEARTBEAT_STALE)
        self.assertFalse(second["alert_sent"])
        self.assertEqual(len(telegram_one.messages), 1)
        self.assertEqual(telegram_two.messages, [])

    def test_i_a_restart_from_persisted_stale_state_does_not_realert(self):
        self.check(age_seconds=9 * 3600)
        persisted = health.read_state(self.state_root)
        self.assertEqual(
            persisted["last_alerted_status"], health.HEARTBEAT_STALE
        )
        # A fresh process reads exactly the same file and stays quiet.
        summary, telegram, _ = self.check(
            now=NOW + datetime.timedelta(minutes=61),
            committed_at=NOW - datetime.timedelta(hours=9),
        )
        self.assertFalse(summary["alert_sent"])
        self.assertEqual(telegram.messages, [])

    def test_starting_up_healthy_is_not_news(self):
        summary, telegram, _ = self.check(age_seconds=600)
        self.assertEqual(summary["health_status"], health.HEARTBEAT_RECENT)
        self.assertFalse(summary["alert_sent"])
        self.assertEqual(telegram.messages, [])
        self.assertIsNone(
            health.read_state(self.state_root)["last_alerted_status"]
        )

    # ------------------------------------------------------ E recovery

    def test_e_a_new_publication_recovers_with_exactly_one_alert(self):
        self.check(age_seconds=8 * 3600)
        later = NOW + datetime.timedelta(hours=2)
        summary, telegram, _ = self.check(
            now=later, sha=SHA_B, age_seconds=5 * 60
        )
        self.assertEqual(summary["health_status"], health.HEARTBEAT_RECENT)
        self.assertTrue(summary["alert_sent"])
        self.assertEqual(len(telegram.messages), 1)
        self.assertIn("RECOVERED", telegram.messages[0])
        again, quiet, _ = self.check(
            now=later + datetime.timedelta(hours=1), sha=SHA_B, age_seconds=600
        )
        self.assertFalse(again["alert_sent"])
        self.assertEqual(quiet.messages, [])

    # --------------------------------------------- F / G / H oracle failure

    def test_f_an_oracle_transport_failure_is_a_check_failure(self):
        oracle = Oracle(raises=TimeoutError("timed out"))
        summary, telegram, _ = self.check(oracle=oracle)
        self.assertEqual(
            summary["health_status"], health.HEARTBEAT_CHECK_FAILED
        )
        self.assertEqual(len(telegram.messages), 1)
        self.assertIn("CHECK FAILED", telegram.messages[0])

    def test_f_a_non_success_status_is_a_check_failure(self):
        summary, _, _ = self.check(oracle=Oracle(status=403, body=b"[]"))
        self.assertEqual(
            summary["health_status"], health.HEARTBEAT_CHECK_FAILED
        )

    def test_g_malformed_oracle_json_is_a_check_failure(self):
        for body in (b"{not json", b"{}", b"[]", b"[[]]", b'[{"sha": "x"}]'):
            with self.subTest(body=body):
                self.setUp()
                summary, _, _ = self.check(oracle=Oracle(body=body))
                self.assertEqual(
                    summary["health_status"], health.HEARTBEAT_CHECK_FAILED
                )

    def test_g_a_malformed_commit_identity_is_refused(self):
        body = json.dumps(
            [{"sha": "NOTAHASH", "commit": {"committer": {"date": "2026-08-15T00:00:00Z"}}}]
        ).encode("utf-8")
        summary, _, _ = self.check(oracle=Oracle(body=body))
        self.assertEqual(
            summary["health_status"], health.HEARTBEAT_CHECK_FAILED
        )

    def test_h_a_commit_stamped_in_the_future_is_never_recent(self):
        ahead = NOW + datetime.timedelta(hours=3)
        summary, _, _ = self.check(committed_at=ahead)
        self.assertEqual(
            summary["health_status"], health.HEARTBEAT_CHECK_FAILED
        )

    def test_h_tiny_clock_skew_is_tolerated(self):
        ahead = NOW + datetime.timedelta(seconds=60)
        summary, _, _ = self.check(committed_at=ahead)
        self.assertEqual(summary["health_status"], health.HEARTBEAT_RECENT)

    def test_h_a_malformed_timestamp_is_a_check_failure(self):
        for stamp in ("2026-8-12T12:34:40Z", "2026-08-12 12:34:40", "", "x" * 20):
            with self.subTest(stamp=stamp):
                self.setUp()
                body = json.dumps(
                    [{"sha": SHA_A, "commit": {"committer": {"date": stamp}}}]
                ).encode("utf-8")
                summary, _, _ = self.check(oracle=Oracle(body=body))
                self.assertEqual(
                    summary["health_status"], health.HEARTBEAT_CHECK_FAILED
                )

    def test_repeated_check_failures_do_not_spam(self):
        oracle = Oracle(raises=TimeoutError("timed out"))
        first, one, _ = self.check(oracle=oracle)
        self.assertTrue(first["alert_sent"])
        second, two, _ = self.check(
            oracle=Oracle(raises=TimeoutError("timed out")),
            now=NOW + datetime.timedelta(hours=1),
        )
        self.assertFalse(second["alert_sent"])
        self.assertEqual(two.messages, [])

    def test_an_oracle_outage_inside_a_stall_does_not_make_it_look_new(self):
        self.check(age_seconds=10 * 3600)
        self.check(
            oracle=Oracle(raises=TimeoutError("timed out")),
            now=NOW + datetime.timedelta(hours=1),
        )
        back, telegram, _ = self.check(
            now=NOW + datetime.timedelta(hours=2),
            committed_at=NOW - datetime.timedelta(hours=10),
        )
        self.assertEqual(back["health_status"], health.HEARTBEAT_STALE)
        self.assertFalse(back["alert_sent"])
        self.assertEqual(telegram.messages, [])

    def test_recovery_after_an_oracle_outage_still_alerts(self):
        self.check(age_seconds=10 * 3600)
        self.check(
            oracle=Oracle(raises=TimeoutError("timed out")),
            now=NOW + datetime.timedelta(hours=1),
        )
        summary, telegram, _ = self.check(
            now=NOW + datetime.timedelta(hours=2), sha=SHA_B, age_seconds=300
        )
        self.assertEqual(summary["health_status"], health.HEARTBEAT_RECENT)
        self.assertTrue(summary["alert_sent"])
        self.assertIn("RECOVERED", telegram.messages[0])

    def test_a_check_failure_carries_the_last_known_publication_forward(self):
        self.check(age_seconds=30 * 60)
        before = health.read_state(self.state_root)
        self.check(
            oracle=Oracle(raises=TimeoutError("x")),
            now=NOW + datetime.timedelta(hours=1),
        )
        after = health.read_state(self.state_root)
        self.assertEqual(
            after["latest_commit_sha"], before["latest_commit_sha"]
        )
        self.assertEqual(after["latest_commit_at"], before["latest_commit_at"])

    # ----------------------------------------------------- delivery failure

    def test_a_failed_send_is_retried_on_the_next_run(self):
        summary, _, _ = self.check(
            age_seconds=7 * 3600, telegram=Telegram(raises=OSError("refused"))
        )
        self.assertEqual(summary["health_status"], health.HEARTBEAT_STALE)
        self.assertFalse(summary["alert_sent"])
        self.assertIn("alert_failed_reason", summary)
        self.assertIsNone(
            health.read_state(self.state_root)["last_alerted_status"]
        )
        retry, telegram, _ = self.check(
            now=NOW + datetime.timedelta(hours=1),
            committed_at=NOW - datetime.timedelta(hours=7),
        )
        self.assertTrue(retry["alert_sent"])
        self.assertEqual(len(telegram.messages), 1)

    def test_a_telegram_refusal_never_leaks_the_url(self):
        summary, _, _ = self.check(
            age_seconds=7 * 3600, telegram=Telegram(ok=False)
        )
        self.assertNotIn(FAKE_TOKEN, summary["alert_failed_reason"])
        self.assertNotIn("api.telegram.org", summary["alert_failed_reason"])

    # ------------------------------------------------------------- message

    def test_the_message_reports_generator_health_not_provider_health(self):
        _, telegram, _ = self.check(age_seconds=76 * 3600)
        message = telegram.messages[0]
        self.assertIn("SOURCE HEALTH — STALE SUSPECTED", message)
        self.assertIn("arkadiyt/bounty-targets-data", message)
        self.assertIn("3d 4h", message)
        self.assertIn("A stale source is never a removal.", message)
        for family in health.MIRROR_FAMILIES:
            self.assertIn(family, message)
        # The one sentence that mentions an outage denies it; nothing else may
        # make an affirmative claim about any single provider.
        self.assertIn(
            "It does not mean any provider platform is down", message
        )
        for family in health.MIRROR_FAMILIES:
            self.assertNotIn(f"{family} is", message)
            self.assertNotIn(f"{family} failed", message)
            self.assertNotIn(f"{family}:", message)
        self.assertNotIn("API failed", message)
        self.assertNotIn("scraper", message.lower())

    def test_the_message_carries_no_paths_and_no_secrets(self):
        _, telegram, _ = self.check(age_seconds=7 * 3600)
        message = telegram.messages[0]
        self.assertNotIn("/var/lib", message)
        self.assertNotIn(str(self.state_root), message)
        self.assertNotIn(FAKE_TOKEN, message)
        self.assertNotIn(FAKE_PROGRAMS_CHAT, message)
        self.assertLessEqual(len(message), health.MAX_MESSAGE_CHARS)

    def test_the_sender_is_fixed_to_the_programs_channel(self):
        self.assertEqual(health.DESTINATION_VARIABLE, "TG_PROGRAMS")
        text = (ROOT / "source_health.py").read_text(encoding="utf-8")
        # No configuration path from this sender to the assets channel.
        self.assertEqual(text.count('"TG_ASSETS"'), 0)
        _, telegram, _ = self.check(age_seconds=7 * 3600)
        self.assertEqual(telegram.calls[0]["payload"]["chat_id"], FAKE_PROGRAMS_CHAT)

    def test_durations_are_bounded_and_never_negative(self):
        self.assertEqual(health.humanize_age(-5), "0m")
        self.assertEqual(health.humanize_age(45 * 60), "45m")
        self.assertEqual(health.humanize_age(7 * 3600 + 12 * 60), "7h 12m")
        self.assertEqual(health.humanize_age(6 * 3600), "6h")
        self.assertEqual(health.humanize_age(76 * 3600), "3d 4h")

    # --------------------------------------------------------------- state

    def test_the_state_record_is_private_atomic_and_exactly_schemad(self):
        self.check(age_seconds=7 * 3600)
        path = health.state_path(self.state_root)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(self.state_root.stat().st_mode), 0o700
        )
        record = json.loads(path.read_bytes())
        self.assertEqual(sorted(record), sorted(health.STATE_FIELDS))
        self.assertEqual(record["source_key"], health.SOURCE_KEY)
        self.assertEqual(record["latest_commit_sha"], SHA_A)
        # stale_since is derived from the publication, not from when we looked.
        self.assertEqual(record["stale_since"], "2026-08-15T17:00:00Z")
        self.assertEqual(
            [entry.name for entry in self.state_root.iterdir()],
            [health.STATE_FILE_NAME],
        )

    def test_the_state_record_carries_no_provider_data(self):
        self.check(age_seconds=7 * 3600)
        payload = health.state_path(self.state_root).read_text(encoding="utf-8")
        for forbidden in ("intigriti", "bugcrowd", "yeswehack", "federacy",
                          "program", "asset", "scope", "chat", "token"):
            self.assertNotIn(forbidden, payload.lower())

    def test_a_malformed_persisted_record_is_refused_not_ignored(self):
        health._secure_directory(self.state_root)
        health.state_path(self.state_root).write_text("{}", encoding="utf-8")
        with self.assertRaises(health.SourceHealthError):
            health.read_state(self.state_root)

    def test_a_record_of_another_identity_is_refused(self):
        self.check(age_seconds=600)
        path = health.state_path(self.state_root)
        record = json.loads(path.read_bytes())
        record["source_key"] = "github:someone-else/other-data"
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaises(health.SourceHealthError):
            health.read_state(self.state_root)

    def test_a_relative_state_root_is_refused(self):
        with self.assertRaises(health.SourceHealthError):
            health.write_state("relative/path", {})

    # -------------------------------------------------------------- oracle

    def test_the_oracle_endpoint_is_a_constant_with_no_input(self):
        _, _, oracle = self.check(age_seconds=600)
        self.assertEqual(len(oracle.calls), 1)
        self.assertEqual(oracle.calls[0]["url"], health.COMMITS_URL)
        self.assertTrue(health.COMMITS_URL.startswith("https://api.github.com/"))
        parser = health.build_parser()
        options = {action.dest for action in parser._actions}
        self.assertEqual(options, {"state_root", "env_file"})

    def test_the_default_oracle_refuses_a_foreign_host(self):
        with self.assertRaises(health.OracleError):
            health._default_oracle("https://example.com/commits", timeout=1)

    def test_one_check_makes_exactly_one_oracle_request(self):
        _, _, oracle = self.check(age_seconds=7 * 3600)
        self.assertEqual(len(oracle.calls), 1)

    def test_a_naive_clock_is_refused(self):
        with self.assertRaises(health.SourceHealthError):
            health.utc_now(lambda: datetime.datetime(2026, 8, 15, 18, 0, 0))


class SemanticIsolationTestCase(HealthFixture):
    """The sentinel is a warning device.  It cannot express a removal."""

    def observation_store(self):
        store = self.root / "provider-observations" / "v1"
        (store / "refs").mkdir(parents=True)
        (store / "objects").mkdir(parents=True)
        (store / "refs" / "root.json").write_text(
            json.dumps({"generation": 5, "accepted_program_count": 133}),
            encoding="utf-8",
        )
        (store / "objects" / "view.json").write_text("{}", encoding="utf-8")
        return store

    def fingerprint(self, root):
        rows = {}
        for path in sorted(root.rglob("*")):
            if path.is_file():
                rows[str(path.relative_to(root))] = (
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                    path.stat().st_mtime_ns,
                )
        return rows

    def test_a_stale_verdict_never_touches_provider_state(self):
        store = self.observation_store()
        before = self.fingerprint(store)
        summary, telegram, _ = self.check(age_seconds=76 * 3600)
        self.assertEqual(summary["health_status"], health.HEARTBEAT_STALE)
        self.assertEqual(len(telegram.messages), 1)
        self.assertEqual(self.fingerprint(store), before)

    def test_a_check_failure_never_touches_provider_state(self):
        store = self.observation_store()
        before = self.fingerprint(store)
        self.check(oracle=Oracle(raises=TimeoutError("x")))
        self.assertEqual(self.fingerprint(store), before)

    def test_the_module_cannot_reach_acceptance_or_delta_code(self):
        text = (ROOT / "source_health.py").read_text(encoding="utf-8")
        for forbidden in (
            "provider_observation_accept",
            "provider_observation_delta",
            "provider_observation_event",
            "provider_observation_store",
            "provider_shadow",
            "accept_receipt",
            "delta_between_roots",
            "build_events",
            "accepted_root",
        ):
            self.assertNotIn(forbidden, text)

    def test_the_module_exposes_no_removal_vocabulary(self):
        text = (ROOT / "source_health.py").read_text(encoding="utf-8")
        for forbidden in ("PROGRAM_REMOVED", "programs_removed",
                          "assets_removed", "empty_delta"):
            self.assertNotIn(forbidden, text)

    def test_the_closed_status_set_contains_no_absent_state(self):
        self.assertEqual(
            sorted(health.HEARTBEAT_STATUSES),
            sorted(
                [
                    health.HEARTBEAT_CHECK_FAILED,
                    health.HEARTBEAT_RECENT,
                    health.HEARTBEAT_STALE,
                ]
            ),
        )
        for status in health.HEARTBEAT_STATUSES:
            self.assertNotIn("ABSENT", status)
            self.assertNotIn("REMOV", status)


if __name__ == "__main__":
    unittest.main()
