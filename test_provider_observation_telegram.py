#!/usr/bin/env python3

"""Offline tests for the accepted-delta Telegram transport (2A-2b.7n)."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error


ROOT = Path(__file__).resolve().parent
TOOLKIT_ROOT = Path(
    os.environ.get(
        "BB_TOOLKIT_ROOT",
        "/home/mich45/bb-toolkit",
    )
)
PI_ROOT = TOOLKIT_ROOT / "program-intelligence"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PI_ROOT) not in sys.path:
    sys.path.insert(0, str(PI_ROOT))

import provider_observation_event as event  # noqa: E402
import provider_observation_telegram as telegram  # noqa: E402
from test_provider_observation_event import (  # noqa: E402
    asset,
    build_delta,
    program_row,
)


FAKE_TOKEN = "1234567890:FAKE-TOKEN-VALUE-FOR-TESTS-ONLY-AAAA"
FAKE_CHAT = "-1001234567890"
FAKE_PROGRAMS_CHAT = "-1009999999999"


class Recorder:
    """A transport that records calls instead of reaching the network."""

    def __init__(self, status=200, body=None, raises=None):
        self.status = status
        self.body = body if body is not None else json.dumps({"ok": True}).encode()
        self.raises = raises
        self.calls = []

    def __call__(self, url, payload, *, timeout):
        self.calls.append({"url": url, "payload": payload, "timeout": timeout})
        if self.raises is not None:
            raise self.raises
        return self.status, self.body


class TelegramTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-telegram.")
        self.env_file = Path(self.temporary.name) / "telegram.env"
        self.write_env(
            {
                "TELEGRAM_TOKEN": FAKE_TOKEN,
                "TG_ASSETS": FAKE_CHAT,
                "TG_PROGRAMS": FAKE_PROGRAMS_CHAT,
            }
        )

    def tearDown(self):
        self.temporary.cleanup()

    def write_env(self, values):
        self.env_file.write_text(
            "".join(f"{name}={value}\n" for name, value in values.items()),
            encoding="utf-8",
        )
        self.env_file.chmod(0o600)

    def one_event(self, **kwargs):
        events = event.build_events(
            build_delta(changed=[program_row("acme", **kwargs)])
        )
        self.assertEqual(len(events), 1)
        return events[0]


class DestinationTests(TelegramTestCase):
    def test_a_the_assets_channel_is_the_exact_destination(self):
        recorder = Recorder()
        telegram.send_event(
            self.one_event(added=[asset(1)]),
            env_file=self.env_file,
            transport=recorder,
        )
        self.assertEqual(len(recorder.calls), 1)
        self.assertEqual(recorder.calls[0]["payload"]["chat_id"], FAKE_CHAT)
        self.assertNotEqual(
            recorder.calls[0]["payload"]["chat_id"], FAKE_PROGRAMS_CHAT
        )
        self.assertEqual(telegram.DESTINATION_VARIABLE, "TG_ASSETS")

    def test_the_programs_channel_can_never_be_selected(self):
        """There is no configuration path from this sender to TG_PROGRAMS."""

        text = (ROOT / "provider_observation_telegram.py").read_text()
        self.assertEqual(text.count('"TG_PROGRAMS"'), 0)
        self.write_env({"TELEGRAM_TOKEN": FAKE_TOKEN, "TG_PROGRAMS": FAKE_PROGRAMS_CHAT})
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("x", env_file=self.env_file, transport=Recorder())

    def test_b_the_send_message_endpoint_is_built_correctly(self):
        recorder = Recorder()
        telegram.send_message("hello", env_file=self.env_file, transport=recorder)
        url = recorder.calls[0]["url"]
        self.assertTrue(url.startswith("https://api.telegram.org/bot"))
        self.assertTrue(url.endswith("/sendMessage"))
        self.assertNotIn("sendDocument", url)

    def test_the_transport_refuses_a_foreign_endpoint(self):
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram._default_transport(
                "https://evil.example/botX/sendMessage", {}, timeout=1
            )


class SecretSafetyTests(TelegramTestCase):
    def _assert_clean(self, blob):
        for secret in (FAKE_TOKEN, FAKE_CHAT, FAKE_PROGRAMS_CHAT):
            self.assertNotIn(secret, blob)
        self.assertNotIn("api.telegram.org/bot", blob)

    def test_c_the_acknowledgement_carries_no_secret(self):
        recorder = Recorder()
        result = telegram.send_message(
            "hello", env_file=self.env_file, transport=recorder
        )
        self._assert_clean(json.dumps(result, sort_keys=True))
        self.assertEqual(result["destination_variable"], "TG_ASSETS")

    def test_c_no_failure_message_leaks_the_token_or_the_url(self):
        cases = (
            Recorder(status=403),
            Recorder(raises=urllib.error.HTTPError(
                f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage",
                401, "Unauthorized", None, None,
            )),
            Recorder(raises=RuntimeError(
                f"boom https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
            )),
            Recorder(body=b"not json"),
            Recorder(body=json.dumps({"ok": False}).encode()),
        )
        for recorder in cases:
            with self.subTest(case=type(recorder.raises).__name__):
                with self.assertRaises(telegram.ObservationTelegramError) as caught:
                    telegram.send_message(
                        "hello", env_file=self.env_file, transport=recorder
                    )
                self._assert_clean(str(caught.exception))
                self._assert_clean(repr(caught.exception))

    def test_c_the_cli_failure_path_prints_no_secret(self):
        message = Path(self.temporary.name) / "message.txt"
        message.write_text("hello", encoding="utf-8")
        missing = Path(self.temporary.name) / "absent.env"
        import io
        import contextlib

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = telegram.main(
                ["--env-file", str(missing), "--message-file", str(message)]
            )
        self.assertEqual(code, 3)
        self._assert_clean(stderr.getvalue())

    def test_the_module_never_writes_the_configuration_anywhere(self):
        text = (ROOT / "provider_observation_telegram.py").read_text()
        for forbidden in ("print(token", "print(destination", "logging"):
            self.assertNotIn(forbidden, text)


class FailClosedTests(TelegramTestCase):
    def test_d_a_missing_token_fails_closed(self):
        self.write_env({"TG_ASSETS": FAKE_CHAT})
        recorder = Recorder()
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("hello", env_file=self.env_file, transport=recorder)
        self.assertEqual(recorder.calls, [])

    def test_d_an_empty_token_fails_closed(self):
        self.write_env({"TELEGRAM_TOKEN": "", "TG_ASSETS": FAKE_CHAT})
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("hello", env_file=self.env_file, transport=Recorder())

    def test_e_a_missing_destination_fails_closed(self):
        self.write_env({"TELEGRAM_TOKEN": FAKE_TOKEN})
        recorder = Recorder()
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("hello", env_file=self.env_file, transport=recorder)
        self.assertEqual(recorder.calls, [])

    def test_a_missing_or_unsafe_env_file_fails_closed(self):
        recorder = Recorder()
        for label, path in (
            ("absent", Path(self.temporary.name) / "absent.env"),
            ("directory", Path(self.temporary.name)),
        ):
            with self.subTest(case=label):
                with self.assertRaises(telegram.ObservationTelegramError):
                    telegram.send_message("hello", env_file=path, transport=recorder)
        link = Path(self.temporary.name) / "linked.env"
        link.symlink_to(self.env_file)
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("hello", env_file=link, transport=recorder)
        self.assertEqual(recorder.calls, [])

    def test_f_a_non_2xx_response_is_a_controlled_failure(self):
        for status in (400, 401, 403, 429, 500):
            with self.subTest(status=status):
                recorder = Recorder(status=status)
                with self.assertRaises(telegram.ObservationTelegramError):
                    telegram.send_message(
                        "hello", env_file=self.env_file, transport=recorder
                    )
                self.assertEqual(len(recorder.calls), 1)

    def test_g_a_timeout_is_a_controlled_failure_without_retry(self):
        recorder = Recorder(raises=TimeoutError("timed out"))
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("hello", env_file=self.env_file, transport=recorder)
        self.assertEqual(len(recorder.calls), 1)

    def test_a_refusal_by_telegram_itself_is_a_failure(self):
        recorder = Recorder(body=json.dumps({"ok": False}).encode())
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message("hello", env_file=self.env_file, transport=recorder)


class SendDisciplineTests(TelegramTestCase):
    def test_h_exactly_one_send_attempt_per_event(self):
        recorder = Recorder()
        result = telegram.send_event(
            self.one_event(added=[asset(1)]),
            env_file=self.env_file,
            transport=recorder,
        )
        self.assertEqual(len(recorder.calls), 1)
        self.assertEqual(result["send_attempts"], 1)
        self.assertEqual(telegram.SEND_ATTEMPTS, 1)

    def test_i_a_metadata_only_delta_never_reaches_the_sender(self):
        """The first real production delta had exactly this shape."""

        recorder = Recorder()
        results = telegram.send_delta(
            build_delta(changed=[program_row("quiet")]),
            env_file=self.env_file,
            transport=recorder,
        )
        self.assertEqual(results, [])
        self.assertEqual(recorder.calls, [])

    def test_j_an_empty_delta_sends_nothing(self):
        recorder = Recorder()
        self.assertEqual(
            telegram.send_delta(
                build_delta(), env_file=self.env_file, transport=recorder
            ),
            [],
        )
        self.assertEqual(recorder.calls, [])

    def test_one_message_per_event_and_no_more(self):
        recorder = Recorder()
        results = telegram.send_delta(
            build_delta(
                added=[program_row("a")],
                changed=[program_row("b", added=[asset(1)]), program_row("quiet")],
            ),
            env_file=self.env_file,
            transport=recorder,
        )
        self.assertEqual(len(results), 2)
        self.assertEqual(len(recorder.calls), 2)

    def test_k_the_message_bound_is_enforced_before_sending(self):
        recorder = Recorder()
        with self.assertRaises(telegram.ObservationTelegramError):
            telegram.send_message(
                "x" * (event.MAX_MESSAGE_CHARS + 1),
                env_file=self.env_file,
                transport=recorder,
            )
        self.assertEqual(recorder.calls, [])

        many = [asset(index) for index in range(400)]
        telegram.send_event(
            self.one_event(added=many), env_file=self.env_file, transport=recorder
        )
        sent = recorder.calls[-1]["payload"]["text"]
        self.assertLessEqual(len(sent), event.MAX_MESSAGE_CHARS)
        self.assertIn("Assets: +400 / -0", sent)

    def test_a_prefix_marks_the_message_and_keeps_the_bound(self):
        recorder = Recorder()
        telegram.send_event(
            self.one_event(added=[asset(1)]),
            env_file=self.env_file,
            prefix="[TEST]",
            transport=recorder,
        )
        text = recorder.calls[0]["payload"]["text"]
        self.assertTrue(text.startswith("[TEST] "))
        self.assertLessEqual(len(text), event.MAX_MESSAGE_CHARS)

    def test_l_no_raw_provider_payload_reaches_the_request(self):
        recorder = Recorder()
        telegram.send_event(
            self.one_event(added=[asset(1)], removed=[asset(2)]),
            env_file=self.env_file,
            transport=recorder,
        )
        blob = json.dumps(recorder.calls[0]["payload"], sort_keys=True)
        for forbidden in (
            "provider_provenance",
            "source_observations",
            "raw_value",
            "occurrence_count",
            "semantic_sha256",
            "receipt_id",
        ):
            self.assertNotIn(forbidden, blob)

    def test_the_request_is_bounded_and_previews_are_disabled(self):
        recorder = Recorder()
        telegram.send_message("hello", env_file=self.env_file, transport=recorder)
        call = recorder.calls[0]
        self.assertEqual(call["timeout"], telegram.CONNECT_TIMEOUT_SECONDS)
        self.assertEqual(call["payload"]["disable_web_page_preview"], "true")
        self.assertEqual(sorted(call["payload"]), [
            "chat_id", "disable_web_page_preview", "text",
        ])


if __name__ == "__main__":
    unittest.main()
