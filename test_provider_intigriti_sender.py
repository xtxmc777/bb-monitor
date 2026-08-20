#!/usr/bin/env python3

"""Intigriti sender.  Zero real transport: every sender here is injected.

The questions worth asking are about the two edges -- what happens when the
transport refuses, and whether what goes out is the same thing the dry run
promised a reviewer it would be.
"""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_alert as alert  # noqa: E402
import provider_intigriti_alert_worker as dryrun  # noqa: E402
import provider_intigriti_delivery as ledger  # noqa: E402
import provider_intigriti_delivery_worker as integration  # noqa: E402
import provider_intigriti_gate_adapter as adapter  # noqa: E402
import provider_intigriti_handoff as handoff  # noqa: E402
import provider_intigriti_sender as sender  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_A, ASSET_B, UUID_A, VERSION_A, VERSION_B, asset,
    scope_document,
)

ASSET_C = "11111111-3434-5656-7878-909090909090"
PROGRAM = {"name": "Acme Programme", "handle": "acme",
           "confidentiality_level": "Registered", "status": "Open"}


def one(value="https://a.example", tier="Tier 1", asset_id=ASSET_A):
    return asset(asset_id=asset_id, endpoint=value, tier=tier)


def untiered(value="https://a.example", asset_id=ASSET_A):
    return dict(one(value=value, asset_id=asset_id), tier=None)


class Recorder:
    """A sender that keeps what it was handed and can be told to refuse."""

    def __init__(self, refuse=0):
        self.messages = []
        self.refuse = refuse

    def __call__(self, record):
        if self.refuse:
            self.refuse -= 1
            raise RuntimeError("transport refused")
        self.messages.append((record["occurrence_id"], sender.format_message(record)))


class SenderFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-intigriti-snd.")
        self.parent = Path(self._temporary.name)
        self.measurement = self.parent / "measurement"
        self.delivery = self.parent / "delivery"
        for path in (self.measurement, self.delivery):
            path.mkdir(mode=0o700)
            os.chmod(path, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def key(self):
        return alert.canonical_program_key(UUID_A)

    def scope(self, assets, version=VERSION_A):
        document = scope_document(program_id=UUID_A, version_id=version,
                                  assets=assets)
        document["status"] = {"id": 1, "value": "Open"}
        return api.build_scope(document, program_id=UUID_A,
                               account_alias=ALIAS)

    def commit(self, before, after):
        previous = self.scope(before)
        current = self.scope(after, VERSION_B)
        prepared = handoff.record_transition(
            self.measurement, program_id=UUID_A, program_key=self.key(),
            account_alias=ALIAS, previous_scope=previous,
            current_scope=current, delta=alert.compute_delta(previous, current),
            program=PROGRAM, provenance={"rotation_selected": True})
        self.assertIsNotNone(prepared)
        handoff.commit(self.measurement, prepared["transition_id"])
        return prepared

    def integrate(self, before, after):
        self.commit(before, after)
        return integration.run_cycle(measurement_root=self.measurement,
                                     delivery_root=self.delivery)

    def drain(self, send):
        return sender.drain(self.delivery, send)

    def owed(self):
        return ledger.pending(self.delivery)

    def a0(self):
        return [one()]

    def a1(self):
        return [one(), one("https://b.example", asset_id=ASSET_B)]

    def a2(self):
        return [one(), one("https://b.example", asset_id=ASSET_B),
                one("https://c.example", asset_id=ASSET_C)]


class DrainTests(SenderFixture):
    def test_one_pending_is_rendered_once_and_marked_sent(self):
        self.integrate(self.a0(), self.a1())
        self.assertEqual(len(self.owed()), 1)

        recorder = Recorder()
        summary, failures = self.drain(recorder)
        self.assertEqual(summary, {"failed": 0, "pending": 0, "sent": 1})
        self.assertEqual(failures, [])
        self.assertEqual(len(recorder.messages), 1)
        self.assertIn("https://b.example", recorder.messages[0][1])
        self.assertEqual(self.owed(), [])

    def test_a_sent_record_is_never_sent_again(self):
        self.integrate(self.a0(), self.a1())
        first = Recorder()
        self.drain(first)
        second = Recorder()
        summary, _ = self.drain(second)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(second.messages, [])
        self.assertEqual(len(first.messages), 1)

    def test_two_occurrences_are_rendered_from_their_own_facts(self):
        self.integrate(self.a0(), self.a2())
        recorder = Recorder()
        summary, _ = self.drain(recorder)
        self.assertEqual(summary["sent"], 2)
        self.assertEqual(len(recorder.messages), 2)

        by_value = {}
        for _, text in recorder.messages:
            named = [value for value in ("https://b.example",
                                         "https://c.example") if value in text]
            self.assertEqual(len(named), 1)
            by_value[named[0]] = text
        self.assertEqual(set(by_value), {"https://b.example",
                                         "https://c.example"})
        self.assertNotEqual(*by_value.values())

    def test_the_message_carries_no_bugcrowd_branding(self):
        self.integrate(self.a0(), self.a1())
        recorder = Recorder()
        self.drain(recorder)
        text = recorder.messages[0][1]
        self.assertIn("Intigriti", text)
        for forbidden in ("Bugcrowd", "BUGCROWD", "Slug:", "Program:"):
            self.assertNotIn(forbidden, text)


class TransportFailureTests(SenderFixture):
    def test_a_refused_send_leaves_the_record_pending(self):
        self.integrate(self.a0(), self.a1())
        recorder = Recorder(refuse=1)
        summary, failures = self.drain(recorder)
        self.assertEqual(summary, {"failed": 1, "pending": 1, "sent": 0})
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["reason"], "RuntimeError")
        self.assertEqual(recorder.messages, [])
        self.assertEqual(len(self.owed()), 1)
        self.assertEqual(self.owed()[0]["status"], ledger.STATUS_PENDING)

    def test_the_retry_succeeds_and_then_marks_sent(self):
        self.integrate(self.a0(), self.a1())
        self.drain(Recorder(refuse=1))
        recorder = Recorder()
        summary, _ = self.drain(recorder)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(recorder.messages), 1)
        self.assertEqual(self.owed(), [])

    def test_one_refusal_does_not_hold_up_the_others(self):
        self.integrate(self.a0(), self.a2())
        recorder = Recorder(refuse=1)
        summary, _ = self.drain(recorder)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(len(self.owed()), 1)

    def test_a_render_failure_never_marks_sent(self):
        self.integrate(self.a0(), self.a1())

        def refuse_to_render(record):
            raise alert.IntigritiAlertError("cannot say this")

        summary, failures = self.drain(refuse_to_render)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(failures[0]["reason"], "IntigritiAlertError")
        self.assertEqual(self.owed()[0]["status"], ledger.STATUS_PENDING)


class CorruptionTests(SenderFixture):
    def test_a_tampered_durable_record_stops_the_drain(self):
        self.integrate(self.a0(), self.a1())
        path = sorted((self.delivery / ledger.STATE_NAMESPACE
                       / ledger.DELIVERY_DIRECTORY).rglob("*.json"))[0]
        stored = json.loads(path.read_text())
        path.write_bytes(json.dumps(
            dict(stored, canonical_asset_value="https://evil.example"),
            sort_keys=True, separators=(",", ":")).encode("utf-8"))

        recorder = Recorder()
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.drain(recorder)
        self.assertEqual(recorder.messages, [])
        self.assertEqual(json.loads(path.read_text())["status"],
                         ledger.STATUS_PENDING)


class ParityTests(SenderFixture):
    """The dry run promised a reviewer what would be sent.  It has to be true."""

    def dry_run_preview(self, before, after):
        dry = self.parent / "dry"
        dry.mkdir(mode=0o700, exist_ok=True)
        os.chmod(dry, 0o700)
        measurement = self.parent / "dry-measurement"
        for name in ("scope", "scope-previous", "catalog", "measurement"):
            (measurement / name).mkdir(parents=True, exist_ok=True)
        os.chmod(measurement, 0o700)
        # Prime first: the very first consumer cycle adopts whatever it finds
        # as history, so a handoff written before it would be silently
        # baselined instead of previewed.
        dryrun.run_cycle(measurement_root=measurement, dry_run_root=dry,
                         now=1787000000)
        previous, current = self.scope(before), self.scope(after, VERSION_B)
        prepared = handoff.record_transition(
            measurement, program_id=UUID_A, program_key=self.key(),
            account_alias=ALIAS, previous_scope=previous,
            current_scope=current, delta=alert.compute_delta(previous, current),
            program=PROGRAM, provenance={})
        handoff.commit(measurement, prepared["transition_id"])
        _, previews = dryrun.run_cycle(measurement_root=measurement,
                                       dry_run_root=dry, now=1787000000)
        return previews

    def test_the_live_message_is_the_dry_run_preview(self):
        previews = self.dry_run_preview(self.a0(), self.a1())
        self.assertEqual(len(previews), 1)
        self.integrate(self.a0(), self.a1())
        recorder = Recorder()
        self.drain(recorder)
        self.assertEqual(recorder.messages[0][1], previews[0])

    def test_parity_holds_for_a_tier_move_too(self):
        previews = self.dry_run_preview([one(tier="Tier 1")],
                                        [one(tier="Tier 3")])
        self.integrate([one(tier="Tier 1")], [one(tier="Tier 3")])
        recorder = Recorder()
        self.drain(recorder)
        self.assertEqual(recorder.messages[0][1], previews[0])

    def test_there_is_only_one_intigriti_formatter(self):
        source = Path(sender.__file__).read_text(encoding="utf-8")
        self.assertIn("alert.render_occurrence", source)
        for forbidden in ("HEADINGS", "lines = [", "f\"[{", "Slug:"):
            self.assertNotIn(forbidden, source)


class ScopeEffectTests(SenderFixture):
    """Only the claims the renderer is allowed to make reach a reader."""

    def message(self, before, after):
        self.integrate(before, after)
        recorder = Recorder()
        self.drain(recorder)
        self.assertEqual(len(recorder.messages), 1)
        return recorder.messages[0][1]

    def test_entering_scope_may_say_so(self):
        text = self.message([one(tier=api.OUT_OF_SCOPE_TIER)],
                            [one(tier="Tier 1")])
        self.assertIn(alert.OCC_ENTERED_SCOPE, text)
        self.assertIn("entry into scope", text)

    def test_leaving_scope_may_say_so(self):
        text = self.message([one(tier="Tier 1")],
                            [one(tier=api.OUT_OF_SCOPE_TIER)])
        self.assertIn(alert.OCC_LEFT_SCOPE, text)
        self.assertIn("movement out of scope", text)

    def test_an_unchanged_answer_says_only_that(self):
        text = self.message([one(tier="Tier 1")], [one(tier="Tier 3")])
        self.assertIn(alert.OCC_TIER_SCOPE_UNCHANGED, text)
        self.assertNotIn("scope effect unknown", text)

    def test_an_unresolved_tier_claims_nothing(self):
        text = self.message([one(tier="Tier 4")], [one(tier="Tier 5")])
        self.assertIn("scope effect unknown", text)
        for forbidden in ("entered scope", "left scope", "in scope",
                          "out of scope"):
            self.assertNotIn(forbidden, text.lower())

    def test_an_out_of_scope_addition_promises_no_surface(self):
        text = self.message(
            [one()],
            [one(), one("https://b.example", asset_id=ASSET_B,
                        tier=api.OUT_OF_SCOPE_TIER)])
        self.assertIn(alert.OCC_ADDED_OUT_OF_SCOPE, text)
        for forbidden in ("new target", "attack surface", "in scope",
                          "in-scope"):
            self.assertNotIn(forbidden, text.lower())


class RecurrenceTests(SenderFixture):
    def test_add_remove_add_is_sent_three_times_exactly_once_each(self):
        recorder = Recorder()
        for before, after in ((self.a0(), self.a1()), (self.a1(), self.a0()),
                              (self.a0(), self.a1())):
            self.integrate(before, after)
            self.drain(recorder)

        self.assertEqual(len(recorder.messages), 3)
        self.assertEqual(len({identity for identity, _ in recorder.messages}), 3)
        subject = alert.semantic_subject_id(self.key(), "Url",
                                            "https://b.example")
        sequences = sorted(
            int(path.stem) for path in
            (self.delivery / ledger.STATE_NAMESPACE / ledger.DELIVERY_DIRECTORY
             / subject).glob("*.json"))
        self.assertEqual(sequences, [1, 2, 3])
        self.assertEqual(self.owed(), [])

        # Nothing is owed twice, and a further drain sends nothing at all.
        again = Recorder()
        self.assertEqual(self.drain(again)[0]["sent"], 0)
        self.assertEqual(again.messages, [])


class HistoricalHandoffTests(SenderFixture):
    """Pre-cutover evidence must never become a live message."""

    def legacy_handoff(self):
        """A committed v1 record, exactly as the old producer wrote one."""

        prepared = self.commit(self.a0(), self.a1())
        path = (handoff.directory(self.measurement,
                                  state=handoff.COMMITTED_DIRECTORY)
                / f"{prepared['transition_id']}.json")
        record = json.loads(path.read_text())
        record["handoff_schema_version"] = 1
        transitions = []
        for transition in record["transitions"]:
            subject = alert._legacy_semantic_subject_id(
                transition["program_key"], transition["asset_type"],
                transition["value"])
            transitions.append({
                "asset_type": transition["asset_type"],
                "fact_type": transition["fact_type"],
                "new_status": transition["new_status"],
                "old_status": transition["old_status"],
                "program_key": transition["program_key"],
                "provider": transition["provider"],
                "semantic_subject_id": subject,
                "transition_signature": alert._legacy_transition_signature(
                    subject, transition["fact_type"],
                    transition["old_status"], transition["new_status"]),
                "value": transition["value"]})
        record["transitions"] = transitions
        path.write_bytes(handoff._canonical(record))
        return path, record

    def test_a_historical_v1_handoff_creates_no_pending_and_sends_nothing(self):
        path, record = self.legacy_handoff()
        self.assertEqual(handoff.read_record(path)["handoff_schema_version"], 1)

        summary = integration.run_cycle(measurement_root=self.measurement,
                                        delivery_root=self.delivery)
        self.assertEqual(summary["historical_v1_skipped"], 1)
        self.assertEqual(summary["deliveries_opened"], 0)

        self.assertEqual(ledger.pending(self.delivery), [])
        recorder = Recorder()
        self.assertEqual(self.drain(recorder)[0]["sent"], 0)
        self.assertEqual(recorder.messages, [])
        # And the evidence is still there: refusing is not discarding.
        self.assertTrue(path.exists())
        self.assertIsNone(adapter.read_ack(self.measurement,
                                           record["transition_id"]))


class IsolationTests(SenderFixture):
    def test_nothing_is_sent_by_importing_or_draining_with_an_injected_sender(self):
        self.integrate(self.a0(), self.a1())
        self.assertIsNone(sender._TELEGRAM_MODULE)
        self.drain(Recorder())
        self.assertIsNone(sender._TELEGRAM_MODULE)

    def test_the_runner_refuses_to_send_without_a_configuration(self):
        self.assertEqual(sender.main(["--state-root", str(self.delivery)]), 3)


if __name__ == "__main__":
    unittest.main()
