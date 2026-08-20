#!/usr/bin/env python3

"""Handoff -> delivery ledger integration.  Zero network, zero transport.

The cases that matter are the ones where the wire is interrupted: a crash
between a durable PENDING and the record of it, a handoff carrying something
the shared vocabulary cannot say, and a ledger somebody edited.  In every one
of them the question is the same -- was the producer's evidence released before
somebody else genuinely owned the fact?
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
import provider_intigriti_delivery as ledger  # noqa: E402
import provider_intigriti_delivery_worker as worker  # noqa: E402
import provider_intigriti_gate_adapter as adapter  # noqa: E402
import provider_intigriti_handoff as handoff  # noqa: E402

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


class WorkerFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-intigriti-int.")
        self.parent = Path(self._temporary.name)
        self.measurement = self.parent / "measurement"
        self.delivery = self.parent / "delivery"
        self.measurement.mkdir(mode=0o700)
        self.delivery.mkdir(mode=0o700)
        os.chmod(self.measurement, 0o700)
        os.chmod(self.delivery, 0o700)
        self.sequence = 0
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
        """What the producer does: record the transition, then commit it."""

        previous = self.scope(before)
        current = self.scope(after, VERSION_B)
        delta = alert.compute_delta(previous, current)
        prepared = handoff.record_transition(
            self.measurement, program_id=UUID_A, program_key=self.key(),
            account_alias=ALIAS, previous_scope=previous,
            current_scope=current, delta=delta, program=PROGRAM,
            provenance={"rotation_selected": True})
        self.assertIsNotNone(prepared)
        handoff.commit(self.measurement, prepared["transition_id"])
        return prepared

    def cycle(self):
        return worker.run_cycle(measurement_root=self.measurement,
                                delivery_root=self.delivery)

    def deliveries(self):
        return sorted((self.delivery / ledger.STATE_NAMESPACE
                       / ledger.DELIVERY_DIRECTORY).rglob("*.json"))

    def records(self):
        return [json.loads(path.read_text()) for path in self.deliveries()]

    def committed(self):
        return sorted((self.measurement / "handoff" / "committed").glob("*.json"))

    def ack(self, transition_id):
        return adapter.read_ack(self.measurement, transition_id)

    # scope shapes
    def a0(self):
        return [one()]

    def a1(self):
        return [one(), one("https://b.example", asset_id=ASSET_B)]

    def a2(self):
        return [one(), one("https://b.example", asset_id=ASSET_B),
                one("https://c.example", asset_id=ASSET_C)]


class SingleFactTests(WorkerFixture):
    def test_one_representable_handoff_is_delivered_and_released(self):
        prepared = self.commit(self.a0(), self.a1())
        summary = self.cycle()
        self.assertEqual(summary["handoffs_seen"], 1)
        self.assertEqual(summary["facts_derived"], 1)
        self.assertEqual(summary["deliveries_opened"], 1)
        self.assertEqual(summary["handoffs_prunable"], 1)
        self.assertEqual(summary["handoffs_pruned"], 1)

        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.records()[0]["status"], ledger.STATUS_PENDING)
        document = self.ack(prepared["transition_id"])
        self.assertTrue(document["complete"])
        self.assertEqual(document["deliverable_fact_count"], 1)
        self.assertTrue(adapter.prunable(document))
        self.assertEqual(self.committed(), [])

    def test_a_second_run_changes_nothing(self):
        self.commit(self.a0(), self.a1())
        self.cycle()
        before = {p: p.read_bytes() for p in self.deliveries()}
        summary = self.cycle()
        self.assertEqual(summary["handoffs_seen"], 0)
        self.assertEqual(summary["deliveries_opened"], 0)
        self.assertEqual(summary["handoffs_pruned"], 0)
        self.assertEqual({p: p.read_bytes() for p in self.deliveries()}, before)

    def test_the_worker_makes_no_provider_request(self):
        text = Path(worker.__file__).read_text(encoding="utf-8")
        # The module docstring explains what this worker deliberately does not
        # touch, so it names transports it must never import.  Prose is not
        # code: strip it before looking for one.
        body = text.split('"""', 2)[2]
        code = "\n".join(line for line in body.splitlines()
                         if not line.lstrip().startswith("#"))
        # Transports, not the words: the summary honestly reports
        # ``telegram_messages: 0`` and ``provider_requests: 0``, which are the
        # opposite of a transport.
        for forbidden in ("import urllib", "import socket", "import http",
                          "import requests", "subprocess", "urlopen(",
                          "send_message(", "provider_observation_telegram"):
            self.assertNotIn(forbidden, code)
        self.assertEqual(worker.LIVE_DELIVERY, "BLOCKED_NO_SENDER")


class MultiFactTests(WorkerFixture):
    def test_two_facts_must_both_land_before_the_handoff_is_released(self):
        prepared = self.commit(self.a0(), self.a2())
        summary = self.cycle()
        self.assertEqual(summary["facts_derived"], 2)
        self.assertEqual(summary["deliveries_opened"], 2)
        self.assertEqual(len(self.deliveries()), 2)
        document = self.ack(prepared["transition_id"])
        self.assertEqual(len(document["accepted_fact_keys"]), 2)
        self.assertTrue(document["complete"])
        self.assertEqual(summary["handoffs_pruned"], 1)
        self.assertEqual(self.committed(), [])

    def test_the_handoff_is_pruned_exactly_once(self):
        self.commit(self.a0(), self.a2())
        self.assertEqual(self.cycle()["handoffs_pruned"], 1)
        self.assertEqual(self.cycle()["handoffs_pruned"], 0)


class PartialAcceptanceTests(WorkerFixture):
    """A crash between two durable facts of one handoff."""

    def half(self):
        """Deliver the first fact only, as an interrupted pass would leave it."""

        prepared = self.commit(self.a0(), self.a2())
        record = handoff.read_all(self.measurement)[0]
        first = adapter.derive(record)[0]
        transition = worker.deliverable_transitions(record)[
            (first["semantic_subject_id"], first["transition_signature"])]
        ledger.submit(self.delivery, transition, program=record["program"])
        adapter.record_acceptance(self.measurement, record,
                                  [first["fact_key"]])
        return prepared, first

    def test_a_partially_accepted_handoff_is_not_released(self):
        prepared, _ = self.half()
        document = self.ack(prepared["transition_id"])
        self.assertFalse(document["complete"])
        self.assertFalse(adapter.prunable(document))
        self.assertEqual(adapter.acknowledged_transitions(self.measurement),
                         set())
        self.assertEqual(len(self.committed()), 1)

    def test_the_retry_finishes_it_without_duplicating_the_first(self):
        prepared, first = self.half()
        before = {p: p.read_bytes() for p in self.deliveries()}
        self.assertEqual(len(before), 1)

        summary = self.cycle()
        self.assertEqual(summary["facts_already_accepted"], 1)
        self.assertEqual(summary["deliveries_opened"], 1)
        self.assertEqual(summary["deliveries_repeated"], 0)
        self.assertEqual(len(self.deliveries()), 2)
        # The already-durable one was not rewritten.
        for path, payload in before.items():
            self.assertEqual(path.read_bytes(), payload)
        self.assertTrue(self.ack(prepared["transition_id"])["complete"])
        self.assertEqual(summary["handoffs_pruned"], 1)


class CrashAfterPendingTests(WorkerFixture):
    """PENDING is durable, the acceptance record never happened."""

    def orphan(self):
        prepared = self.commit(self.a0(), self.a1())
        record = handoff.read_all(self.measurement)[0]
        item = adapter.derive(record)[0]
        transition = worker.deliverable_transitions(record)[
            (item["semantic_subject_id"], item["transition_signature"])]
        ledger.submit(self.delivery, transition, program=record["program"])
        return prepared, self.deliveries()[0].read_bytes()

    def test_the_restart_reuses_the_same_occurrence(self):
        prepared, payload = self.orphan()
        self.assertIsNone(self.ack(prepared["transition_id"]))

        summary = self.cycle()
        self.assertEqual(summary["deliveries_repeated"], 1)
        self.assertEqual(summary["deliveries_opened"], 0)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.deliveries()[0].read_bytes(), payload)

    def test_acceptance_is_recovered_and_the_handoff_released(self):
        prepared, _ = self.orphan()
        summary = self.cycle()
        self.assertTrue(self.ack(prepared["transition_id"])["complete"])
        self.assertEqual(summary["handoffs_pruned"], 1)
        self.assertEqual(self.committed(), [])


class UnrepresentableTests(WorkerFixture):
    def test_a_mixed_handoff_delivers_what_it_can_and_keeps_the_rest(self):
        prepared = self.commit(
            [untiered(), one("https://b.example", asset_id=ASSET_B)],
            [one(tier="Tier 1"), one("https://c.example", asset_id=ASSET_C)])
        summary = self.cycle()
        self.assertEqual(summary["facts_derived"], 2)
        self.assertEqual(summary["deliveries_opened"], 2)
        self.assertEqual(summary["unrepresentable_transitions"], 1)
        self.assertEqual(summary["handoffs_retained"], 1)
        self.assertEqual(summary["handoffs_prunable"], 0)
        self.assertEqual(summary["handoffs_pruned"], 0)

        document = self.ack(prepared["transition_id"])
        self.assertTrue(document["complete"])
        self.assertEqual(document["deliverable_fact_count"], 2)
        self.assertEqual(document["unrepresentable_count"], 1)
        self.assertFalse(adapter.prunable(document))
        self.assertEqual(len(self.committed()), 1)

    def test_retrying_a_retained_mixed_handoff_delivers_nothing_twice(self):
        self.commit(
            [untiered(), one("https://b.example", asset_id=ASSET_B)],
            [one(tier="Tier 1"), one("https://c.example", asset_id=ASSET_C)])
        self.cycle()
        before = {p: p.read_bytes() for p in self.deliveries()}
        summary = self.cycle()
        self.assertEqual(summary["deliveries_opened"], 0)
        self.assertEqual(summary["deliveries_repeated"], 0)
        self.assertEqual(summary["facts_already_accepted"], 2)
        self.assertEqual({p: p.read_bytes() for p in self.deliveries()}, before)
        self.assertEqual(len(self.committed()), 1)

    def test_an_all_unrepresentable_handoff_delivers_nothing_and_is_kept(self):
        prepared = self.commit([untiered()], [one(tier="Tier 1")])
        summary = self.cycle()
        self.assertEqual(summary["facts_derived"], 0)
        self.assertEqual(summary["deliveries_opened"], 0)
        self.assertEqual(self.deliveries(), [])
        self.assertEqual(summary["unrepresentable_transitions"], 1)
        self.assertEqual(summary["handoffs_pruned"], 0)

        document = self.ack(prepared["transition_id"])
        self.assertEqual(document["deliverable_fact_count"], 0)
        self.assertFalse(adapter.prunable(document))
        self.assertEqual(len(self.committed()), 1)


class CorruptionTests(WorkerFixture):
    def test_a_tampered_orphan_stops_the_worker_and_keeps_the_evidence(self):
        """The one a worker actually reads: an occurrence awaiting recovery.

        A durable PENDING that outlived its acceptance record is read again on
        the next pass, and a record that no longer proves its own identity must
        stop the pass rather than be counted as owned.
        """

        self.commit(self.a0(), self.a1())
        record = handoff.read_all(self.measurement)[0]
        item = adapter.derive(record)[0]
        transition = worker.deliverable_transitions(record)[
            (item["semantic_subject_id"], item["transition_signature"])]
        ledger.submit(self.delivery, transition, program=record["program"])
        self.assertIsNone(self.ack(record["transition_id"]))

        path = self.deliveries()[0]
        stored = json.loads(path.read_text())
        path.write_bytes(json.dumps(
            dict(stored, canonical_asset_value="https://evil.example"),
            sort_keys=True, separators=(",", ":")).encode("utf-8"))

        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.cycle()
        self.assertEqual(len(self.committed()), 1)
        self.assertIsNone(self.ack(record["transition_id"]))

    def test_a_handoff_whose_transitions_do_not_match_derivation_is_refused(self):
        record = {"transitions": [
            {"deliverable": True, "semantic_subject_id": "a",
             "transition_signature": "b"},
            {"deliverable": True, "semantic_subject_id": "a",
             "transition_signature": "b"}]}
        with self.assertRaises(worker.DeliveryWorkerError):
            worker.deliverable_transitions(record)

    def test_a_relative_root_is_refused(self):
        with self.assertRaises(worker.DeliveryWorkerError):
            worker.run_cycle(measurement_root="relative",
                             delivery_root=self.delivery)


class HistoricalHandoffTests(WorkerFixture):
    """Version 1 is pre-live evidence.  It is stepped over, never handled."""

    def to_legacy(self, prepared):
        """Rewrite a committed record as the pre-cutover producer wrote one."""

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
        return path

    def test_a_historical_record_produces_nothing_and_is_left_alone(self):
        prepared = self.commit(self.a0(), self.a1())
        path = self.to_legacy(prepared)
        before = path.read_bytes()

        summary = self.cycle()
        self.assertEqual(summary["historical_v1_skipped"], 1)
        self.assertEqual(summary["facts_derived"], 0)
        self.assertEqual(summary["deliveries_opened"], 0)
        self.assertEqual(summary["handoffs_pruned"], 0)
        self.assertEqual(self.deliveries(), [])
        self.assertIsNone(self.ack(prepared["transition_id"]))
        self.assertEqual(path.read_bytes(), before)

    def test_a_historical_record_does_not_hide_the_ones_behind_it(self):
        """The whole point: one v1 used to fail the pass and bury every v2."""

        first = self.commit(self.a0(), self.a1())
        self.to_legacy(first)
        second = self.commit(self.a1(), self.a2())

        summary = self.cycle()
        self.assertEqual(summary["handoffs_seen"], 2)
        self.assertEqual(summary["historical_v1_skipped"], 1)
        self.assertEqual(summary["facts_derived"], 1)
        self.assertEqual(summary["deliveries_opened"], 1)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.records()[0]["canonical_asset_value"],
                         "https://c.example")

        # The v2 record finished and was released; the v1 one was not touched.
        self.assertTrue(self.ack(second["transition_id"])["complete"])
        self.assertIsNone(self.ack(first["transition_id"]))
        self.assertEqual(summary["handoffs_pruned"], 1)
        self.assertEqual([path.name for path in self.committed()],
                         [f"{first['transition_id']}.json"])

    def test_repeating_the_pass_keeps_stepping_over_it(self):
        prepared = self.commit(self.a0(), self.a1())
        path = self.to_legacy(prepared)
        before = path.read_bytes()
        for _ in range(3):
            summary = self.cycle()
            self.assertEqual(summary["historical_v1_skipped"], 1)
        self.assertEqual(self.deliveries(), [])
        self.assertEqual(path.read_bytes(), before)

    def test_an_unknown_schema_version_still_fails_closed(self):
        prepared = self.commit(self.a0(), self.a1())
        path = (handoff.directory(self.measurement,
                                  state=handoff.COMMITTED_DIRECTORY)
                / f"{prepared['transition_id']}.json")
        record = json.loads(path.read_text())
        path.write_bytes(handoff._canonical(
            dict(record, handoff_schema_version=3)))
        with self.assertRaises(handoff.HandoffError):
            self.cycle()
        self.assertEqual(self.deliveries(), [])


class RecurrenceTests(WorkerFixture):
    def test_two_handoffs_on_one_subject_keep_their_own_sequences(self):
        self.commit(self.a0(), self.a1())     # b added
        self.cycle()
        self.commit(self.a1(), self.a0())     # b removed
        self.cycle()
        self.commit(self.a0(), self.a1())     # b added again
        summary = self.cycle()

        subject = alert.semantic_subject_id(self.key(), "Url",
                                            "https://b.example")
        sequences = sorted(
            int(path.stem) for path in
            (self.delivery / ledger.STATE_NAMESPACE / ledger.DELIVERY_DIRECTORY
             / subject).glob("*.json"))
        self.assertEqual(sequences, [1, 2, 3])
        self.assertEqual(summary["deliveries_opened"], 1)
        self.assertEqual(self.committed(), [])
        self.assertEqual(len(self.deliveries()), 3)

    def test_no_handoff_is_released_before_its_fact_is_durable(self):
        """The ordering, stated as an invariant rather than a sequence of calls.

        Every pruned transition must have an acceptance record whose facts all
        exist in the ledger as durable occurrences.
        """

        self.commit(self.a0(), self.a2())
        self.cycle()
        stored = {(record["semantic_subject_id"],
                   record["transition_signature"]) for record in self.records()}
        self.assertEqual(len(stored), 2)
        for path in (self.measurement / adapter.ACK_DIRECTORY).glob("*.json"):
            document = json.loads(path.read_text())
            for fact_key in document["accepted_fact_keys"]:
                self.assertIn(tuple(fact_key.split(":")), stored)


if __name__ == "__main__":
    unittest.main()
