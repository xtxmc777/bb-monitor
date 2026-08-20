#!/usr/bin/env python3

"""Producer/consumer handoff correctness.  Zero network, zero delivery.

These are the adversarial cases that exposed the defect: a consumer that is
late, stopped, crashed or restarted must not cost an accepted targeting
transition.
"""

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

import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_alert as alert  # noqa: E402
import provider_intigriti_alert_worker as consumer  # noqa: E402
import provider_intigriti_handoff as handoff  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_A, ASSET_B, UUID_A, asset, program_record, scope_document,
)

VERSIONS = ["aaaaaaaa-bbbb-cccc-dddd-%012d" % index for index in range(6)]
IDS = ["%08d-1111-2222-3333-444444444444" % index for index in range(6)]


def one(value, asset_id, tier="Tier 1", description="site"):
    return asset(asset_id=asset_id, endpoint=value, tier=tier,
                 description=description)


class HandoffFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-handoff.")
        self.parent = Path(self._temporary.name)
        self.measurement = self.parent / "measurement"
        self.dry = self.parent / "dry"
        for name in ("scope", "scope-previous", "catalog", "measurement"):
            (self.measurement / name).mkdir(parents=True)
        os.chmod(self.measurement, 0o700)
        self.dry.mkdir(mode=0o700)
        os.chmod(self.dry, 0o700)
        catalog = api.build_catalog(
            [{"maxCount": 1, "records": [program_record(UUID_A)]}],
            account_alias=ALIAS)
        (self.measurement / "catalog" / "current.json").write_text(
            json.dumps(catalog))
        self.stored = None
        self.addCleanup(self._temporary.cleanup)

    def scope(self, assets, version, status_value="Open"):
        document = scope_document(assets=assets, version_id=version)
        document["status"] = {"id": 1, "value": status_value}
        return api.build_scope(document, program_id=UUID_A,
                               account_alias=ALIAS)

    def accept(self, artifact, *, write_handoff=True, rotate=True,
               commit=True):
        """What the measurement worker does with one accepted readable scope.

        recover -> prepare -> rotate -> commit.  Each step can be skipped to
        stand in for a crash at that boundary.
        """

        key = alert.canonical_program_key(UUID_A)
        handoff.recover(self.measurement, key)

        previous = self.stored
        prepared = None
        if previous is not None and write_handoff:
            delta = alert.compute_delta(previous, artifact)
            prepared = handoff.record_transition(
                self.measurement,
                program_id=UUID_A, program_key=key, account_alias=ALIAS,
                previous_scope=previous, current_scope=artifact, delta=delta,
                program={"name": "Acme", "handle": "acme",
                         "confidentiality_level": "Registered",
                         "status": artifact.get("status")},
                provenance={"rotation_selected": True},
            )
        if rotate:
            if previous is not None:
                (self.measurement / "scope-previous" / f"{UUID_A}.json"
                 ).write_text(json.dumps(previous))
            (self.measurement / "scope" / f"{UUID_A}.json").write_text(
                json.dumps(artifact))
            self.stored = artifact
            if prepared is not None and commit:
                handoff.commit(self.measurement, prepared["transition_id"])
        return prepared

    def consume(self):
        summary, previews = consumer.run_cycle(
            measurement_root=self.measurement, dry_run_root=self.dry,
            now=1787000000)
        return summary[consumer.DECISION_WOULD_SUBMIT]

    def prime(self):
        """First consumer run adopts whatever already exists, silently."""

        summary, _ = consumer.run_cycle(measurement_root=self.measurement,
                                        dry_run_root=self.dry, now=1787000000)
        assert summary[consumer.DECISION_WOULD_SUBMIT] == 0, summary
        return summary

    def records(self):
        return [json.loads(p.read_text())
                for p in sorted((self.dry / "occurrences").rglob("*.json"))]

    def handoffs(self):
        """Committed only -- what a consumer may see."""

        return handoff.read_all(self.measurement)

    def prepared(self):
        return handoff.read_prepared(self.measurement)

    # scope shapes used across the adversarial cases
    def a0(self):
        return self.scope([one("https://a.example", IDS[0])], VERSIONS[0])

    def a1(self):
        return self.scope([one("https://a.example", IDS[0]),
                           one("https://b.example", IDS[1])], VERSIONS[1])

    def a2(self):
        return self.scope([one("https://a.example", IDS[0]),
                           one("https://b.example", IDS[1]),
                           one("https://c.example", IDS[2])], VERSIONS[2])

    def a3(self):
        return self.scope([one("https://a.example", IDS[0]),
                           one("https://b.example", IDS[1]),
                           one("https://c.example", IDS[2]),
                           one("https://d.example", IDS[3])], VERSIONS[3])


class AdversarialTests(HandoffFixture):
    """The four cases that proved the old design lost accepted transitions."""

    def test_case_a_consumer_runs_between_every_rotation(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        first = self.consume()
        self.accept(self.a2())
        second = self.consume()
        self.assertEqual((first, second), (1, 1))

    def test_case_b_consumer_skipped_once_loses_nothing(self):
        """Previously: one of two survived."""

        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())          # consumer does NOT run
        self.accept(self.a2())
        self.assertEqual(self.consume(), 2)
        self.assertEqual(len(self.handoffs()), 2)

    def test_case_c_consumer_stopped_across_three_rotations(self):
        """Previously: one of three survived."""

        self.accept(self.a0())
        self.prime()
        for artifact in (self.a1(), self.a2(), self.a3()):
            self.accept(artifact)
        self.assertEqual(self.consume(), 3)

    def test_case_d_a_status_flip_no_longer_destroys_the_evidence(self):
        """Previously: zero of one survived.  This was the likely case."""

        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())                                   # real change
        suspended = self.scope([one("https://a.example", IDS[0]),
                                one("https://b.example", IDS[1])],
                               VERSIONS[1], status_value="Suspended")
        self.accept(suspended)                                   # status flip
        self.assertEqual(self.consume(), 1)
        self.assertEqual(len(self.handoffs()), 1)

    def test_the_old_scope_files_are_no_longer_needed(self):
        """Delivery correctness must not depend on files that get overwritten."""

        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        # Wipe both scope files entirely, as a later rotation effectively does.
        for name in ("scope", "scope-previous"):
            for path in (self.measurement / name).glob("*.json"):
                path.unlink()
        self.assertEqual(self.consume(), 1)

    def test_a_restart_reopening_state_loses_nothing(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        self.accept(self.a2())
        # Simulate a reboot: nothing in memory, both roots reopened from disk.
        self.assertEqual(self.consume(), 2)
        self.assertEqual(self.consume(), 0)


class CrashOrderTests(HandoffFixture):
    def test_case_b_crash_after_prepared_before_rotation(self):
        """Prepared is not deliverable; the retry finishes and commits it."""

        self.accept(self.a0())
        self.prime()
        self.accept(self.a1(), rotate=False)          # crash before rotating
        self.assertEqual(len(self.prepared()), 1)
        self.assertEqual(len(self.handoffs()), 0)
        self.assertEqual(self.consume(), 0)           # consumer sees nothing
        self.accept(self.a1())                        # producer retry
        self.assertEqual(len(self.prepared()), 0)
        self.assertEqual(len(self.handoffs()), 1)
        self.assertEqual(self.handoffs()[0]["program_transition_seq"], 1)
        self.assertEqual(self.consume(), 1)

    def test_case_c_crash_after_rotation_before_commit(self):
        """The rotation is durable; recovery commits the same transition."""

        self.accept(self.a0())
        self.prime()
        self.accept(self.a1(), commit=False)          # rotated, not committed
        self.assertEqual(len(self.prepared()), 1)
        self.assertEqual(self.consume(), 0)
        identity = self.prepared()[0]["transition_id"]
        handoff.recover(self.measurement, alert.canonical_program_key(UUID_A))
        self.assertEqual([r["transition_id"] for r in self.handoffs()], [identity])
        self.assertEqual(self.handoffs()[0]["program_transition_seq"], 1)
        self.assertEqual(self.consume(), 1)

    def test_case_d_after_commit_the_consumer_processes_normally(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        self.assertEqual(len(self.handoffs()), 1)
        self.assertEqual(self.consume(), 1)

    def test_recovery_precedes_the_next_rotation(self):
        """A pending transition is finished before its evidence can be lost."""

        self.accept(self.a0())
        self.prime()
        self.accept(self.a1(), commit=False)          # prepared, rotated
        self.assertEqual(len(self.handoffs()), 0)
        self.accept(self.a2())                        # provider moves on
        committed = self.handoffs()
        self.assertEqual([r["program_transition_seq"] for r in committed], [1, 2])
        self.assertEqual(self.consume(), 2)

    def test_the_commit_state_is_not_part_of_transition_identity(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1(), commit=False)
        prepared_id = self.prepared()[0]["transition_id"]
        handoff.recover(self.measurement, alert.canonical_program_key(UUID_A))
        self.assertEqual(self.handoffs()[0]["transition_id"], prepared_id)
        self.assertNotIn("state", handoff.RECORD_FIELDS)
        self.assertNotIn("commit_state", handoff.RECORD_FIELDS)

    def test_case_a_crash_before_prepared_loses_nothing(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1(), write_handoff=False, rotate=False)
        self.assertEqual(self.handoffs(), [])
        self.assertEqual(self.prepared(), [])
        self.accept(self.a1())
        self.assertEqual(len(self.handoffs()), 1)
        self.assertEqual(self.consume(), 1)

    def test_a_crash_between_occurrence_and_acknowledgement_replays(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        self.assertEqual(self.consume(), 1)
        identity = self.records()[0]["occurrence_id"]
        for path in (self.dry / consumer.ACK_DIRECTORY).glob("*.json"):
            path.unlink()
        self.assertEqual(self.consume(), 0)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(self.records()[0]["occurrence_id"], identity)

    def test_add_remove_add_survives_the_handoff_layer(self):
        empty = self.scope([], VERSIONS[4])
        present = self.scope([one("https://a.example", IDS[0])], VERSIONS[5])
        self.accept(empty)
        self.prime()
        self.accept(present)
        self.accept(empty)
        self.accept(present)
        self.assertEqual(len(self.handoffs()), 3)
        self.assertEqual([r["program_transition_seq"] for r in self.handoffs()],
                         [1, 2, 3])
        self.assertEqual(self.consume(), 3)
        records = self.records()
        self.assertEqual(sorted(r["occurrence_seq"] for r in records), [1, 2, 3])
        self.assertEqual(len({r["semantic_subject_id"] for r in records}), 1)

    def test_the_same_comparison_replayed_is_not_a_recurrence(self):
        empty = self.scope([], VERSIONS[4])
        present = self.scope([one("https://a.example", IDS[0])], VERSIONS[5])
        self.accept(empty)
        self.prime()
        self.accept(present, rotate=False)
        self.accept(present, rotate=False)
        self.accept(present, rotate=False)
        self.assertEqual(len(self.handoffs()), 1)


class SuppressionTests(HandoffFixture):
    def test_a_metadata_only_rotation_records_no_handoff(self):
        self.accept(self.a0())
        self.prime()
        suspended = self.scope([one("https://a.example", IDS[0])], VERSIONS[0],
                               status_value="Suspended")
        self.accept(suspended)
        self.assertEqual(self.handoffs(), [])
        self.assertEqual(self.consume(), 0)

    def test_a_description_only_rotation_records_no_handoff(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.scope(
            [one("https://a.example", IDS[0], description="reworded")],
            VERSIONS[0]))
        self.assertEqual(self.handoffs(), [])

    def test_a_provider_revision_bump_alone_records_no_handoff(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.scope([one("https://a.example", IDS[0])], VERSIONS[1]))
        self.assertEqual(self.handoffs(), [])

    def test_targeting_facts_are_exact(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        record = self.handoffs()[0]
        self.assertEqual(record["targeting_change_count"], 1)
        self.assertEqual([t["fact_type"] for t in record["transitions"]],
                         [alert.FACT_ASSET_ADDED])
        self.assertEqual(record["counts"].get(alert.DELTA_ADDED), 1)

    def test_a_status_transition_is_carried_exactly(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.scope(
            [one("https://a.example", IDS[0], tier=api.OUT_OF_SCOPE_TIER)],
            VERSIONS[1]))
        record = self.handoffs()[0]
        self.assertEqual([t["fact_type"] for t in record["transitions"]],
                         [alert.FACT_ASSET_STATUS_CHANGED])
        self.assertEqual(record["transitions"][0]["old_status"], api.SCOPE_IN)
        self.assertEqual(record["transitions"][0]["new_status"], api.SCOPE_OUT)

    def test_a_tier_transition_is_carried_exactly(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.scope(
            [one("https://a.example", IDS[0], tier="Tier 3")], VERSIONS[1]))
        self.assertEqual([t["fact_type"] for t in self.handoffs()[0]["transitions"]],
                         [alert.FACT_ASSET_TIER_CHANGED])


class ContractTests(HandoffFixture):
    def test_a_handoff_record_carries_no_secret_and_no_scope_body(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        text = json.dumps(self.handoffs()[0])
        for forbidden in ("Authorization", "Bearer", "assetsCollection",
                          "requiredSkills", "/var/lib"):
            self.assertNotIn(forbidden, text)

    def test_every_handoff_file_is_owner_only(self):
        self.accept(self.a0())
        self.accept(self.a1())
        for state in (handoff.PREPARED_DIRECTORY, handoff.COMMITTED_DIRECTORY):
            path = handoff.directory(self.measurement, state=state)
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o700)
            for entry in path.glob("*.json"):
                self.assertEqual(stat.S_IMODE(entry.lstat().st_mode) & 0o077, 0)

    def test_the_record_schema_is_closed(self):
        self.accept(self.a0())
        self.accept(self.a1())
        self.assertEqual(set(self.handoffs()[0]), set(handoff.RECORD_FIELDS))

    def test_a_corrupt_record_is_refused_not_ignored(self):
        self.accept(self.a0())
        self.accept(self.a1())
        entry = next(handoff.directory(
            self.measurement, state=handoff.COMMITTED_DIRECTORY).glob("*.json"))
        entry.write_text('{"handoff_schema_version": 1}')
        with self.assertRaises(handoff.HandoffError):
            handoff.read_all(self.measurement)

    def test_retention_is_bounded_and_never_by_consumer_read(self):
        """Test the signature, not the prose that explains it."""

        import inspect
        self.assertLessEqual(handoff.MAX_HANDOFF_RECORDS, 1000)
        parameters = set(inspect.signature(handoff.prune).parameters)
        self.assertEqual(parameters, {"state_root", "acknowledged"})
        # The producer cannot see consumer state at all.
        self.assertNotIn("acknowledged",
                         [p.name for p in Path(handoff.__file__).parents])
        self.accept(self.a0())
        self.accept(self.a1())
        self.consume()
        # Consuming does not remove the record; only the bound does.
        self.assertEqual(len(self.handoffs()), 1)

    def test_pruning_removes_only_acknowledged_records(self):
        self.accept(self.a0())
        for artifact in (self.a1(), self.a2(), self.a3()):
            self.accept(artifact)
        self.assertEqual(len(self.handoffs()), 3)
        self.assertEqual(handoff.prune(self.measurement, acknowledged=set()), 0)
        self.assertEqual(len(self.handoffs()), 3)
        acknowledged = {self.handoffs()[0]["transition_id"]}
        self.assertEqual(
            handoff.prune(self.measurement, acknowledged=acknowledged), 1)
        self.assertEqual([r["program_transition_seq"] for r in self.handoffs()],
                         [2, 3])

    def test_pruning_refuses_an_implicit_policy(self):
        import inspect
        parameter = inspect.signature(handoff.prune).parameters["acknowledged"]
        self.assertIs(parameter.default, inspect.Parameter.empty)
        with self.assertRaises(handoff.HandoffError):
            handoff.prune(self.measurement, acknowledged=["not-a-set"])

    def test_the_producer_sequence_is_not_the_consumer_sequence(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        self.consume()
        producer = self.handoffs()[0]["program_transition_seq"]
        consumer_seq = self.records()[0]["occurrence_seq"]
        self.assertEqual(producer, 1)
        self.assertEqual(consumer_seq, 1)
        # They coincide here by accident; the fields are distinct by contract.
        self.assertNotIn("occurrence_seq", handoff.RECORD_FIELDS)
        self.assertIn("program_transition_seq", handoff.RECORD_FIELDS)

    def test_the_handoff_module_makes_no_request_and_sends_nothing(self):
        text = Path(handoff.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("import urllib", "import socket", "subprocess",
                          "telegram", "sendMessage"):
            self.assertNotIn(forbidden, code)


class CapacityTests(HandoffFixture):
    """A thousand and five unconsumed transitions lost the oldest five."""

    def fill(self, total):
        previous = self.a0()
        for index in range(total):
            current = self.scope(
                [one("https://a.example", IDS[0])] +
                [one("https://x%d.example" % step,
                     "%08d-9999-9999-9999-999999999999" % step)
                 for step in range(index + 1)], VERSIONS[0])
            record = handoff.build_record(
                program_id=UUID_A,
                program_key=alert.canonical_program_key(UUID_A),
                account_alias=ALIAS, previous_scope=previous,
                current_scope=current,
                delta=alert.compute_delta(previous, current),
                program={"name": "A", "handle": "a",
                         "confidentiality_level": "Public", "status": "Open"},
                provenance={}, sequence=index + 1, program_sequence=index + 1)
            handoff.publish(self.measurement, record)
            handoff.commit(self.measurement, record["transition_id"])
            previous = current

    def test_an_unconsumed_transition_is_never_silently_pruned(self):
        self.fill(20)
        oldest = self.handoffs()[0]["transition_id"]
        self.assertEqual(handoff.prune(self.measurement, acknowledged=set()), 0)
        self.assertIn(oldest, {r["transition_id"] for r in self.handoffs()})

    def test_capacity_is_reached_explicitly_and_nothing_is_dropped(self):
        self.fill(handoff.MAX_HANDOFF_RECORDS)
        oldest = self.handoffs()[0]["transition_id"]
        self.assertEqual(handoff.count(self.measurement),
                         handoff.MAX_HANDOFF_RECORDS)
        with self.assertRaises(handoff.HandoffCapacityExhausted):
            handoff.record_transition(
                self.measurement, program_id=UUID_A,
                program_key=alert.canonical_program_key(UUID_A),
                account_alias=ALIAS, previous_scope=self.a0(),
                current_scope=self.a1(),
                delta=alert.compute_delta(self.a0(), self.a1()),
                program={}, provenance={})
        # Nothing was dropped to make room.
        self.assertEqual(handoff.count(self.measurement),
                         handoff.MAX_HANDOFF_RECORDS)
        self.assertIn(oldest, {r["transition_id"] for r in self.handoffs()})

    def test_at_capacity_the_rotation_is_held_so_evidence_survives(self):
        """Rotating without recording would overwrite the only comparison."""

        self.accept(self.a0())
        self.fill(handoff.MAX_HANDOFF_RECORDS)
        stored_before = json.loads(
            (self.measurement / "scope" / f"{UUID_A}.json").read_text())
        with self.assertRaises(handoff.HandoffCapacityExhausted):
            handoff.record_transition(
                self.measurement, program_id=UUID_A,
                program_key=alert.canonical_program_key(UUID_A),
                account_alias=ALIAS, previous_scope=self.a0(),
                current_scope=self.a1(),
                delta=alert.compute_delta(self.a0(), self.a1()),
                program={}, provenance={})
        after = json.loads(
            (self.measurement / "scope" / f"{UUID_A}.json").read_text())
        self.assertEqual(stored_before["semantic_sha256"],
                         after["semantic_sha256"])

    def test_acknowledged_records_free_capacity(self):
        self.fill(5)
        acknowledged = {r["transition_id"] for r in self.handoffs()[:2]}
        self.assertEqual(
            handoff.prune(self.measurement, acknowledged=acknowledged), 2)
        self.assertEqual(handoff.count(self.measurement), 3)


class SequenceHighWaterTests(HandoffFixture):
    """Pruning must not make a used sequence look free.

    The per-programme sequence is what separates a recurrence from a replay,
    and it was derived only from records that still existed -- so the one
    operation whose job is to remove them could hand a returning target the
    identity of the transition that first brought it.
    """

    def key(self):
        return alert.canonical_program_key(UUID_A)

    def released(self, record):
        return handoff.prune(self.measurement,
                             acknowledged={record["transition_id"]})

    def test_a_recurrence_after_pruning_takes_the_next_sequence(self):
        self.accept(self.a0())
        first = self.accept(self.a1())          # b arrives
        self.assertEqual(self.released(first), 1)
        second = self.accept(self.a0())         # b leaves
        self.assertEqual(self.released(second), 1)
        third = self.accept(self.a1())          # b returns

        self.assertEqual([first["program_transition_seq"],
                          second["program_transition_seq"],
                          third["program_transition_seq"]], [1, 2, 3])
        self.assertNotEqual(third["transition_id"], first["transition_id"])
        self.assertEqual(len({first["transition_id"], second["transition_id"],
                              third["transition_id"]}), 3)

    def test_the_comparison_really_is_the_same_one_that_collided(self):
        """Without this, the test above could pass for the wrong reason."""

        self.accept(self.a0())
        first = self.accept(self.a1())
        self.released(first)
        self.released(self.accept(self.a0()))
        third = self.accept(self.a1())
        for field in ("previous_artifact_digest", "current_artifact_digest",
                      "previous_targeting_digest", "current_targeting_digest"):
            self.assertEqual(third[field], first[field])

    def test_two_programmes_count_independently(self):
        other = "99999999-1111-2222-3333-444444444444"
        self.assertEqual(handoff.read_high_water(self.measurement, self.key()), 0)
        self.assertEqual(
            handoff.read_high_water(self.measurement,
                                    alert.canonical_program_key(other)), 0)
        handoff.advance_high_water(self.measurement, self.key(), 4)
        self.assertEqual(handoff.read_high_water(self.measurement, self.key()), 4)
        self.assertEqual(
            handoff.read_high_water(self.measurement,
                                    alert.canonical_program_key(other)), 0)

    def test_advancing_is_monotonic_and_idempotent(self):
        handoff.advance_high_water(self.measurement, self.key(), 3)
        path = handoff._high_water_path(self.measurement, self.key())
        before = path.read_bytes()
        for sequence in (1, 2, 3):
            self.assertEqual(
                handoff.advance_high_water(self.measurement, self.key(),
                                           sequence), 3)
            self.assertEqual(path.read_bytes(), before)
        self.assertEqual(
            handoff.advance_high_water(self.measurement, self.key(), 4), 4)
        self.assertEqual(handoff.read_high_water(self.measurement, self.key()), 4)

    def test_repeating_a_prune_costs_nothing(self):
        self.accept(self.a0())
        record = self.accept(self.a1())
        self.assertEqual(self.released(record), 1)
        for _ in range(3):
            self.assertEqual(self.released(record), 0)
        self.assertEqual(handoff.read_high_water(self.measurement, self.key()),
                         record["program_transition_seq"])

    def test_a_failed_high_water_write_deletes_nothing(self):
        """Fail closed: the record outlives a high water that did not land."""

        self.accept(self.a0())
        record = self.accept(self.a1())
        committed = (handoff.directory(self.measurement,
                                       state=handoff.COMMITTED_DIRECTORY)
                     / f"{record['transition_id']}.json")
        self.assertTrue(committed.exists())

        original = handoff.advance_high_water

        def refuse(*args, **kwargs):
            raise handoff.HandoffError("high water is unwritable")

        handoff.advance_high_water = refuse
        try:
            with self.assertRaises(handoff.HandoffError):
                self.released(record)
        finally:
            handoff.advance_high_water = original

        self.assertTrue(committed.exists())
        self.assertEqual(handoff.read_high_water(self.measurement, self.key()), 0)
        # And finishing it later works, exactly once.
        self.assertEqual(self.released(record), 1)
        self.assertFalse(committed.exists())

    def test_a_corrupt_high_water_fails_closed(self):
        handoff.advance_high_water(self.measurement, self.key(), 2)
        path = handoff._high_water_path(self.measurement, self.key())
        for payload in (b"{not json",
                        b'{"program_transition_seq": 0,'
                        b'"program_key": "intigriti:x",'
                        b'"high_water_schema_version": 1}',
                        b'{"high_water_schema_version": 9,'
                        b'"program_key": "%s",'
                        b'"program_transition_seq": 2}' % self.key().encode()):
            path.write_bytes(payload)
            with self.assertRaises(handoff.HandoffError):
                handoff.read_high_water(self.measurement, self.key())

    def test_a_foreign_program_key_is_refused(self):
        with self.assertRaises(handoff.HandoffError):
            handoff.read_high_water(self.measurement, "bugcrowd:acme")
        with self.assertRaises(handoff.HandoffError):
            handoff.advance_high_water(self.measurement, "not-a-key", 1)


class SchemaVersionTests(HandoffFixture):
    """v1 is read forever; v2 is the only thing written.

    The version is not a shape here -- both carry the same nineteen fields --
    it declares which algorithm produced the identities inside ``transitions``.
    That is exactly why it is load-bearing: nothing in the shape can tell a
    legacy record from a generic one.
    """

    def legacy_record(self):
        """A version 1 record as the pre-cutover producer wrote one.

        Built by hand rather than copied from production so the fixture
        carries no real programme or target, and rewritten to the legacy
        identity algorithm the historical helpers still describe.
        """

        self.accept(self.a0())
        record = self.accept(self.a1())
        self.assertIsNotNone(record)
        legacy = dict(record, handoff_schema_version=1)
        transitions = []
        for transition in record["transitions"]:
            subject = alert._legacy_semantic_subject_id(
                transition["program_key"], transition["asset_type"],
                transition["value"])
            transitions.append(dict(
                transition, semantic_subject_id=subject,
                transition_signature=alert._legacy_transition_signature(
                    subject, transition["fact_type"],
                    transition["old_status"], transition["new_status"])))
        legacy["transitions"] = transitions
        return legacy

    def write(self, record):
        path = (handoff.directory(self.measurement, create=True,
                                  state=handoff.COMMITTED_DIRECTORY)
                / f"{record['transition_id']}.json")
        path.write_bytes(handoff._canonical(record))
        return path

    # ------------------------------------------------------------ v1 reading

    def test_a_version_one_record_still_parses(self):
        record = self.legacy_record()
        path = self.write(record)
        read = handoff.read_record(path)
        self.assertEqual(read["handoff_schema_version"], 1)
        self.assertEqual(set(read), set(handoff.RECORD_FIELDS))
        self.assertEqual(read, record)

    def test_reading_a_version_one_record_does_not_rewrite_it(self):
        path = self.write(self.legacy_record())
        before = path.read_bytes()
        handoff.read_record(path)
        handoff.read_all(self.measurement)
        self.assertEqual(path.read_bytes(), before)

    def test_the_legacy_helpers_reproduce_legacy_identity(self):
        record = self.legacy_record()
        for transition in record["transitions"]:
            subject = alert._legacy_semantic_subject_id(
                transition["program_key"], transition["asset_type"],
                transition["value"])
            self.assertEqual(subject, transition["semantic_subject_id"])
            self.assertEqual(
                alert._legacy_transition_signature(
                    subject, transition["fact_type"],
                    transition["old_status"], transition["new_status"]),
                transition["transition_signature"])
            # And the generic core disagrees, which is the whole point.
            self.assertNotEqual(
                subject,
                alert.semantic_subject_id(transition["program_key"],
                                          transition["asset_type"],
                                          transition["value"]))

    # ------------------------------------------------------------ v2 writing

    def test_a_new_record_is_written_as_version_two(self):
        self.accept(self.a0())
        record = self.accept(self.a1())
        self.assertEqual(record["handoff_schema_version"], 2)
        self.assertEqual(set(record), set(handoff.RECORD_FIELDS))
        self.assertEqual(len(handoff.RECORD_FIELDS), 19)
        self.assertNotIn("identity_generation", record)

    def test_a_new_record_carries_generic_identity(self):
        self.accept(self.a0())
        record = self.accept(self.a1())
        for transition in record["transitions"]:
            self.assertEqual(
                transition["semantic_subject_id"],
                alert.semantic_subject_id(transition["program_key"],
                                          transition["asset_type"],
                                          transition["value"]))
            self.assertNotEqual(
                transition["semantic_subject_id"],
                alert._legacy_semantic_subject_id(transition["program_key"],
                                                  transition["asset_type"],
                                                  transition["value"]))

    def test_an_unknown_schema_version_fails_closed(self):
        self.accept(self.a0())
        record = self.accept(self.a1())
        for version in (0, 3, "2", None):
            path = self.write(dict(record, handoff_schema_version=version))
            with self.assertRaises(handoff.HandoffError) as raised:
                handoff.read_record(path)
            self.assertIn("version", str(raised.exception))

    def test_a_field_set_mismatch_still_fails_closed(self):
        self.accept(self.a0())
        record = self.accept(self.a1())
        broken = dict(record)
        broken.pop("provenance")
        path = self.write(broken)
        with self.assertRaises(handoff.HandoffError):
            handoff.read_record(path)

    def test_both_versions_are_readable_side_by_side(self):
        self.write(self.legacy_record())
        self.accept(self.a2())
        versions = sorted(row["handoff_schema_version"]
                          for row in handoff.read_all(self.measurement))
        self.assertEqual(versions, [1, 2])


class CutoverTests(HandoffFixture):
    def test_existing_handoffs_are_adopted_without_emitting(self):
        self.accept(self.a0())
        self.accept(self.a1())
        self.accept(self.a2())
        self.assertEqual(len(self.handoffs()), 2)
        summary, previews = consumer.run_cycle(
            measurement_root=self.measurement, dry_run_root=self.dry,
            now=1787000000)
        self.assertTrue(summary["cutover_adopted_this_run"])
        self.assertEqual(summary[consumer.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(previews, [])
        self.assertEqual(self.records(), [])

    def test_a_handoff_after_cutover_is_consumed(self):
        self.accept(self.a0())
        self.prime()
        self.accept(self.a1())
        self.assertEqual(self.consume(), 1)


if __name__ == "__main__":
    unittest.main()
