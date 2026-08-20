#!/usr/bin/env python3

"""Durable delivery ledger for Intigriti.  Zero network, zero transport.

The cases here are the ones that decide whether a real targeting change can be
owed to somebody and still arrive: a crash between the two writes, a retry of
the same fact, a target that leaves and comes back, and a record somebody
edited.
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

import provider_delivery_gate as gate  # noqa: E402
import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_alert as alert  # noqa: E402
import provider_intigriti_delivery as ledger  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_A, ASSET_B, UUID_A, VERSION_A, VERSION_B, asset,
    scope_document,
)

PROGRAM = {"name": "Acme Programme", "handle": "acme",
           "confidentiality_level": "Registered"}


def one(value="https://a.example", tier="Tier 1", asset_id=ASSET_A,
        kind="Url"):
    return asset(asset_id=asset_id, endpoint=value, type_value=kind, tier=tier)


class LedgerFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-intigriti-led.")
        self.root = Path(self._temporary.name)
        os.chmod(self.root, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def key(self):
        return alert.canonical_program_key(UUID_A)

    def scope(self, assets, version=VERSION_A):
        document = scope_document(program_id=UUID_A, version_id=version,
                                  assets=assets)
        document["status"] = {"id": 1, "value": "Open"}
        return api.build_scope(document, program_id=UUID_A,
                               account_alias=ALIAS)

    def transitions(self, before, after):
        return alert.plan_occurrences(
            alert.compute_delta(self.scope(before),
                                self.scope(after, VERSION_B)), self.key())

    def only(self, before, after):
        planned = self.transitions(before, after)
        self.assertEqual(len(planned), 1)
        return planned[0]

    def added(self, value="https://b.example", asset_id=ASSET_B):
        return self.only([one()], [one(), one(value=value, asset_id=asset_id)])

    def removed(self, value="https://b.example", asset_id=ASSET_B):
        return self.only([one(), one(value=value, asset_id=asset_id)], [one()])

    def submit(self, transition):
        return ledger.submit(self.root, transition, program=PROGRAM)

    def deliveries(self):
        return sorted((self.root / ledger.STATE_NAMESPACE
                       / ledger.DELIVERY_DIRECTORY).rglob("*.json"))

    def records(self):
        return [json.loads(path.read_text()) for path in self.deliveries()]


class AdmissionTests(LedgerFixture):
    def test_a_first_fact_opens_occurrence_one_as_pending(self):
        decision = self.submit(self.added())
        self.assertEqual(decision["outcome"], ledger.OUTCOME_OPENED)
        self.assertTrue(decision["delivery_created"])
        self.assertEqual(decision["occurrence_seq"], 1)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.records()[0]["status"], ledger.STATUS_PENDING)
        self.assertEqual(self.records()[0]["occurrence_seq"], 1)

    def test_the_same_fact_again_opens_nothing(self):
        first = self.submit(self.added())
        second = self.submit(self.added())
        self.assertEqual(second["outcome"], ledger.OUTCOME_REPEATED)
        self.assertFalse(second["delivery_created"])
        self.assertEqual(second["occurrence_seq"], 1)
        self.assertEqual(second["occurrence_id"], first["occurrence_id"])
        self.assertEqual(len(self.deliveries()), 1)

    def test_add_remove_add_opens_three_occurrences_on_one_subject(self):
        """The third shares a signature with the first and is still new.

        What makes it new is that the last thing this subject did was leave.
        """

        self.submit(self.added())
        self.submit(self.removed())
        self.submit(self.added())
        subject = alert.semantic_subject_id(self.key(), "Url",
                                            "https://b.example")
        sequences = sorted(
            int(path.stem) for path in
            (self.root / ledger.STATE_NAMESPACE / ledger.DELIVERY_DIRECTORY
             / subject).glob("*.json"))
        self.assertEqual(sequences, [1, 2, 3])
        state = ledger.read_subject(self.root, subject)
        self.assertEqual(state["occurrence_seq"], 3)

    def test_two_subjects_count_independently(self):
        self.submit(self.added())
        self.submit(self.only(
            [one()],
            [one(), one(value="https://c.example",
                        asset_id="11111111-3434-5656-7878-909090909090")]))
        subjects = {record["semantic_subject_id"] for record in self.records()}
        self.assertEqual(len(subjects), 2)
        self.assertEqual([record["occurrence_seq"] for record in self.records()],
                         [1, 1])

    def test_an_unrepresentable_transition_is_refused(self):
        untiered = dict(one(), tier=None)
        transition = self.only([untiered], [one(tier="Tier 1")])
        self.assertFalse(transition["deliverable"])
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.submit(transition)
        self.assertEqual(self.deliveries(), [])


class CrashTests(LedgerFixture):
    """The window between the delivery write and the subject write."""

    def orphan(self):
        """A delivery that outlived the subject write that should follow it."""

        transition = self.added()
        record = ledger.delivery_record(transition, PROGRAM, occurrence_seq=1,
                                        status=ledger.STATUS_PENDING)
        ledger.write_delivery(self.root, record)
        return transition, record

    def test_recovery_reconstructs_the_same_occurrence(self):
        transition, record = self.orphan()
        subject = transition["semantic_subject_id"]
        self.assertEqual(ledger.read_subject(self.root, subject)["occurrence_seq"],
                         0)
        decision = self.submit(transition)
        self.assertEqual(decision["outcome"], ledger.OUTCOME_REPEATED)
        self.assertTrue(decision["recovered_orphan"])
        self.assertEqual(decision["occurrence_id"], record["occurrence_id"])
        self.assertEqual(len(self.deliveries()), 1)

    def test_recovery_does_not_open_a_second_sequence_one(self):
        transition, _ = self.orphan()
        self.submit(transition)
        subject = transition["semantic_subject_id"]
        self.assertEqual(
            sorted(int(path.stem) for path in
                   (self.root / ledger.STATE_NAMESPACE
                    / ledger.DELIVERY_DIRECTORY / subject).glob("*.json")),
            [1])

    def test_a_different_fact_after_recovery_takes_the_next_sequence(self):
        transition, _ = self.orphan()
        self.submit(transition)          # recovers, repeats
        decision = self.submit(self.removed())
        self.assertEqual(decision["outcome"], ledger.OUTCOME_OPENED)
        self.assertEqual(decision["occurrence_seq"], 2)

    def test_repeated_recovery_is_idempotent(self):
        transition, record = self.orphan()
        subject = transition["semantic_subject_id"]
        state = ledger.new_subject_state(subject)
        first = ledger.recover_subject(self.root, subject, state)
        second = ledger.recover_subject(self.root, subject, first)
        third = ledger.recover_subject(self.root, subject, second)
        self.assertEqual(first, second)
        self.assertEqual(second, third)
        self.assertEqual(first["occurrence_seq"], 1)
        self.assertEqual(first["last_transition_signature"],
                         record["transition_signature"])

    def test_an_out_of_sequence_orphan_is_refused(self):
        transition = self.added()
        record = ledger.delivery_record(transition, PROGRAM, occurrence_seq=5,
                                        status=ledger.STATUS_PENDING)
        state = ledger.new_subject_state(transition["semantic_subject_id"])
        with self.assertRaises(ledger.IntigritiDeliveryError):
            ledger.reconstruct_subject(state, record)

    def test_pending_survives_a_restart(self):
        self.submit(self.added())
        # Nothing in memory: a fresh read of the same durable root.
        owed = ledger.pending(self.root)
        self.assertEqual(len(owed), 1)
        self.assertEqual(owed[0]["status"], ledger.STATUS_PENDING)
        self.assertEqual(owed[0]["occurrence_seq"], 1)


class StatusTests(LedgerFixture):
    def test_pending_moves_to_sent(self):
        self.submit(self.added())
        record = ledger.pending(self.root)[0]
        ledger.mark_sent(self.root, record)
        stored = ledger.read_delivery(self.root, record["semantic_subject_id"],
                                      record["occurrence_seq"])
        self.assertEqual(stored["status"], ledger.STATUS_SENT)
        self.assertEqual(ledger.pending(self.root), [])

    def test_marking_sent_again_is_idempotent(self):
        self.submit(self.added())
        record = ledger.pending(self.root)[0]
        ledger.mark_sent(self.root, record)
        path = self.deliveries()[0]
        before = path.read_bytes()
        ledger.mark_sent(self.root, ledger.read_delivery(
            self.root, record["semantic_subject_id"],
            record["occurrence_seq"]))
        self.assertEqual(path.read_bytes(), before)

    def test_sent_never_returns_to_pending(self):
        self.submit(self.added())
        record = ledger.pending(self.root)[0]
        ledger.mark_sent(self.root, record)
        with self.assertRaises(ledger.IntigritiDeliveryError):
            ledger.write_delivery(self.root,
                                  dict(record, status=ledger.STATUS_PENDING))

    def test_an_unsupported_status_is_refused(self):
        self.submit(self.added())
        record = ledger.pending(self.root)[0]
        with self.assertRaises(ledger.IntigritiDeliveryError):
            ledger.write_delivery(self.root, dict(record, status="DELIVERED"))

    def test_one_sequence_cannot_hold_two_occurrences(self):
        self.submit(self.added())
        other = self.removed()
        clash = ledger.delivery_record(other, PROGRAM, occurrence_seq=1,
                                       status=ledger.STATUS_PENDING)
        clash["semantic_subject_id"] = ledger.pending(
            self.root)[0]["semantic_subject_id"]
        with self.assertRaises(ledger.IntigritiDeliveryError):
            ledger.write_delivery(self.root, clash)


class CorruptionTests(LedgerFixture):
    """A record nobody can prove is never delivered."""

    def setUp(self):
        super().setUp()
        decision = self.submit(self.added())
        self.path = self.deliveries()[0]
        self.address = (json.loads(self.path.read_text())[
            "semantic_subject_id"], decision["occurrence_seq"])

    def stored(self):
        return self.path

    def rewrite(self, path, record):
        path.write_bytes(json.dumps(record, sort_keys=True,
                                    separators=(",", ":"),
                                    ensure_ascii=False).encode("utf-8"))

    def read(self):
        """Read at the address the record was stored under, always.

        Looking it up by whatever the tampered body now claims would be reading
        somewhere else entirely, which proves nothing about this record.
        """

        return ledger.read_delivery(self.root, *self.address)

    def test_a_tampered_subject_fails_closed(self):
        record = json.loads(self.path.read_text())
        self.rewrite(self.path, dict(record, semantic_subject_id="0" * 64))
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_a_tampered_asset_value_fails_closed(self):
        record = json.loads(self.path.read_text())
        self.rewrite(self.path, dict(record,
                                canonical_asset_value="https://evil.example"))
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_a_tampered_occurrence_id_fails_closed(self):
        record = json.loads(self.path.read_text())
        self.rewrite(self.path, dict(record, occurrence_id="f" * 64))
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_an_unknown_schema_version_fails_closed(self):
        record = json.loads(self.path.read_text())
        self.rewrite(self.path, dict(record, delivery_schema_version=2))
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_a_missing_field_fails_closed(self):
        record = json.loads(self.path.read_text())
        record.pop("scope_effect")
        self.rewrite(self.path, record)
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_an_unreviewed_scope_effect_fails_closed(self):
        record = json.loads(self.path.read_text())
        self.rewrite(self.path, dict(record, scope_effect="probably_fine"))
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_a_foreign_provider_fails_closed(self):
        record = json.loads(self.path.read_text())
        self.rewrite(self.path, dict(record, provider="bugcrowd"))
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()

    def test_a_record_that_is_not_json_fails_closed(self):
        self.path.write_bytes(b"{not json")
        with self.assertRaises(ledger.IntigritiDeliveryError):
            self.read()


class SemanticPreservationTests(LedgerFixture):
    """The record has to outlive the evidence it came from."""

    def stored(self, transition):
        """The record this submission opened, not whichever sorts first."""

        decision = self.submit(transition)
        return ledger.read_delivery(self.root,
                                    transition["semantic_subject_id"],
                                    decision["occurrence_seq"])

    def test_the_record_carries_the_scope_effect(self):
        cases = {
            alert.SCOPE_EFFECT_NOT_APPLICABLE: self.added(),
            alert.SCOPE_EFFECT_UNCHANGED: self.only([one(tier="Tier 1")],
                                                    [one(tier="Tier 3")]),
            alert.SCOPE_EFFECT_ENTERED: self.only(
                [one(tier=api.OUT_OF_SCOPE_TIER)], [one(tier="Tier 1")]),
        }
        for effect, transition in cases.items():
            self.assertEqual(transition["scope_effect"], effect)
            self.assertEqual(self.stored(transition)["scope_effect"], effect)

    def test_the_record_renders_without_the_handoff_or_the_scopes(self):
        record = self.stored(self.only([one(tier="Tier 1")],
                                       [one(tier="Tier 3")]))
        text = alert.render_occurrence(
            ledger.as_transition(record),
            program_name=record["program_name"],
            program_handle=record["program_handle"],
            confidentiality_level=record["confidentiality_level"])
        self.assertIn(alert.OCC_TIER_SCOPE_UNCHANGED, text)
        self.assertIn("Acme Programme", text)
        self.assertIn("https://a.example", text)

    def test_an_unresolved_tier_record_still_renders_unresolved(self):
        record = self.stored(self.only([one(tier="Tier 4")],
                                       [one(tier="Tier 5")]))
        text = alert.render_occurrence(
            ledger.as_transition(record), program_name="Acme Programme",
            program_handle="acme", confidentiality_level="Registered")
        self.assertIn("scope effect unknown", text)
        for forbidden in ("entered scope", "left scope", "in scope",
                          "out of scope"):
            self.assertNotIn(forbidden, text.lower())

    def test_the_record_carries_no_bugcrowd_shaped_context(self):
        record = self.stored(self.added())
        for absent in ("program_slug", "program_url", "witnessed_sources",
                       "witnessed_accounts", "first_source",
                       "first_source_event_id", "source_generation"):
            self.assertNotIn(absent, record)
        self.assertEqual(record["program_handle"], "acme")


class IdentityTests(LedgerFixture):
    def test_the_stored_identity_is_the_generic_core(self):
        self.submit(self.added())
        record = ledger.pending(self.root)[0]
        item = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                         canonical_program_key=record["canonical_program_key"],
                         asset_type=record["asset_type"],
                         canonical_value=record["canonical_asset_value"],
                         fact_type=record["fact_type"],
                         old_state=record["old_scope_status"],
                         new_state=record["new_scope_status"])
        subject = gate.semantic_subject_id(item)
        signature = gate.transition_signature(item)
        self.assertEqual(record["semantic_subject_id"], subject)
        self.assertEqual(record["transition_signature"], signature)
        self.assertEqual(record["occurrence_id"],
                         gate.occurrence_id(subject, 1, signature))

    def test_no_second_identity_algorithm_lives_here(self):
        source = Path(ledger.__file__).read_text(encoding="utf-8")
        for forbidden in ("hashlib", "sha256", "_legacy_"):
            self.assertNotIn(forbidden, source)


class IsolationTests(LedgerFixture):
    def test_the_ledger_sends_nothing_and_has_no_transport(self):
        source = Path(ledger.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in source.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("import urllib", "import socket", "import http",
                          "subprocess", "urlopen(", "telegram", "requests"):
            self.assertNotIn(forbidden, code)

    def test_state_is_owner_only(self):
        self.submit(self.added())
        for path in (self.root / ledger.STATE_NAMESPACE).rglob("*"):
            mode = stat.S_IMODE(path.lstat().st_mode)
            self.assertEqual(mode & 0o077, 0, path)

    def test_a_relative_root_is_refused(self):
        with self.assertRaises(ledger.IntigritiDeliveryError):
            ledger.submit(Path("relative/root"), self.added(), program=PROGRAM)


if __name__ == "__main__":
    unittest.main()
