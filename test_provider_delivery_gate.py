#!/usr/bin/env python3

"""Provider-neutral gate core and the Intigriti adapter.  Zero network.

No live gate writes: every submission here is offline and synthetic.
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

import provider_bugcrowd_reconcile as legacy  # noqa: E402
import provider_delivery_gate as gate  # noqa: E402
import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_alert as alert  # noqa: E402
import provider_intigriti_gate_adapter as adapter  # noqa: E402
import provider_intigriti_handoff as handoff  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_A, ASSET_B, UUID_A, asset, scope_document,
)

BUGCROWD_KEY = "bugcrowd:https://bugcrowd.com/engagements/acme"
INTIGRITI_KEY = f"intigriti:{UUID_A}"


class BugcrowdCompatibilityTests(unittest.TestCase):
    """Thirteen live occurrences exist.  Their identities must not move."""

    CASES = (
        ("url", "https://a.example", legacy.FACT_SCOPE_ADDED, None, "in_scope"),
        ("url", "https://a.example", legacy.FACT_SCOPE_REMOVED, "in_scope", None),
        ("wildcard", "*.b.example", legacy.FACT_SCOPE_STATUS_CHANGED,
         "in_scope", "out_of_scope"),
        ("other", "com.example.app", legacy.FACT_SCOPE_ADDED, None,
         "out_of_scope"),
    )

    def pair(self, kind, value, fact_type, old, new):
        old_fact = legacy.fact(
            canonical_key=BUGCROWD_KEY, asset_type=kind, canonical_value=value,
            fact_type=fact_type, old_status=old, new_status=new, source="public")
        new_fact = gate.fact(
            provider=gate.PROVIDER_BUGCROWD, canonical_program_key=BUGCROWD_KEY,
            asset_type=kind, canonical_value=value, fact_type=fact_type,
            old_state=old, new_state=new)
        return old_fact, new_fact

    def test_subject_ids_are_unchanged(self):
        for case in self.CASES:
            old_fact, new_fact = self.pair(*case)
            self.assertEqual(legacy.semantic_subject_id(old_fact),
                             gate.semantic_subject_id(new_fact))

    def test_transition_signatures_are_unchanged(self):
        for case in self.CASES:
            old_fact, new_fact = self.pair(*case)
            self.assertEqual(legacy.transition_signature(old_fact),
                             gate.transition_signature(new_fact))

    def test_occurrence_ids_are_unchanged_at_every_sequence(self):
        for case in self.CASES:
            old_fact, new_fact = self.pair(*case)
            for sequence in (1, 2, 3, 17):
                self.assertEqual(
                    legacy.occurrence_id(legacy.semantic_subject_id(old_fact),
                                         sequence,
                                         legacy.transition_signature(old_fact)),
                    gate.occurrence_id(gate.semantic_subject_id(new_fact),
                                       sequence,
                                       gate.transition_signature(new_fact)))

    def test_the_hashed_key_sets_are_identical(self):
        self.assertEqual(set(legacy.SUBJECT_KEY_FIELDS),
                         set(gate.SUBJECT_KEY_FIELDS))
        self.assertEqual(set(legacy.SIGNATURE_KEY_FIELDS),
                         set(gate.SIGNATURE_KEY_FIELDS))
        self.assertEqual(legacy.OCCURRENCE_SCHEMA_VERSION,
                         gate.OCCURRENCE_SCHEMA_VERSION)

    def test_recurrence_semantics_are_unchanged(self):
        """ADD -> REMOVE -> ADD is still three distinct occurrences."""

        added = gate.fact(provider=gate.PROVIDER_BUGCROWD,
                          canonical_program_key=BUGCROWD_KEY, asset_type="url",
                          canonical_value="https://a.example",
                          fact_type=gate.FACT_ASSET_ADDED, new_state="in_scope")
        removed = gate.fact(provider=gate.PROVIDER_BUGCROWD,
                            canonical_program_key=BUGCROWD_KEY, asset_type="url",
                            canonical_value="https://a.example",
                            fact_type=gate.FACT_ASSET_REMOVED,
                            old_state="in_scope")
        subject = gate.semantic_subject_id(added)
        self.assertEqual(subject, gate.semantic_subject_id(removed))
        ids = {
            gate.occurrence_id(subject, 1, gate.transition_signature(added)),
            gate.occurrence_id(subject, 2, gate.transition_signature(removed)),
            gate.occurrence_id(subject, 3, gate.transition_signature(added)),
        }
        self.assertEqual(len(ids), 3)

    def test_provenance_is_absent_from_identity(self):
        """Two sources witnessing one happening must agree on what it is."""

        for source in ("public", "auth"):
            item = legacy.fact(canonical_key=BUGCROWD_KEY, asset_type="url",
                               canonical_value="https://a.example",
                               fact_type=legacy.FACT_SCOPE_ADDED,
                               new_status="in_scope", source=source)
            self.assertNotIn("source", gate.SUBJECT_KEY_FIELDS)
            self.assertNotIn("source", gate.SIGNATURE_KEY_FIELDS)
            self.assertEqual(gate.semantic_subject_id(item),
                             gate.semantic_subject_id(
                                 dict(item, provenance={"source": "other"})))


class CapabilityTests(unittest.TestCase):
    def test_bugcrowd_may_not_submit_a_tier_fact(self):
        with self.assertRaises(gate.GateError):
            gate.fact(provider=gate.PROVIDER_BUGCROWD,
                      canonical_program_key=BUGCROWD_KEY, asset_type="url",
                      canonical_value="https://a.example",
                      fact_type=gate.FACT_ASSET_TIER_CHANGED,
                      old_state="Tier 1", new_state="Tier 3")

    def test_bugcrowd_may_not_claim_undetermined(self):
        with self.assertRaises(gate.GateError):
            gate.fact(provider=gate.PROVIDER_BUGCROWD,
                      canonical_program_key=BUGCROWD_KEY, asset_type="url",
                      canonical_value="https://a.example",
                      fact_type=gate.FACT_ASSET_STATUS_CHANGED,
                      old_state="in_scope", new_state="undetermined")

    def test_intigriti_may_submit_a_tier_fact(self):
        built = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                          canonical_program_key=INTIGRITI_KEY, asset_type="Url",
                          canonical_value="https://a.example",
                          fact_type=gate.FACT_ASSET_TIER_CHANGED,
                          old_state="Tier 4", new_state="Tier 5")
        self.assertEqual(built["old_scope_status"], "Tier 4")

    def test_intigriti_may_carry_undetermined(self):
        built = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                          canonical_program_key=INTIGRITI_KEY, asset_type="Url",
                          canonical_value="https://a.example",
                          fact_type=gate.FACT_ASSET_STATUS_CHANGED,
                          old_state="in_scope", new_state="undetermined")
        self.assertEqual(built["new_scope_status"], "undetermined")

    def test_an_unregistered_provider_is_refused(self):
        with self.assertRaises(gate.GateError):
            gate.fact(provider="hackerone", canonical_program_key="hackerone:x",
                      asset_type="url", canonical_value="https://a.example",
                      fact_type=gate.FACT_ASSET_ADDED, new_state="in_scope")

    def test_a_program_key_must_belong_to_its_provider(self):
        with self.assertRaises(gate.GateError):
            gate.fact(provider=gate.PROVIDER_INTIGRITI,
                      canonical_program_key=BUGCROWD_KEY, asset_type="url",
                      canonical_value="https://a.example",
                      fact_type=gate.FACT_ASSET_ADDED, new_state="in_scope")

    def test_a_change_needs_two_different_states(self):
        for fact_type in (gate.FACT_ASSET_STATUS_CHANGED,
                          gate.FACT_ASSET_TIER_CHANGED):
            with self.assertRaises(gate.GateError):
                gate.fact(provider=gate.PROVIDER_INTIGRITI,
                          canonical_program_key=INTIGRITI_KEY, asset_type="Url",
                          canonical_value="https://a.example",
                          fact_type=fact_type, old_state="Tier 1",
                          new_state="Tier 1")

    def test_the_provider_registry_is_closed(self):
        self.assertEqual(set(gate.PROVIDERS),
                         set(gate.PROVIDER_CAPABILITIES))
        self.assertEqual(sorted(gate.PROVIDERS), ["bugcrowd", "intigriti"])


class CollisionTests(unittest.TestCase):
    def test_identical_targets_of_two_providers_cannot_collide(self):
        self.assertFalse(gate.cross_provider_collision(
            BUGCROWD_KEY, INTIGRITI_KEY, asset_type="url",
            value="https://a.example"))

    def test_the_provider_is_inside_the_subject_key(self):
        self.assertIn("provider", gate.SUBJECT_KEY_FIELDS)


class AdapterFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-gate-adapter.")
        self.root = Path(self._temporary.name)
        os.chmod(self.root, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def scope(self, assets, version="aaaaaaaa-bbbb-cccc-dddd-000000000001"):
        return api.build_scope(
            scope_document(program_id=UUID_A, version_id=version, assets=assets),
            program_id=UUID_A, account_alias=ALIAS)

    def one(self, value="https://a.example", asset_id=ASSET_A, tier="Tier 1",
            kind="Url"):
        return asset(asset_id=asset_id, endpoint=value, tier=tier,
                     type_value=kind)

    def record(self, previous, current):
        delta = alert.compute_delta(previous, current)
        return handoff.build_record(
            program_id=UUID_A, program_key=INTIGRITI_KEY, account_alias=ALIAS,
            previous_scope=previous, current_scope=current, delta=delta,
            program={"name": "Acme", "handle": "acme",
                     "confidentiality_level": "Registered", "status": "Open"},
            provenance={}, sequence=1, program_sequence=1)


class AdapterMappingTests(AdapterFixture):
    def facts(self, previous, current):
        return [item["fact"]["fact_type"]
                for item in adapter.derive(self.record(previous, current))]

    def test_an_asset_add_maps_to_one_occurrence(self):
        self.assertEqual(
            self.facts(self.scope([self.one()]),
                       self.scope([self.one(),
                                   self.one("https://b.example", ASSET_B)])),
            [gate.FACT_ASSET_ADDED])

    def test_an_asset_remove_maps_to_one_occurrence(self):
        self.assertEqual(
            self.facts(self.scope([self.one(),
                                   self.one("https://b.example", ASSET_B)]),
                       self.scope([self.one()])),
            [gate.FACT_ASSET_REMOVED])

    def test_a_status_transition_maps_to_one_occurrence(self):
        self.assertEqual(
            self.facts(self.scope([self.one(tier="Tier 1")]),
                       self.scope([self.one(tier=api.OUT_OF_SCOPE_TIER)])),
            [gate.FACT_ASSET_STATUS_CHANGED])

    def test_a_tier_change_maps_to_one_occurrence(self):
        self.assertEqual(
            self.facts(self.scope([self.one(tier="Tier 1")]),
                       self.scope([self.one(tier="Tier 3")])),
            [gate.FACT_ASSET_TIER_CHANGED])

    def test_tier_four_to_five_carries_the_literal_tiers(self):
        items = adapter.derive(self.record(
            self.scope([self.one(tier="Tier 4")]),
            self.scope([self.one(tier="Tier 5")])))
        self.assertEqual(len(items), 1)
        built = items[0]["fact"]
        self.assertEqual(built["fact_type"], gate.FACT_ASSET_TIER_CHANGED)
        self.assertEqual(built["old_scope_status"], "Tier 4")
        self.assertEqual(built["new_scope_status"], "Tier 5")

    def test_a_value_replacement_maps_to_two_occurrences(self):
        items = adapter.derive(self.record(
            self.scope([self.one("https://old.example")]),
            self.scope([self.one("https://new.example")])))
        self.assertEqual(sorted(i["fact"]["fact_type"] for i in items),
                         [gate.FACT_ASSET_ADDED, gate.FACT_ASSET_REMOVED])
        self.assertEqual(len({i["semantic_subject_id"] for i in items}), 2)

    def test_a_type_replacement_maps_to_two_occurrences(self):
        items = adapter.derive(self.record(
            self.scope([self.one(kind="Url")]),
            self.scope([self.one(kind="Wildcard")])))
        self.assertEqual(len(items), 2)
        self.assertEqual(len({i["semantic_subject_id"] for i in items}), 2)

    def test_a_handoff_without_targeting_change_cannot_be_derived(self):
        unchanged = self.scope([self.one()])
        delta = alert.compute_delta(unchanged, unchanged)
        with self.assertRaises(adapter.AdapterError):
            adapter.derive({"transitions": [], "program_key": INTIGRITI_KEY,
                            "transition_id": "x",
                            "targeting_change_count":
                                delta["targeting_change_count"]})


class AcknowledgementTests(AdapterFixture):
    def replacement(self):
        return self.record(self.scope([self.one("https://old.example")]),
                           self.scope([self.one("https://new.example")]))

    def test_a_partial_acceptance_never_acknowledges_the_transition(self):
        record = self.replacement()
        keys = adapter.expected_fact_keys(record)
        self.assertEqual(len(keys), 2)
        document = adapter.record_acceptance(self.root, record, [keys[0]])
        self.assertFalse(document["complete"])
        self.assertFalse(adapter.gate_acknowledged(self.root,
                                                   record["transition_id"]))
        self.assertEqual(adapter.acknowledged_transitions(self.root), set())

    def test_the_transition_completes_only_when_every_fact_is_accepted(self):
        record = self.replacement()
        keys = adapter.expected_fact_keys(record)
        adapter.record_acceptance(self.root, record, [keys[0]])
        document = adapter.record_acceptance(self.root, record, [keys[1]])
        self.assertTrue(document["complete"])
        self.assertTrue(adapter.gate_acknowledged(self.root,
                                                  record["transition_id"]))
        self.assertEqual(adapter.acknowledged_transitions(self.root),
                         {record["transition_id"]})

    def test_acceptance_accumulates_across_a_crash(self):
        """Case A: first fact accepted, crash, retry completes the second."""

        record = self.replacement()
        keys = adapter.expected_fact_keys(record)
        adapter.record_acceptance(self.root, record, [keys[0]])
        # Retry submits both again; the first comes back as a repeat.
        document = adapter.record_acceptance(self.root, record, keys)
        self.assertTrue(document["complete"])
        self.assertEqual(sorted(document["accepted_fact_keys"]), sorted(keys))

    def test_replaying_a_complete_transition_stays_complete(self):
        """Case B: both accepted, crash before the upstream ack."""

        record = self.replacement()
        keys = adapter.expected_fact_keys(record)
        adapter.record_acceptance(self.root, record, keys)
        again = adapter.record_acceptance(self.root, record, keys)
        self.assertTrue(again["complete"])
        self.assertEqual(len(again["accepted_fact_keys"]), 2)

    def test_an_unexpected_fact_key_is_ignored(self):
        record = self.replacement()
        document = adapter.record_acceptance(self.root, record, ["not-a-fact"])
        self.assertEqual(document["accepted_fact_keys"], [])
        self.assertFalse(document["complete"])

    def test_a_single_fact_transition_completes_in_one_step(self):
        record = self.record(self.scope([self.one()]),
                             self.scope([self.one(),
                                         self.one("https://b.example",
                                                  ASSET_B)]))
        keys = adapter.expected_fact_keys(record)
        self.assertEqual(len(keys), 1)
        self.assertTrue(
            adapter.record_acceptance(self.root, record, keys)["complete"])

    def test_the_ack_set_feeds_handoff_pruning_safely(self):
        record = self.replacement()
        keys = adapter.expected_fact_keys(record)
        adapter.record_acceptance(self.root, record, [keys[0]])
        self.assertEqual(
            handoff.prune(self.root,
                          acknowledged=adapter.acknowledged_transitions(self.root)),
            0)

    def test_fact_keys_are_not_occurrence_ids(self):
        """The sequence is the gate's to decide; the adapter cannot guess it."""

        record = self.replacement()
        for key in adapter.expected_fact_keys(record):
            self.assertIn(":", key)
            self.assertEqual(len(key.split(":")), 2)

    def test_ack_files_are_owner_only(self):
        record = self.replacement()
        adapter.record_acceptance(self.root, record,
                                  adapter.expected_fact_keys(record))
        path = self.root / adapter.ACK_DIRECTORY
        self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o700)
        for entry in path.glob("*.json"):
            self.assertEqual(stat.S_IMODE(entry.lstat().st_mode) & 0o077, 0)

    def test_a_corrupt_acknowledgement_is_refused(self):
        record = self.replacement()
        adapter.record_acceptance(self.root, record,
                                  adapter.expected_fact_keys(record))
        path = (self.root / adapter.ACK_DIRECTORY
                / f"{record['transition_id']}.json")
        path.write_text('{"complete": true}')
        with self.assertRaises(adapter.AdapterError):
            adapter.read_ack(self.root, record["transition_id"])


class UnrepresentableAcceptanceTests(AdapterFixture):
    """A gap in the shared vocabulary is kept as evidence, never as delivery."""

    def untiered(self, value="https://a.example", asset_id=ASSET_A):
        return dict(self.one(value=value, asset_id=asset_id), tier=None)

    def mixed(self):
        """Two facts that can be said, one that cannot, in one handoff."""

        return self.record(
            self.scope([self.untiered(),
                        self.one("https://b.example", ASSET_B)]),
            self.scope([self.one(tier="Tier 1"),
                        self.one("https://c.example",
                                 "11111111-3434-5656-7878-909090909090")],
                       version="aaaaaaaa-bbbb-cccc-dddd-000000000002"))

    def all_refused(self):
        return self.record(
            self.scope([self.untiered()]),
            self.scope([self.one(tier="Tier 1")],
                       version="aaaaaaaa-bbbb-cccc-dddd-000000000002"))

    # ------------------------------------------------------------ derivation

    def test_a_refused_transition_gets_no_fact_and_no_key(self):
        record = self.mixed()
        refused = [t for t in record["transitions"] if not t["deliverable"]]
        self.assertEqual(len(refused), 1)
        self.assertEqual(refused[0]["reason"],
                         alert.IDENTITY_TIER_STATE_UNREPRESENTABLE)
        derived = adapter.derive(record)
        self.assertEqual(len(derived), 2)
        self.assertEqual(len(adapter.expected_fact_keys(record)), 2)

    def test_an_unreviewed_reason_is_refused_rather_than_ignored(self):
        record = self.mixed()
        record["transitions"] = [
            dict(t, reason="SOMETHING_NEW") if not t["deliverable"] else t
            for t in record["transitions"]]
        with self.assertRaises(adapter.AdapterError):
            adapter.derive(record)

    def test_the_reason_tally_is_bounded_and_named(self):
        self.assertEqual(adapter.unrepresentable(self.mixed()),
                         {alert.IDENTITY_TIER_STATE_UNREPRESENTABLE: 1})

    # ------------------------------------------------------------ acceptance

    def test_a_mixed_handoff_completes_but_is_not_prunable(self):
        record = self.mixed()
        keys = adapter.expected_fact_keys(record)
        document = adapter.record_acceptance(self.root, record, keys)
        self.assertTrue(document["complete"])
        self.assertEqual(document["deliverable_fact_count"], 2)
        self.assertEqual(document["unrepresentable_count"], 1)
        self.assertFalse(adapter.prunable(document))
        self.assertEqual(adapter.acknowledged_transitions(self.root), set())

    def test_a_retained_mixed_handoff_never_recreates_its_facts(self):
        record = self.mixed()
        keys = adapter.expected_fact_keys(record)
        adapter.record_acceptance(self.root, record, keys)
        for _ in range(3):
            again = adapter.record_acceptance(self.root, record, keys)
            self.assertEqual(sorted(again["accepted_fact_keys"]), sorted(keys))
            self.assertEqual(adapter.expected_fact_keys(record), keys)
        self.assertEqual(len(again["accepted_fact_keys"]), 2)

    def test_a_mixed_handoff_survives_pruning(self):
        record = self.mixed()
        adapter.record_acceptance(self.root, record,
                                  adapter.expected_fact_keys(record))
        handoff.directory(self.root, create=True,
                          state=handoff.COMMITTED_DIRECTORY)
        path = (handoff.directory(self.root,
                                  state=handoff.COMMITTED_DIRECTORY)
                / f"{record['transition_id']}.json")
        path.write_bytes(handoff._canonical(record))
        removed = handoff.prune(
            self.root, acknowledged=adapter.acknowledged_transitions(self.root))
        self.assertEqual(removed, 0)
        self.assertTrue(path.exists())

    def test_an_all_refused_handoff_is_never_called_delivered(self):
        record = self.all_refused()
        self.assertEqual(adapter.expected_fact_keys(record), [])
        document = adapter.record_acceptance(self.root, record, [])
        # Vacuously acceptance-complete, and deliberately not enough.
        self.assertTrue(document["complete"])
        self.assertEqual(document["deliverable_fact_count"], 0)
        self.assertEqual(document["unrepresentable_count"], 1)
        self.assertFalse(adapter.prunable(document))
        self.assertEqual(adapter.acknowledged_transitions(self.root), set())

    def test_a_fully_representable_handoff_is_still_prunable(self):
        record = self.record(
            self.scope([self.one()]),
            self.scope([self.one(), self.one("https://b.example", ASSET_B)],
                       version="aaaaaaaa-bbbb-cccc-dddd-000000000002"))
        document = adapter.record_acceptance(
            self.root, record, adapter.expected_fact_keys(record))
        self.assertTrue(adapter.prunable(document))
        self.assertEqual(adapter.acknowledged_transitions(self.root),
                         {record["transition_id"]})


class IsolationTests(unittest.TestCase):
    def test_the_gate_core_sends_nothing_and_stores_nothing(self):
        text = Path(gate.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("import urllib", "import os", "telegram",
                          "sendMessage", "open("):
            self.assertNotIn(forbidden, code)

    def test_the_adapter_never_writes_bugcrowd_state(self):
        text = Path(adapter.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("bugcrowd-reconciliation", "provider_bugcrowd",
                          "telegram", "sendMessage"):
            self.assertNotIn(forbidden, code)

    def test_the_adapter_makes_no_provider_request(self):
        text = Path(adapter.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("import urllib", "import socket", "subprocess"):
            self.assertNotIn(forbidden, code)


if __name__ == "__main__":
    unittest.main()
