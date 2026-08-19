#!/usr/bin/env python3

"""Offline tests for the Intigriti dry-run alert worker.

Zero network, zero Telegram, zero writes outside its own state.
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
import provider_intigriti_alert_worker as worker  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_A, ASSET_B, UUID_A, UUID_B, VERSION_A, VERSION_B,
    asset, program_record, scope_document,
)

ASSET_C = "14141414-3434-5656-7878-909090909090"


def one(value="https://a.example", tier="Tier 1", asset_id=ASSET_A,
        kind="Url", description="main site", skills=None):
    return asset(asset_id=asset_id, endpoint=value, type_value=kind, tier=tier,
                 description=description, skills=skills)


class WorkerFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-intigriti-dry.")
        self.parent = Path(self._temporary.name)
        self.measurement = self.parent / "measurement"
        self.dry = self.parent / "dry"
        for name in ("scope", "scope-previous", "catalog", "measurement"):
            (self.measurement / name).mkdir(parents=True)
        os.chmod(self.measurement, 0o700)
        self.dry.mkdir(mode=0o700)
        os.chmod(self.dry, 0o700)
        self.write_catalog()
        self.addCleanup(self._temporary.cleanup)

    def scope(self, assets=None, version_id=VERSION_A, program_id=UUID_A,
              status_value="Open"):
        document = scope_document(program_id=program_id, version_id=version_id,
                                  assets=assets)
        document["status"] = {"id": 1, "value": status_value}
        return api.build_scope(document, program_id=program_id,
                               account_alias=ALIAS)

    def write_pair(self, previous, current, program_id=UUID_A):
        """What the measurement worker does: record the handoff, then rotate.

        The consumer no longer looks at these files; they are written anyway so
        a test can prove that removing them changes nothing.
        """

        import provider_intigriti_handoff as handoff
        key = alert.canonical_program_key(program_id)
        handoff.recover(self.measurement, key)
        delta = alert.compute_delta(previous, current)
        prepared = handoff.record_transition(
            self.measurement,
            program_id=program_id, program_key=key, account_alias=ALIAS,
            previous_scope=previous, current_scope=current, delta=delta,
            program={"name": "Acme Programme", "handle": "acme",
                     "confidentiality_level": "Registered", "status": "Open"},
            provenance={"rotation_selected": True},
        )
        if prepared is not None:
            # The producer commits only after its rotation is durable.
            handoff.commit(self.measurement, prepared["transition_id"])
        (self.measurement / "scope-previous" / f"{program_id}.json").write_text(
            json.dumps(previous))
        (self.measurement / "scope" / f"{program_id}.json").write_text(
            json.dumps(current))

    def write_current(self, current, program_id=UUID_A):
        (self.measurement / "scope" / f"{program_id}.json").write_text(
            json.dumps(current))

    def write_catalog(self, programs=None):
        rows = programs or [program_record(UUID_A, name="Acme Programme",
                                           handle="acme",
                                           confidentiality="Registered")]
        catalog = api.build_catalog(
            [{"maxCount": len(rows), "records": rows}], account_alias=ALIAS)
        (self.measurement / "catalog" / "current.json").write_text(
            json.dumps(catalog))

    def write_correlation(self, rows):
        (self.measurement / "measurement" / "correlation-v2.json").write_text(
            json.dumps({"rows": rows, "schema_version": 1}))

    def cycle(self, *, now=1787000000):
        return worker.run_cycle(measurement_root=self.measurement,
                                dry_run_root=self.dry, now=now)

    def occurrences(self):
        return sorted((self.dry / "occurrences").rglob("*.json"))

    def records(self):
        return [json.loads(p.read_text()) for p in self.occurrences()]


class CutoverTests(WorkerFixture):
    def test_historical_pairs_are_adopted_and_emit_nothing(self):
        """The seven real retained pairs are history, not news."""

        for index in range(3):
            program = f"{index:08d}-1111-2222-3333-444444444444"
            self.write_pair(self.scope([one()], program_id=program),
                            self.scope([one(), one(value="https://b.example",
                                                   asset_id=ASSET_B)],
                                       program_id=program),
                            program_id=program)
        summary, previews = self.cycle()
        self.assertTrue(summary["cutover_adopted_this_run"])
        self.assertEqual(summary["historical_pairs_adopted"], 3)
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(self.occurrences(), [])
        self.assertEqual(previews, [])

    def test_the_cutover_boundary_is_durable(self):
        self.write_pair(self.scope([one()]),
                        self.scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)]))
        self.cycle()
        record = json.loads((self.dry / worker.CUTOVER_FILE).read_text())
        self.assertEqual(record["historical_pairs_adopted"], 1)
        second, _ = self.cycle()
        self.assertFalse(second["cutover_adopted_this_run"])

    def test_a_pair_appearing_after_cutover_is_evaluated(self):
        self.cycle()
        self.write_pair(self.scope([one()]),
                        self.scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)]))
        summary, previews = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 1)
        self.assertEqual(len(previews), 1)

    def test_no_state_outside_the_dry_run_root_is_written(self):
        self.cycle()
        self.write_pair(self.scope([one()]),
                        self.scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)]))
        before = sorted(p.name for p in (self.measurement).rglob("*"))
        self.cycle()
        after = sorted(p.name for p in (self.measurement).rglob("*"))
        self.assertEqual(before, after)
        self.assertFalse((self.measurement / "subjects").exists())
        self.assertFalse((self.measurement / "occurrences").exists())


class CommitVisibilityTests(WorkerFixture):
    """A prepared transition is not deliverable, however good the evidence is."""

    def test_a_prepared_transition_is_invisible_to_the_consumer(self):
        import provider_intigriti_handoff as handoff
        self.cycle()
        previous = self.scope([one()])
        current = self.scope([one(), one(value="https://b.example",
                                         asset_id=ASSET_B)])
        handoff.record_transition(
            self.measurement, program_id=UUID_A,
            program_key=alert.canonical_program_key(UUID_A),
            account_alias=ALIAS, previous_scope=previous,
            current_scope=current,
            delta=alert.compute_delta(previous, current),
            program={}, provenance={})
        self.assertEqual(len(handoff.read_prepared(self.measurement)), 1)
        summary, previews = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(summary["handoff_pending"], 0)
        self.assertEqual(previews, [])

    def test_it_becomes_deliverable_only_once_committed(self):
        import provider_intigriti_handoff as handoff
        self.cycle()
        previous = self.scope([one()])
        current = self.scope([one(), one(value="https://b.example",
                                         asset_id=ASSET_B)])
        prepared = handoff.record_transition(
            self.measurement, program_id=UUID_A,
            program_key=alert.canonical_program_key(UUID_A),
            account_alias=ALIAS, previous_scope=previous,
            current_scope=current,
            delta=alert.compute_delta(previous, current),
            program={}, provenance={})
        self.assertEqual(self.cycle()[0][worker.DECISION_WOULD_SUBMIT], 0)
        handoff.commit(self.measurement, prepared["transition_id"])
        self.assertEqual(self.cycle()[0][worker.DECISION_WOULD_SUBMIT], 1)


class TargetingTests(WorkerFixture):
    def setUp(self):
        super().setUp()
        self.cycle()  # adopt an empty cutover

    def submits(self, previous, current):
        self.write_pair(previous, current)
        summary, previews = self.cycle()
        return summary[worker.DECISION_WOULD_SUBMIT], summary, previews

    def test_an_added_asset_would_submit_once(self):
        count, summary, _ = self.submits(
            self.scope([one()]),
            self.scope([one(), one(value="https://b.example",
                                   asset_id=ASSET_B)]))
        self.assertEqual(count, 1)
        self.assertEqual(self.records()[0]["fact_type"],
                         alert.FACT_ASSET_ADDED)

    def test_a_removed_asset_would_submit_once(self):
        count, _, _ = self.submits(
            self.scope([one(), one(value="https://b.example",
                                   asset_id=ASSET_B)]),
            self.scope([one()]))
        self.assertEqual(count, 1)
        self.assertEqual(self.records()[0]["fact_type"],
                         alert.FACT_ASSET_REMOVED)

    def test_an_in_to_out_move_would_submit_a_status_change(self):
        count, _, _ = self.submits(self.scope([one(tier="Tier 1")]),
                                   self.scope([one(tier=api.OUT_OF_SCOPE_TIER)]))
        self.assertEqual(count, 1)
        record = self.records()[0]
        self.assertEqual(record["fact_type"], alert.FACT_ASSET_STATUS_CHANGED)
        self.assertEqual(record["old_scope_status"], api.SCOPE_IN)
        self.assertEqual(record["new_scope_status"], api.SCOPE_OUT)

    def test_an_out_to_in_move_would_submit_a_status_change(self):
        count, _, _ = self.submits(self.scope([one(tier=api.OUT_OF_SCOPE_TIER)]),
                                   self.scope([one(tier="Tier 1")]))
        self.assertEqual(count, 1)
        self.assertEqual(self.records()[0]["new_scope_status"], api.SCOPE_IN)

    def test_a_tier_set_change_would_submit_a_tier_fact(self):
        count, _, _ = self.submits(self.scope([one(tier="Tier 1")]),
                                   self.scope([one(tier="Tier 3")]))
        self.assertEqual(count, 1)
        self.assertEqual(self.records()[0]["fact_type"],
                         alert.FACT_ASSET_TIER_CHANGED)

    def test_tier_four_to_five_submits_a_tier_fact_without_a_scope_claim(self):
        count, _, previews = self.submits(self.scope([one(tier="Tier 4")]),
                                          self.scope([one(tier="Tier 5")]))
        self.assertEqual(count, 1)
        record = self.records()[0]
        self.assertEqual(record["fact_type"], alert.FACT_ASSET_TIER_CHANGED)
        self.assertEqual(record["old_scope_status"], "Tier 4")
        self.assertEqual(record["new_scope_status"], "Tier 5")
        text = previews[0].lower()
        self.assertIn("scope effect unknown", text)
        for forbidden in ("entered scope", "left scope", "now in scope",
                          "now out of scope"):
            self.assertNotIn(forbidden, text)

    def test_a_value_replacement_is_two_durable_subject_transitions(self):
        count, _, _ = self.submits(
            self.scope([one(value="https://old.example")]),
            self.scope([one(value="https://new.example")]))
        self.assertEqual(count, 2)
        facts = sorted(r["fact_type"] for r in self.records())
        self.assertEqual(facts, [alert.FACT_ASSET_ADDED,
                                 alert.FACT_ASSET_REMOVED])
        self.assertEqual(len({r["semantic_subject_id"]
                              for r in self.records()}), 2)

    def test_a_type_replacement_is_two_durable_subject_transitions(self):
        count, _, _ = self.submits(self.scope([one(kind="Url")]),
                                   self.scope([one(kind="Wildcard")]))
        self.assertEqual(count, 2)
        self.assertEqual(len({r["semantic_subject_id"]
                              for r in self.records()}), 2)


class SuppressionTests(WorkerFixture):
    def setUp(self):
        super().setUp()
        self.cycle()

    def suppressed(self, previous, current):
        self.write_pair(previous, current)
        summary, previews = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(previews, [])
        return summary

    def test_a_status_only_change_submits_nothing(self):
        """All seven real retained pairs are exactly this."""

        summary = self.suppressed(
            self.scope([one()], status_value="Suspended"),
            self.scope([one()], status_value="Open"))
        self.assertEqual(summary["handoff_pending"], 0)

    def test_a_description_only_change_submits_nothing(self):
        self.suppressed(self.scope([one(description="old")]),
                        self.scope([one(description="new")]))

    def test_a_required_skills_only_change_submits_nothing(self):
        self.suppressed(
            self.scope([one(skills=[{"id": "1", "name": "Web"}])]),
            self.scope([one(skills=[{"id": "2", "name": "Mobile"}])]))

    def test_a_provider_revision_bump_alone_submits_nothing(self):
        self.suppressed(self.scope([one()], version_id=VERSION_A),
                        self.scope([one()], version_id=VERSION_B))

    def test_a_reissued_asset_id_submits_nothing(self):
        self.suppressed(self.scope([one(asset_id=ASSET_A)]),
                        self.scope([one(asset_id=ASSET_C)]))

    def test_duplicate_row_churn_submits_nothing(self):
        self.suppressed(
            self.scope([one(asset_id=ASSET_A),
                        one(asset_id=ASSET_B, description="second")]),
            self.scope([one(asset_id=ASSET_A)]))

    def test_a_program_without_a_previous_revision_is_a_baseline(self):
        self.write_current(self.scope([one()]), program_id=UUID_B)
        summary, previews = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(previews, [])

    def test_a_denied_program_contributes_no_pair_and_no_removal(self):
        """A 403 leaves current in place; there is nothing new to compare."""

        self.write_pair(self.scope([one()]), self.scope([one()]))
        summary, _ = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(self.occurrences(), [])


class RecurrenceTests(WorkerFixture):
    def setUp(self):
        super().setUp()
        self.cycle()
        self.empty = self.scope([])
        self.present = self.scope([one()])

    def step(self, previous, current):
        self.write_pair(previous, current)
        return self.cycle()[0]

    def test_add_remove_add_produces_three_durable_occurrences(self):
        self.step(self.empty, self.present)
        self.step(self.present, self.empty)
        self.step(self.empty, self.present)
        records = self.records()
        self.assertEqual(len(records), 3)
        self.assertEqual(sorted(r["occurrence_seq"] for r in records), [1, 2, 3])
        self.assertEqual(len({r["semantic_subject_id"] for r in records}), 1)
        self.assertEqual(len({r["occurrence_id"] for r in records}), 3)
        self.assertEqual([r["fact_type"] for r in
                          sorted(records, key=lambda r: r["occurrence_seq"])],
                         [alert.FACT_ASSET_ADDED, alert.FACT_ASSET_REMOVED,
                          alert.FACT_ASSET_ADDED])

    def test_the_same_pair_replayed_creates_no_second_occurrence(self):
        self.step(self.empty, self.present)
        summary = self.cycle()[0]
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(summary["handoff_already_acknowledged"], 1)
        self.assertEqual(len(self.records()), 1)

    def test_a_crash_before_dry_run_state_replays_the_same_decision(self):
        self.write_pair(self.empty, self.present)
        first = self.records()
        self.assertEqual(first, [])
        summary = self.cycle()[0]
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 1)
        identity = self.records()[0]["occurrence_id"]
        # Wipe only the acknowledgement, as a crash between writing the
        # occurrence and acknowledging would leave it: the occurrence exists,
        # the handoff still looks unconsumed.
        for path in (self.dry / worker.ACK_DIRECTORY).glob("*.json"):
            path.unlink()
        again = self.cycle()[0]
        self.assertEqual(again[worker.DECISION_REPEATED], 1)
        self.assertEqual(again[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(self.records()[0]["occurrence_id"], identity)

    def test_a_repeated_transition_never_opens_a_second_occurrence(self):
        subject = alert.semantic_subject_id(
            alert.canonical_program_key(UUID_A), "Url", "https://a.example")
        transition = {
            "asset_type": "Url", "fact_type": alert.FACT_ASSET_ADDED,
            "new_status": api.SCOPE_IN, "old_status": None,
            "program_key": alert.canonical_program_key(UUID_A),
            "provider": alert.PROVIDER, "semantic_subject_id": subject,
            "transition_signature": alert.transition_signature(
                alert.canonical_program_key(UUID_A), "Url",
                "https://a.example", alert.FACT_ASSET_ADDED, None,
                api.SCOPE_IN),
            "value": "https://a.example",
            "deliverable": True,
        }
        state = worker.initial_subject(subject)
        state, first = worker.admit(state, transition)
        state, second = worker.admit(state, transition)
        self.assertEqual(first, worker.DECISION_WOULD_SUBMIT)
        self.assertEqual(second, worker.DECISION_REPEATED)
        self.assertEqual(state["occurrence_seq"], 1)


class RenderingTests(WorkerFixture):
    def setUp(self):
        super().setUp()
        self.cycle()

    def preview(self, previous, current):
        self.write_pair(previous, current)
        return self.cycle()[1][0]

    def test_the_preview_names_the_platform_program_and_class(self):
        text = self.preview(self.scope([one()]),
                            self.scope([one(), one(value="https://b.example",
                                                   asset_id=ASSET_B)]))
        self.assertIn("Intigriti", text)
        self.assertIn("Acme Programme", text)
        self.assertIn("acme", text)
        self.assertIn("Registered", text)

    def test_the_preview_leaks_no_internals(self):
        text = self.preview(self.scope([one()]),
                            self.scope([one(), one(value="https://b.example",
                                                   asset_id=ASSET_B)]))
        for forbidden in (UUID_A, VERSION_A, "occurrence_seq", "semantic_sha256",
                          "/tmp/", str(self.dry), "subject"):
            self.assertNotIn(forbidden, text)

    def test_a_large_delta_becomes_one_preview_per_occurrence(self):
        """The old contract listed a record; this one describes an occurrence.

        Bounding a record-wide list was the right answer to the wrong unit: the
        delivery layer opens one occurrence per target, so forty additions are
        forty facts and each is entitled to its own message naming only itself.
        """

        values = [f"https://n{index}.example" for index in range(40)]
        many = [one()] + [
            one(value=value, asset_id=f"{index:08d}-3434-5656-7878-909090909090")
            for index, value in enumerate(values)]
        self.write_pair(self.scope([one()]), self.scope(many))
        summary, previews = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 40)
        self.assertEqual(len(previews), 40)
        for text in previews:
            named = [value for value in values if value in text]
            self.assertEqual(len(named), 1)
        self.assertEqual({tuple(sorted(v for v in values if v in text))[0]
                          for text in previews}, set(values))

    def test_presence_is_reported_unavailable_rather_than_guessed(self):
        self.preview(self.scope([one()]),
                     self.scope([one(), one(value="https://b.example",
                                            asset_id=ASSET_B)]))
        self.assertEqual(self.records()[0]["presence_context"],
                         worker.PRESENCE_UNAVAILABLE)


class OccurrencePreviewTests(WorkerFixture):
    """The preview unit is the occurrence, not the handoff record."""

    def setUp(self):
        super().setUp()
        self.cycle()  # adopt an empty cutover

    def two_removals(self):
        """One handoff carrying two ASSET_REMOVED facts on two subjects.

        This is the real corpus shape: the second committed production handoff
        removed two Tier 2 URLs of one programme in one comparison.
        """

        self.write_pair(
            self.scope([one(),
                        one(value="https://b.example", asset_id=ASSET_B),
                        one(value="https://c.example", asset_id=ASSET_C)]),
            self.scope([one()]))
        return self.cycle()

    def test_two_removals_in_one_handoff_open_two_occurrences(self):
        summary, previews = self.two_removals()
        self.assertEqual(summary["handoff_consumed"], 1)
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 2)
        self.assertEqual(len(previews), 2)
        self.assertEqual(len(self.records()), 2)
        self.assertEqual({r["fact_type"] for r in self.records()},
                         {alert.FACT_ASSET_REMOVED})

    def test_the_two_previews_are_not_the_same_record_wide_message(self):
        _, previews = self.two_removals()
        self.assertNotEqual(previews[0], previews[1])
        self.assertEqual(len({r["rendered_preview"] for r in self.records()}), 2)

    def test_each_preview_names_only_its_own_target(self):
        self.two_removals()
        by_value = {r["canonical_asset_value"]: r for r in self.records()}
        self.assertEqual(set(by_value), {"https://b.example",
                                         "https://c.example"})
        for value, record in by_value.items():
            other = ({"https://b.example", "https://c.example"} - {value}).pop()
            self.assertIn(value, record["rendered_preview"])
            self.assertNotIn(other, record["rendered_preview"])

    def test_neither_preview_carries_the_other_subject(self):
        self.two_removals()
        for record in self.records():
            for element in self.records():
                if element["semantic_subject_id"] == record["semantic_subject_id"]:
                    continue
                self.assertNotIn(element["canonical_asset_value"],
                                 record["rendered_preview"])

    def test_the_preview_matches_a_standalone_render_of_that_transition(self):
        """Nothing in the worker may add record context to the message."""

        self.two_removals()
        for record in self.records():
            transition = {
                "asset_type": record["asset_type"],
                "fact_type": record["fact_type"],
                "new_status": record["new_scope_status"],
                "old_status": record["old_scope_status"],
                "value": record["canonical_asset_value"],
            }
            self.assertEqual(
                record["rendered_preview"],
                alert.render_occurrence(
                    transition,
                    program_name="Acme Programme", program_handle="acme",
                    confidentiality_level="Registered", presence=None))

    def test_a_record_wide_summary_is_not_persisted_beside_the_preview(self):
        self.two_removals()
        for record in self.records():
            self.assertNotIn("record_context_preview", record)
            self.assertEqual(
                len([key for key in record if "preview" in key]), 1)


class RenderingIdentityInvarianceTests(WorkerFixture):
    """Rendered text is not part of occurrence identity, and must stay out."""

    def setUp(self):
        super().setUp()
        self.cycle()

    def test_identity_is_derivable_from_the_transition_alone(self):
        self.write_pair(
            self.scope([one(), one(value="https://b.example",
                                   asset_id=ASSET_B)]),
            self.scope([one()]))
        self.cycle()
        record = self.records()[0]
        self.assertEqual(
            record["occurrence_id"],
            alert.occurrence_id(record["semantic_subject_id"],
                                record["occurrence_seq"],
                                record["transition_signature"]))

    def test_the_display_text_cannot_move_the_identity(self):
        """Two programmes' worth of display strings, one identity."""

        before = self.scope([one(), one(value="https://b.example",
                                        asset_id=ASSET_B)])
        after = self.scope([one()])
        key = alert.canonical_program_key(UUID_A)
        transition = alert.plan_occurrences(
            alert.compute_delta(before, after), key)[0]
        first = alert.render_occurrence(
            transition, program_name="Acme Programme", program_handle="acme",
            confidentiality_level="Registered", presence=None)
        second = alert.render_occurrence(
            transition, program_name="Renamed Programme", program_handle="other",
            confidentiality_level="Public", presence="ACCOUNT_ONLY")
        self.assertNotEqual(first, second)
        self.assertEqual(
            alert.semantic_subject_id(key, transition["asset_type"],
                                      transition["value"]),
            transition["semantic_subject_id"])
        self.assertEqual(
            alert.occurrence_id(transition["semantic_subject_id"], 1,
                                transition["transition_signature"]),
            alert.occurrence_id(transition["semantic_subject_id"], 1,
                                transition["transition_signature"]))

    def test_sequences_still_count_recurrence_per_subject(self):
        """ADD -> REMOVE -> ADD stays three facts under the new renderer."""

        pair = (self.scope([one()]),
                self.scope([one(), one(value="https://b.example",
                                       asset_id=ASSET_B)]))
        self.write_pair(*pair)
        self.cycle()
        self.write_pair(pair[1], pair[0])
        self.cycle()
        self.write_pair(*pair)
        self.cycle()
        subject = alert.semantic_subject_id(
            alert.canonical_program_key(UUID_A), "Url", "https://b.example")
        sequences = sorted(int(path.stem) for path in
                           (self.dry / "occurrences" / subject).glob("*.json"))
        self.assertEqual(sequences, [1, 2, 3])


class AcknowledgedEvidenceTests(WorkerFixture):
    """A consumed record is finished business: later cycles must not rewrite it."""

    def setUp(self):
        super().setUp()
        self.cycle()

    def snapshot(self):
        return {path: path.read_bytes() for path in self.occurrences()}

    def test_an_acknowledged_occurrence_is_never_rewritten(self):
        self.write_pair(
            self.scope([one(), one(value="https://b.example",
                                   asset_id=ASSET_B)]),
            self.scope([one()]))
        summary, _ = self.cycle()
        self.assertEqual(summary["handoff_consumed"], 1)
        before = self.snapshot()
        self.assertEqual(len(before), 1)

        later, previews = self.cycle()
        self.assertEqual(later["handoff_already_acknowledged"], 1)
        self.assertEqual(later["handoff_consumed"], 0)
        self.assertEqual(previews, [])
        self.assertEqual(self.snapshot(), before)

    def test_acknowledgement_files_are_left_alone_too(self):
        self.write_pair(
            self.scope([one(), one(value="https://b.example",
                                   asset_id=ASSET_B)]),
            self.scope([one()]))
        self.cycle()
        acks = sorted((self.dry / "acknowledged").glob("*.json"))
        before = {path: path.read_bytes() for path in acks}
        self.cycle()
        self.assertEqual({path: path.read_bytes() for path in
                          sorted((self.dry / "acknowledged").glob("*.json"))},
                         before)


class SchemaAndIdentityTests(WorkerFixture):
    """v1 stays readable, v2 stays strict, and nothing in between is minted."""

    def setUp(self):
        super().setUp()
        self.cycle()  # adopt an empty cutover

    def committed(self):
        return sorted((self.measurement / "handoff" / "committed").glob("*.json"))

    def make_record(self):
        self.write_pair(
            self.scope([one()]),
            self.scope([one(), one(value="https://b.example",
                                   asset_id=ASSET_B)]))
        paths = self.committed()
        self.assertEqual(len(paths), 1)
        return paths[0]

    def rewrite(self, path, record):
        path.write_bytes(json.dumps(record, sort_keys=True,
                                    separators=(",", ":"),
                                    ensure_ascii=False).encode("utf-8"))

    def to_legacy(self, path):
        """Turn a fresh record into the v1 shape a pre-cutover producer wrote."""

        record = json.loads(path.read_text())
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
        record["handoff_schema_version"] = 1
        record["transitions"] = transitions
        self.rewrite(path, record)
        return record

    # ------------------------------------------------- historical replay

    def test_an_acknowledged_v1_handoff_is_skipped_and_changes_nothing(self):
        path = self.make_record()
        summary, _ = self.cycle()
        self.assertEqual(summary["handoff_consumed"], 1)
        before_occurrences = {p: p.read_bytes() for p in self.occurrences()}
        before_subjects = {p: p.read_bytes()
                           for p in sorted((self.dry / "subjects").glob("*.json"))}

        # The same transition, now wearing the historical identity: exactly the
        # shape the cutover leaves behind.
        self.to_legacy(path)
        later, previews = self.cycle()
        self.assertEqual(later["handoff_already_acknowledged"], 1)
        self.assertEqual(later[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(previews, [])
        self.assertEqual({p: p.read_bytes() for p in self.occurrences()},
                         before_occurrences)
        self.assertEqual({p: p.read_bytes()
                          for p in sorted((self.dry / "subjects").glob("*.json"))},
                         before_subjects)

    def test_an_unacknowledged_v1_handoff_fails_closed(self):
        path = self.make_record()
        self.to_legacy(path)
        with self.assertRaises(worker.AlertWorkerError) as raised:
            self.cycle()
        self.assertEqual(str(raised.exception),
                         worker.REASON_V1_NOT_ACCOUNTED_FOR)
        self.assertEqual(self.records(), [])
        self.assertEqual(list((self.dry / "subjects").glob("*.json")), [])

    # ------------------------------------------------------- v2 strictness

    def test_a_malformed_v2_identity_fails_closed(self):
        path = self.make_record()
        record = json.loads(path.read_text())
        broken = dict(record)
        broken["transitions"] = [
            dict(t, semantic_subject_id="0" * 64) for t in record["transitions"]]
        self.rewrite(path, broken)
        with self.assertRaises(worker.AlertWorkerError) as raised:
            self.cycle()
        self.assertEqual(str(raised.exception),
                         worker.REASON_MALFORMED_V2_IDENTITY)
        self.assertEqual(self.records(), [])

    def test_a_tampered_signature_also_fails_closed(self):
        path = self.make_record()
        record = json.loads(path.read_text())
        self.rewrite(path, dict(record, transitions=[
            dict(t, transition_signature="f" * 64)
            for t in record["transitions"]]))
        with self.assertRaises(worker.AlertWorkerError):
            self.cycle()
        self.assertEqual(self.records(), [])

    def test_an_unknown_handoff_schema_version_fails_closed(self):
        path = self.make_record()
        record = json.loads(path.read_text())
        self.rewrite(path, dict(record, handoff_schema_version=3))
        with self.assertRaises(handoff_module().HandoffError):
            self.cycle()

    # ----------------------------------------------------- occurrence shape

    def test_a_new_occurrence_is_version_two_with_generic_identity(self):
        self.make_record()
        self.cycle()
        record = self.records()[0]
        self.assertEqual(record["dry_run_schema_version"], 2)
        self.assertEqual(
            record["occurrence_id"],
            self.gate().occurrence_id(record["semantic_subject_id"],
                                      record["occurrence_seq"],
                                      record["transition_signature"]))
        self.assertNotEqual(
            record["occurrence_id"],
            alert._legacy_occurrence_id(record["semantic_subject_id"],
                                        record["occurrence_seq"],
                                        record["transition_signature"]))

    def test_add_remove_add_gives_one_subject_three_sequences(self):
        pair = (self.scope([one()]),
                self.scope([one(), one(value="https://b.example",
                                       asset_id=ASSET_B)]))
        self.write_pair(*pair)
        self.cycle()
        self.write_pair(pair[1], pair[0])
        self.cycle()
        self.write_pair(*pair)
        self.cycle()
        subject = alert.semantic_subject_id(
            alert.canonical_program_key(UUID_A), "Url", "https://b.example")
        sequences = sorted(int(path.stem) for path in
                           (self.dry / "occurrences" / subject).glob("*.json"))
        self.assertEqual(sequences, [1, 2, 3])

    def gate(self):
        import provider_delivery_gate
        return provider_delivery_gate


def handoff_module():
    import provider_intigriti_handoff
    return provider_intigriti_handoff


class UnrepresentableConsumptionTests(WorkerFixture):
    """Evidence the shared vocabulary cannot say opens nothing."""

    def setUp(self):
        super().setUp()
        self.cycle()

    def untiered(self):
        return dict(one(), tier=None)

    def test_an_unrepresentable_transition_opens_no_occurrence(self):
        self.write_pair(self.scope([self.untiered()]),
                        self.scope([one(tier="Tier 1")]))
        summary, previews = self.cycle()
        self.assertEqual(summary["handoff_consumed"], 1)
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 0)
        self.assertEqual(summary["unrepresentable_transitions_skipped"], 1)
        self.assertEqual(previews, [])
        self.assertEqual(self.records(), [])

    def test_a_mixed_handoff_delivers_only_what_it_can_say(self):
        self.write_pair(
            self.scope([self.untiered(), one(value="https://b.example",
                                             asset_id=ASSET_B)]),
            self.scope([one(tier="Tier 1"),
                        one(value="https://b.example", asset_id=ASSET_B),
                        one(value="https://c.example", asset_id=ASSET_C)]))
        summary, previews = self.cycle()
        self.assertEqual(summary[worker.DECISION_WOULD_SUBMIT], 1)
        self.assertEqual(summary["unrepresentable_transitions_skipped"], 1)
        self.assertEqual(len(previews), 1)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(self.records()[0]["canonical_asset_value"],
                         "https://c.example")


class OccurrenceScopeEffectTests(WorkerFixture):
    """The answer survives into the durable occurrence, identity untouched."""

    def setUp(self):
        super().setUp()
        self.cycle()  # adopt an empty cutover

    def only(self, previous, current):
        self.write_pair(previous, current)
        self.cycle()
        records = self.records()
        self.assertEqual(len(records), 1)
        return records[0]

    def test_a_resolvable_tier_move_is_persisted_as_unchanged(self):
        record = self.only(self.scope([one(tier="Tier 1")]),
                           self.scope([one(tier="Tier 3")]))
        self.assertEqual(record["fact_type"], alert.FACT_ASSET_TIER_CHANGED)
        self.assertEqual(record["scope_effect"], alert.SCOPE_EFFECT_UNCHANGED)
        self.assertIn(alert.OCC_TIER_SCOPE_UNCHANGED,
                      record["rendered_preview"])

    def test_an_uninterpretable_tier_move_is_persisted_as_unresolved(self):
        record = self.only(self.scope([one(tier="Tier 4")]),
                           self.scope([one(tier="Tier 5")]))
        self.assertEqual(record["scope_effect"], alert.SCOPE_EFFECT_UNRESOLVED)
        self.assertIn("scope effect unknown", record["rendered_preview"])

    def test_a_status_move_is_persisted_as_entry(self):
        record = self.only(self.scope([one(tier=api.OUT_OF_SCOPE_TIER)]),
                           self.scope([one(tier="Tier 1")]))
        self.assertEqual(record["scope_effect"], alert.SCOPE_EFFECT_ENTERED)

    def test_the_occurrence_identity_is_the_generic_one_regardless(self):
        record = self.only(self.scope([one(tier="Tier 1")]),
                           self.scope([one(tier="Tier 3")]))
        import provider_delivery_gate as gate
        item = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                         canonical_program_key=alert.canonical_program_key(
                             UUID_A),
                         asset_type=record["asset_type"],
                         canonical_value=record["canonical_asset_value"],
                         fact_type=gate.FACT_ASSET_TIER_CHANGED,
                         old_state=record["old_scope_status"],
                         new_state=record["new_scope_status"])
        self.assertEqual(record["semantic_subject_id"],
                         gate.semantic_subject_id(item))
        self.assertEqual(record["transition_signature"],
                         gate.transition_signature(item))
        self.assertEqual(
            record["occurrence_id"],
            gate.occurrence_id(record["semantic_subject_id"],
                               record["occurrence_seq"],
                               record["transition_signature"]))


class IsolationTests(WorkerFixture):
    def test_the_worker_makes_no_provider_request(self):
        text = Path(worker.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("import urllib", "import socket", "import http.client",
                          "subprocess", "urlopen(", "api.fetch_"):
            self.assertNotIn(forbidden, code)

    def test_the_worker_sends_nothing(self):
        text = Path(worker.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("TG_ASSETS", "TG_PROGRAMS", "api.telegram.org",
                          "sendMessage", "import source_health",
                          "send_message"):
            self.assertNotIn(forbidden, code)
        # It declares the count instead, which must always be zero.
        self.assertIn('"telegram_messages": 0', code)

    def test_the_worker_never_touches_the_shared_bugcrowd_gate(self):
        text = Path(worker.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        for forbidden in ("provider_bugcrowd_reconcile", "bugcrowd-reconciliation",
                          "STATUS_PENDING", "STATUS_SENT"):
            self.assertNotIn(forbidden, code)

    def test_the_vocabulary_never_claims_delivery(self):
        for name in worker.DECISIONS:
            for forbidden in ("SENT", "PENDING", "DELIVERED"):
                self.assertNotIn(forbidden, name)
        self.assertIn("WOULD_SUBMIT", worker.DECISIONS)

    def test_the_summary_declares_zero_requests_and_zero_telegram(self):
        summary, _ = self.cycle()
        self.assertEqual(summary["provider_requests"], 0)
        self.assertEqual(summary["telegram_messages"], 0)
        self.assertEqual(summary["live_delivery"], "BLOCKED_DRY_RUN")

    def test_every_dry_run_file_is_owner_only(self):
        self.cycle()
        self.write_pair(self.scope([one()]),
                        self.scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)]))
        self.cycle()
        for path in self.dry.rglob("*"):
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode) & 0o077, 0, path)

    def test_no_scope_body_is_copied_into_dry_run_state(self):
        self.cycle()
        self.write_pair(self.scope([one()]),
                        self.scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)]))
        self.cycle()
        for path in self.dry.rglob("*.json"):
            document = json.loads(path.read_text())
            self.assertNotIn("assets", json.dumps(document))

    def test_a_relative_dry_run_root_is_refused(self):
        with self.assertRaises(worker.AlertWorkerError):
            worker.run_cycle(measurement_root=self.measurement,
                             dry_run_root=Path("relative"))

    def test_a_wrong_mode_dry_run_root_is_refused(self):
        loose = self.parent / "loose"
        loose.mkdir(mode=0o755)
        os.chmod(loose, 0o755)
        with self.assertRaises(worker.AlertWorkerError):
            worker.run_cycle(measurement_root=self.measurement,
                             dry_run_root=loose)


class GateCompatibilityTests(unittest.TestCase):
    """The shared gate is Bugcrowd-specific; the boundary is stated, not crossed."""

    def gate(self):
        import provider_bugcrowd_reconcile as reconcile
        return reconcile

    def test_the_gate_subject_includes_the_provider(self):
        self.assertIn("provider", self.gate().SUBJECT_KEY_FIELDS)

    def test_the_gate_hardcodes_the_bugcrowd_provider(self):
        fact = self.gate().fact(
            canonical_key="bugcrowd:https://bugcrowd.com/engagements/x",
            asset_type="url", canonical_value="https://a.example",
            fact_type=self.gate().FACT_SCOPE_ADDED, source="public")
        self.assertEqual(fact["provider"], "bugcrowd")
        self.assertNotEqual(fact["provider"], alert.PROVIDER)

    def test_the_gate_rejects_an_intigriti_source(self):
        with self.assertRaises(self.gate().ReconcileError):
            self.gate().fact(
                canonical_key="bugcrowd:https://bugcrowd.com/engagements/x",
                asset_type="url", canonical_value="https://a.example",
                fact_type=self.gate().FACT_SCOPE_ADDED,
                source="intigriti-account")

    def test_the_gate_rejects_an_undetermined_scope_status(self):
        with self.assertRaises(self.gate().ReconcileError):
            self.gate().fact(
                canonical_key="bugcrowd:https://bugcrowd.com/engagements/x",
                asset_type="url", canonical_value="https://a.example",
                fact_type=self.gate().FACT_SCOPE_STATUS_CHANGED,
                old_status=api.SCOPE_IN, new_status=api.SCOPE_UNDETERMINED,
                source="public")

    def test_the_gate_has_no_tier_fact_type(self):
        self.assertNotIn(alert.FACT_ASSET_TIER_CHANGED, self.gate().FACT_TYPES)

    def test_intigriti_subjects_cannot_collide_with_bugcrowd_subjects(self):
        intigriti = alert.semantic_subject_id(
            alert.canonical_program_key(UUID_A), "Url", "https://a.example")
        bugcrowd = self.gate().semantic_subject_id(self.gate().fact(
            canonical_key="bugcrowd:https://bugcrowd.com/engagements/x",
            asset_type="Url", canonical_value="https://a.example",
            fact_type=self.gate().FACT_SCOPE_ADDED, source="public"))
        self.assertNotEqual(intigriti, bugcrowd)


if __name__ == "__main__":
    unittest.main()
