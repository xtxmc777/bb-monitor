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
                subject, alert.FACT_ASSET_ADDED, None, api.SCOPE_IN),
            "value": "https://a.example",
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

    def test_a_large_delta_is_bounded_with_exact_totals(self):
        many = [one()] + [
            one(value=f"https://n{index}.example",
                asset_id=f"{index:08d}-3434-5656-7878-909090909090")
            for index in range(40)]
        text = self.preview(self.scope([one()]), self.scope(many))
        listed = [line for line in text.splitlines() if line.startswith("  +")]
        self.assertEqual(len(listed), alert.MAX_LISTED_ASSETS)
        self.assertIn("40 total", text)

    def test_presence_is_reported_unavailable_rather_than_guessed(self):
        self.preview(self.scope([one()]),
                     self.scope([one(), one(value="https://b.example",
                                            asset_id=ASSET_B)]))
        self.assertEqual(self.records()[0]["presence_context"],
                         worker.PRESENCE_UNAVAILABLE)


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
