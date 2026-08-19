#!/usr/bin/env python3

"""Offline tests for the Intigriti semantic alert / reconciliation layer.

Zero network.  Scope artifacts are produced by the real collector builder, so
the shapes under test are the shapes production writes.
"""

from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_delivery_gate as gate  # noqa: E402
import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_alert as alert  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_A, ASSET_B, UUID_A, UUID_B, VERSION_A, VERSION_B,
    asset, scope_document,
)


ASSET_C = "14141414-3434-5656-7878-909090909090"


def scope(assets=None, version_id=VERSION_A, program_id=UUID_A):
    return api.build_scope(
        scope_document(program_id=program_id, version_id=version_id,
                       assets=assets),
        program_id=program_id, account_alias=ALIAS,
    )


def one(value="https://a.example", tier="Tier 1", asset_id=ASSET_A,
        kind="Url", description="main site", skills=None):
    return asset(asset_id=asset_id, endpoint=value, type_value=kind, tier=tier,
                 description=description, skills=skills)


class ObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.state = alert.initial_program_state(UUID_A)

    def test_a_first_readable_scope_is_a_baseline_not_additions(self):
        moved, event = alert.apply_observation(
            self.state, alert.OUTCOME_READABLE, scope=scope([one()])
        )
        self.assertEqual(event, alert.OBS_BASELINED)
        self.assertEqual(moved["access_state"], alert.ACCESS_READABLE)
        self.assertEqual(moved["readable_observations"], 1)

    def test_an_unchanged_readable_scope_produces_no_occurrence(self):
        before = scope([one()])
        state, _ = alert.apply_observation(self.state, alert.OUTCOME_READABLE,
                                           scope=before)
        after = scope([one()])
        _, event = alert.apply_observation(state, alert.OUTCOME_READABLE,
                                           scope=after)
        self.assertEqual(event, alert.OBS_UNCHANGED)
        delta = alert.compute_delta(before, after)
        self.assertFalse(delta["digest_changed"])
        self.assertEqual(alert.plan_occurrences(delta, before and
                                                alert.canonical_program_key(UUID_A)),
                         [])

    def test_a_changed_readable_scope_produces_a_delta_occurrence(self):
        before = scope([one()])
        after = scope([one(), one(value="https://b.example",
                               asset_id=ASSET_B)])
        delta = alert.compute_delta(before, after)
        self.assertTrue(alert.is_actionable(delta))
        planned = alert.plan_occurrences(
            delta, alert.canonical_program_key(UUID_A))
        self.assertEqual(len(planned), 1)
        self.assertEqual(planned[0]["fact_type"], alert.FACT_ASSET_ADDED)

    def test_a_denial_preserves_the_previous_scope_and_removes_nothing(self):
        readable = scope([one()])
        state, _ = alert.apply_observation(self.state, alert.OUTCOME_READABLE,
                                           scope=readable)
        denied, event = alert.apply_observation(state, alert.OUTCOME_DENIED)
        self.assertEqual(event, alert.OBS_DENIED)
        self.assertEqual(denied["access_state"], alert.ACCESS_DENIED)
        # Everything we learned is still there.
        self.assertEqual(denied["last_readable_digest"],
                         readable["semantic_sha256"])
        self.assertEqual(denied["last_readable_version_id"], VERSION_A)
        self.assertEqual(denied["readable_observations"], 1)

    def test_a_denial_on_a_never_observed_program_is_not_an_empty_baseline(self):
        denied, event = alert.apply_observation(self.state,
                                                alert.OUTCOME_DENIED)
        self.assertEqual(denied["access_state"], alert.ACCESS_DENIED)
        self.assertIsNone(denied["last_readable_digest"])
        self.assertEqual(event, alert.OBS_UNCHANGED)

    def test_denied_then_readable_for_the_first_time_is_a_baseline(self):
        denied, _ = alert.apply_observation(self.state, alert.OUTCOME_DENIED)
        moved, event = alert.apply_observation(
            denied, alert.OUTCOME_READABLE, scope=scope([one()])
        )
        self.assertEqual(event, alert.OBS_BASELINED)

    def test_readable_then_denied_then_readable_compares_to_last_readable(self):
        """Changes can happen while we are locked out.  They are changes."""

        before = scope([one()])
        state, _ = alert.apply_observation(self.state, alert.OUTCOME_READABLE,
                                           scope=before)
        state, _ = alert.apply_observation(state, alert.OUTCOME_DENIED)
        after = scope([one(value="https://moved.example")],
                      version_id=VERSION_B)
        state, event = alert.apply_observation(state, alert.OUTCOME_READABLE,
                                               scope=after)
        self.assertEqual(event, alert.OBS_REGAINED)
        delta = alert.compute_delta(before, after)
        self.assertTrue(alert.is_actionable(delta))
        self.assertEqual(delta["counts"].get(alert.DELTA_VALUE_CHANGED), 1)

    def test_a_source_failure_changes_nothing_we_learned(self):
        readable = scope([one()])
        state, _ = alert.apply_observation(self.state, alert.OUTCOME_READABLE,
                                           scope=readable)
        after, event = alert.apply_observation(state, alert.OUTCOME_FAILED)
        self.assertEqual(event, alert.OBS_UNCHANGED)
        self.assertEqual(after["access_state"], alert.ACCESS_READABLE)
        self.assertEqual(after["last_readable_digest"],
                         readable["semantic_sha256"])

    def test_no_access_state_claims_permanence(self):
        for name in alert.ACCESS_STATES:
            for forbidden in ("PERMANENT", "FOREVER", "INACCESSIBLE"):
                self.assertNotIn(forbidden, name.upper())
        self.assertIn("CURRENTLY", alert.ACCESS_DENIED)

    def test_access_state_never_encodes_the_confidentiality_class(self):
        for name in alert.ACCESS_STATES:
            for forbidden in ("PUBLIC", "REGISTERED", "APPLICATION",
                              "INVITE", "PRIVATE"):
                self.assertNotIn(forbidden, name.upper())


class DisappearanceTests(unittest.TestCase):
    def test_a_healthy_catalog_that_lacks_the_program_is_a_candidate(self):
        self.assertTrue(alert.program_presence_removal_candidate(
            was_account_visible=True, catalog_healthy=True,
            present_in_catalog=False))

    def test_an_account_source_failure_is_not_a_disappearance(self):
        self.assertFalse(alert.program_presence_removal_candidate(
            was_account_visible=True, catalog_healthy=False,
            present_in_catalog=False))

    def test_a_program_still_in_the_catalog_is_not_a_disappearance(self):
        self.assertFalse(alert.program_presence_removal_candidate(
            was_account_visible=True, catalog_healthy=True,
            present_in_catalog=True))

    def test_a_403_cannot_reach_the_disappearance_decision_at_all(self):
        """Denial is a scope-fetch outcome; presence is a catalog question."""

        state = alert.initial_program_state(UUID_A)
        denied, _ = alert.apply_observation(state, alert.OUTCOME_DENIED)
        self.assertEqual(denied["access_state"], alert.ACCESS_DENIED)
        self.assertFalse(alert.program_presence_removal_candidate(
            was_account_visible=True, catalog_healthy=True,
            present_in_catalog=True))


class DeltaTests(unittest.TestCase):
    def test_an_added_and_a_removed_asset_are_classified(self):
        before = scope([one()])
        after = scope([one(value="https://b.example", asset_id=ASSET_B)])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["counts"].get(alert.DELTA_ADDED), 1)
        self.assertEqual(delta["counts"].get(alert.DELTA_REMOVED), 1)

    def test_an_in_out_change_is_its_own_class(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier=api.OUT_OF_SCOPE_TIER)])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["counts"].get(alert.DELTA_STATUS_CHANGED), 1)
        change = delta["changes"][0]
        self.assertEqual(change["old_status"], api.SCOPE_IN)
        self.assertEqual(change["new_status"], api.SCOPE_OUT)

    def test_a_tier_move_inside_scope_is_not_an_in_out_change(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier="Tier 3")])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["counts"].get(alert.DELTA_TIER_CHANGED), 1)
        self.assertIsNone(delta["counts"].get(alert.DELTA_STATUS_CHANGED))

    def test_a_description_only_change_is_never_actionable(self):
        """Half of all observed assets carry prose."""

        before = scope([one(description="old wording")])
        after = scope([one(description="new wording")])
        delta = alert.compute_delta(before, after)
        self.assertTrue(delta["digest_changed"])
        self.assertEqual(delta["targeting_change_count"], 0)
        self.assertEqual(delta["descriptive_change_count"], 1)
        self.assertFalse(alert.is_actionable(delta))
        self.assertEqual(alert.plan_occurrences(
            delta, alert.canonical_program_key(UUID_A)), [])

    def test_a_required_skills_change_is_descriptive_not_targeting(self):
        before = scope([one(skills=[{"id": "1", "name": "Web"}])])
        after = scope([one(skills=[{"id": "2", "name": "Mobile"}])])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["targeting_change_count"], 0)
        self.assertFalse(alert.is_actionable(delta))

    def test_a_digest_change_alone_never_decides_actionability(self):
        before = scope([one(description="x")])
        after = scope([one(description="y")], version_id=VERSION_B)
        delta = alert.compute_delta(before, after)
        self.assertTrue(delta["digest_changed"])
        self.assertTrue(delta["version_changed"])
        self.assertFalse(alert.is_actionable(delta))

    def test_a_reissued_provider_id_is_not_a_phantom_add_and_remove(self):
        """Id stability across revisions is untested, so identity does not
        depend on it."""

        before = scope([one(asset_id=ASSET_A)])
        after = scope([one(asset_id=ASSET_C)])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["targeting_change_count"], 0)
        self.assertEqual(delta["id_reissue_suspected"], 1)

    def test_a_stable_id_with_a_new_value_is_a_value_change(self):
        before = scope([one(value="https://old.example")])
        after = scope([one(value="https://new.example")])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["counts"].get(alert.DELTA_VALUE_CHANGED), 1)
        self.assertEqual(delta["id_reissue_suspected"], 0)

    def test_a_move_into_an_uninterpretable_tier_claims_no_scope_exit(self):
        """Tier 4 and Tier 5 are real (119 and 50 assets) and undocumented."""

        for unknown in ("Tier 4", "Tier 5"):
            before = scope([one(tier="Tier 1")])
            after = scope([one(tier=unknown)])
            delta = alert.compute_delta(before, after)
            self.assertEqual(delta["counts"].get(alert.DELTA_TIER_UNRESOLVED), 1)
            self.assertIsNone(delta["counts"].get(alert.DELTA_STATUS_CHANGED))
            self.assertTrue(alert.is_actionable(delta))
            planned = alert.plan_occurrences(
                delta, alert.canonical_program_key(UUID_A))
            self.assertEqual([t["fact_type"] for t in planned],
                             [alert.FACT_ASSET_TIER_CHANGED])
            for transition in planned:
                self.assertNotEqual(transition["fact_type"],
                                    alert.FACT_ASSET_REMOVED)

    def test_a_move_out_of_an_uninterpretable_tier_claims_no_scope_entry(self):
        before = scope([one(tier="Tier 4")])
        after = scope([one(tier="Tier 1")])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["counts"].get(alert.DELTA_TIER_UNRESOLVED), 1)
        self.assertIsNone(delta["counts"].get(alert.DELTA_STATUS_CHANGED))

    def test_a_known_in_out_move_is_still_a_status_change(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier=api.OUT_OF_SCOPE_TIER)])
        delta = alert.compute_delta(before, after)
        self.assertEqual(delta["counts"].get(alert.DELTA_STATUS_CHANGED), 1)
        self.assertIsNone(delta["counts"].get(alert.DELTA_TIER_UNRESOLVED))

    def test_an_unresolved_tier_alert_never_says_entered_or_left(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier="Tier 4")])
        text = alert.render_alert(
            alert.compute_delta(before, after), program_name="P",
            program_handle=None, confidentiality_level=None, presence=None)
        lowered = text.lower()
        self.assertIn("scope effect unknown", lowered)
        for forbidden in ("entered scope", "left scope", "out_of_scope",
                          "in_scope"):
            self.assertNotIn(forbidden, lowered)

    def test_duplicate_rows_disagreeing_about_in_out_fail_closed(self):
        """The collector refuses these; this layer refuses them too."""

        broken = scope([one(tier="Tier 1")])
        twin = dict(broken["assets"][0])
        twin["provider_asset_id"] = ASSET_B
        twin["scope_status_provisional"] = api.SCOPE_OUT
        broken = dict(broken, assets=broken["assets"] + [twin])
        with self.assertRaises(alert.IntigritiAlertError):
            alert.compute_delta(broken, broken)

    def test_duplicate_rows_with_different_tiers_keep_the_whole_set(self):
        """Four of eight real duplicate groups carry three tiers at once."""

        rows = [one(asset_id=ASSET_A, tier="Tier 1"),
                one(asset_id=ASSET_B, tier="Tier 2"),
                one(asset_id=ASSET_C, tier="Tier 3")]
        many = scope(rows)
        fewer = scope(rows[:2])
        delta = alert.compute_delta(many, fewer)
        # The target is still in scope through the remaining rows.
        self.assertIsNone(delta["counts"].get(alert.DELTA_REMOVED))
        self.assertIsNone(delta["counts"].get(alert.DELTA_STATUS_CHANGED))
        # But the provider's tier set genuinely changed, and that is said.
        self.assertEqual(delta["counts"].get(alert.DELTA_TIER_CHANGED), 1)
        self.assertEqual(delta["duplicate_rows_folded"], 1)

    def test_an_unknown_tier_never_becomes_silently_in_scope(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier="Tier 9")])
        delta = alert.compute_delta(before, after)
        change = delta["changes"][0]
        self.assertEqual(change["new_status"], api.SCOPE_UNDETERMINED)
        self.assertNotEqual(change["new_status"], api.SCOPE_IN)

    def test_a_duplicated_target_row_disappearing_is_not_a_removal(self):
        """Found in the real corpus: 12 of 2564 assets duplicate a target.

        The collector keeps both rows when they agree about in/out, so a
        row-by-row diff would report the target removed when one twin goes --
        while it is still fully in scope through the other.
        """

        twin = scope([one(asset_id=ASSET_A),
                      one(asset_id=ASSET_B, description="second listing")])
        single = scope([one(asset_id=ASSET_A)])
        self.assertEqual(len(twin["assets"]), 2)
        delta = alert.compute_delta(twin, single)
        self.assertEqual(delta["targeting_change_count"], 0)
        self.assertFalse(alert.is_actionable(delta))
        self.assertEqual(alert.plan_occurrences(
            delta, alert.canonical_program_key(UUID_A)), [])

    def test_a_duplicated_target_is_folded_and_counted(self):
        twin = scope([one(asset_id=ASSET_A),
                      one(asset_id=ASSET_B, description="second listing")])
        delta = alert.compute_delta(twin, twin)
        self.assertEqual(delta["duplicate_rows_folded"], 1)
        self.assertEqual(delta["targeting_change_count"], 0)

    def test_removing_the_last_row_of_a_target_is_a_removal(self):
        twin = scope([one(asset_id=ASSET_A),
                      one(asset_id=ASSET_B, description="second listing")])
        empty = scope([])
        delta = alert.compute_delta(twin, empty)
        self.assertEqual(delta["counts"].get(alert.DELTA_REMOVED), 1)
        self.assertTrue(alert.is_actionable(delta))

    def test_scopes_of_different_programs_are_refused(self):
        with self.assertRaises(alert.IntigritiAlertError):
            alert.compute_delta(scope([one()]),
                                scope([one()], program_id=UUID_B))


class MetadataTests(unittest.TestCase):
    def row(self, **overrides):
        base = {
            "confidentiality_level": "Public",
            "following": False,
            "handle": "acme",
            "max_bounty": {"currency": "EUR", "value": 5000},
            "min_bounty": {"currency": "EUR", "value": 50},
            "name": "Acme Programme",
            "program_id": UUID_A,
            "status": "Open",
            "type": "Bug Bounty",
        }
        base.update(overrides)
        return base

    def test_a_status_change_is_metadata_not_a_scope_delta(self):
        delta = alert.program_metadata_delta(self.row(),
                                             self.row(status="Suspended"))
        self.assertEqual(delta["changed_fields"], ["status"])
        self.assertEqual(delta["new"]["status"], "Suspended")

    def test_a_confidentiality_change_is_metadata(self):
        delta = alert.program_metadata_delta(
            self.row(), self.row(confidentiality_level="Registered"))
        self.assertEqual(delta["changed_fields"], ["confidentiality_level"])

    def test_a_bounty_range_change_is_metadata(self):
        delta = alert.program_metadata_delta(
            self.row(), self.row(max_bounty={"currency": "EUR", "value": 9000}))
        self.assertEqual(delta["changed_fields"], ["max_bounty"])

    def test_the_reader_only_field_following_is_not_a_program_change(self):
        delta = alert.program_metadata_delta(self.row(),
                                             self.row(following=True))
        self.assertEqual(delta["changed_fields"], [])

    def test_a_first_observation_concludes_nothing(self):
        delta = alert.program_metadata_delta(None, self.row())
        self.assertTrue(delta["first_observation"])
        self.assertEqual(delta["changed_fields"], [])

    def test_metadata_fields_never_overlap_the_asset_delta_classes(self):
        self.assertFalse(set(alert.METADATA_FIELDS) & set(alert.DELTA_CLASSES))
        self.assertNotIn(alert.FACT_PROGRAM_METADATA_CHANGED, alert.FACT_TYPES)


class TargetingDigestTests(unittest.TestCase):
    """Seven real retained pairs; every one a status flip, assets identical."""

    def program(self, assets=None, status_value="Open", version_id=VERSION_A,
                confidentiality="Registered"):
        document = scope_document(program_id=UUID_A, version_id=version_id,
                                  assets=assets, confidentiality=confidentiality)
        document["status"] = {"id": 1, "value": status_value}
        return api.build_scope(document, program_id=UUID_A, account_alias=ALIAS)

    def test_a_status_only_change_moves_the_artifact_not_the_targeting(self):
        before = self.program([one()], status_value="Suspended")
        after = self.program([one()], status_value="Open")
        delta = alert.compute_delta(before, after)
        self.assertTrue(delta["digest_changed"])
        self.assertFalse(alert.targeting_changed(before, after))
        self.assertEqual(delta["targeting_change_count"], 0)
        self.assertFalse(alert.is_actionable(delta))
        self.assertEqual(alert.explain_artifact_change(before, after),
                         alert.EXPLAINED_METADATA)

    def test_a_confidentiality_change_is_metadata_not_targeting(self):
        before = self.program([one()], confidentiality="Public")
        after = self.program([one()], confidentiality="Registered")
        self.assertFalse(alert.targeting_changed(before, after))
        self.assertEqual(alert.explain_artifact_change(before, after),
                         alert.EXPLAINED_METADATA)

    def test_a_description_only_change_leaves_the_targeting_digest_still(self):
        before = self.program([one(description="old")])
        after = self.program([one(description="new")])
        self.assertTrue(alert.compute_delta(before, after)["digest_changed"])
        self.assertFalse(alert.targeting_changed(before, after))
        self.assertEqual(alert.explain_artifact_change(before, after),
                         alert.EXPLAINED_DESCRIPTIVE)

    def test_a_required_skills_change_leaves_the_targeting_digest_still(self):
        before = self.program([one(skills=[{"id": "1", "name": "Web"}])])
        after = self.program([one(skills=[{"id": "2", "name": "Mobile"}])])
        self.assertFalse(alert.targeting_changed(before, after))

    def test_a_provider_revision_bump_alone_leaves_the_targeting_digest_still(self):
        before = self.program([one()], version_id=VERSION_A)
        after = self.program([one()], version_id=VERSION_B)
        self.assertTrue(alert.compute_delta(before, after)["digest_changed"])
        self.assertFalse(alert.targeting_changed(before, after))

    def test_an_added_asset_moves_the_targeting_digest(self):
        before = self.program([one()])
        after = self.program([one(), one(value="https://b.example",
                                         asset_id=ASSET_B)])
        self.assertTrue(alert.targeting_changed(before, after))
        self.assertTrue(alert.is_actionable(alert.compute_delta(before, after)))

    def test_a_removed_asset_moves_the_targeting_digest(self):
        before = self.program([one(), one(value="https://b.example",
                                          asset_id=ASSET_B)])
        after = self.program([one()])
        self.assertTrue(alert.targeting_changed(before, after))

    def test_a_tier_set_change_moves_the_targeting_digest(self):
        before = self.program([one(tier="Tier 1")])
        after = self.program([one(tier="Tier 3")])
        self.assertTrue(alert.targeting_changed(before, after))

    def test_tier_four_to_tier_five_moves_the_digest_without_a_scope_claim(self):
        before = self.program([one(tier="Tier 4")])
        after = self.program([one(tier="Tier 5")])
        self.assertTrue(alert.targeting_changed(before, after))
        delta = alert.compute_delta(before, after)
        # Both sides are uninterpretable, so "status unchanged" is an artefact
        # of both being unreadable -- not evidence the scope effect is nil.
        self.assertEqual(delta["counts"].get(alert.DELTA_TIER_UNRESOLVED), 1)
        self.assertIsNone(delta["counts"].get(alert.DELTA_TIER_CHANGED))
        self.assertIsNone(delta["counts"].get(alert.DELTA_STATUS_CHANGED))
        self.assertEqual(delta["changes"][0]["old_status"],
                         api.SCOPE_UNDETERMINED)
        self.assertEqual(delta["changes"][0]["new_status"],
                         api.SCOPE_UNDETERMINED)

    def test_duplicate_row_churn_without_effective_change_is_invisible(self):
        twin = self.program([one(asset_id=ASSET_A),
                             one(asset_id=ASSET_B, description="second")])
        single = self.program([one(asset_id=ASSET_A)])
        self.assertFalse(alert.targeting_changed(twin, single))
        delta = alert.compute_delta(twin, single)
        self.assertIsNone(delta["counts"].get(alert.DELTA_REMOVED))

    def test_a_reissued_asset_id_does_not_move_the_targeting_digest(self):
        before = self.program([one(asset_id=ASSET_A)])
        after = self.program([one(asset_id=ASSET_C)])
        self.assertFalse(alert.targeting_changed(before, after))

    def test_the_digest_is_stable_across_asset_order(self):
        first = self.program([one(), one(value="https://b.example",
                                         asset_id=ASSET_B)])
        second = self.program([one(value="https://b.example",
                                   asset_id=ASSET_B), one()])
        self.assertEqual(alert.targeting_digest(first),
                         alert.targeting_digest(second))

    def test_the_targeting_digest_and_the_delta_always_agree(self):
        cases = (
            (self.program([one()], status_value="Suspended"),
             self.program([one()], status_value="Open")),
            (self.program([one(description="a")]),
             self.program([one(description="b")])),
            (self.program([one()]),
             self.program([one(), one(value="https://b.example",
                                      asset_id=ASSET_B)])),
            (self.program([one(tier="Tier 1")]),
             self.program([one(tier=api.OUT_OF_SCOPE_TIER)])),
            (self.program([one(tier="Tier 4")]),
             self.program([one(tier="Tier 5")])),
            (self.program([one()]), self.program([one()])),
        )
        for before, after in cases:
            report = alert.consistency(before, after)
            self.assertTrue(report["agree"], report)

    def test_an_unexplained_artifact_change_is_named_as_such(self):
        """A field nobody compares moved.  That must stay visible."""

        before = self.program([one()])
        after = dict(before, rejected_asset_counts={"asset_missing_field": 1},
                     semantic_sha256="0" * 64)
        self.assertEqual(alert.explain_artifact_change(before, after),
                         alert.EXPLAINED_UNEXPLAINED)
        self.assertFalse(alert.targeting_changed(before, after))

    def test_an_unchanged_artifact_has_nothing_to_explain(self):
        before = self.program([one()])
        self.assertIsNone(alert.explain_artifact_change(before, before))


class SignalIndependenceTests(unittest.TestCase):
    """Four of six observed changes had no activity and no version move."""

    def setUp(self):
        self.before = scope([one()])
        self.after = scope([one(), one(value="https://b.example",
                                       asset_id=ASSET_B)])
        self.delta = alert.compute_delta(self.before, self.after)

    def test_an_alert_is_possible_with_no_activity(self):
        provenance = alert.signal_provenance(
            activity_signalled=False, activity_to_version_ids=[],
            version_changed=False, catalog_row_changed=False,
            rotation_selected=True,
            previous_digest=self.before["semantic_sha256"],
            new_digest=self.after["semantic_sha256"])
        self.assertTrue(alert.is_actionable(self.delta))
        self.assertFalse(provenance["detected_by_activity"])
        self.assertTrue(provenance["rotation_selected"])

    def test_an_alert_is_possible_with_an_unchanged_version_id(self):
        self.assertEqual(self.before["scope_version_id"],
                         self.after["scope_version_id"])
        self.assertFalse(self.delta["version_changed"])
        self.assertTrue(alert.is_actionable(self.delta))

    def test_an_alert_is_possible_with_an_unchanged_catalog_row(self):
        provenance = alert.signal_provenance(
            activity_signalled=False, activity_to_version_ids=[],
            version_changed=False, catalog_row_changed=False,
            rotation_selected=True, previous_digest="a", new_digest="b")
        self.assertFalse(provenance["catalog_row_changed"])
        self.assertTrue(alert.is_actionable(self.delta))

    def test_provenance_is_evidence_and_carries_no_authority(self):
        provenance = alert.signal_provenance(
            activity_signalled=True, activity_to_version_ids=[VERSION_B],
            version_changed=True, catalog_row_changed=True,
            rotation_selected=False, previous_digest="a", new_digest="b")
        self.assertEqual(provenance["activity_to_version_ids"], [VERSION_B])
        # No field in provenance can make an empty delta actionable.
        empty = alert.compute_delta(self.before, self.before)
        self.assertFalse(alert.is_actionable(empty))


class OccurrenceTests(unittest.TestCase):
    def key(self):
        return alert.canonical_program_key(UUID_A)

    def plan(self, before, after):
        return alert.plan_occurrences(alert.compute_delta(before, after),
                                      self.key())

    def test_add_remove_add_produces_three_distinct_occurrences(self):
        empty = scope([])
        present = scope([one()])
        first = self.plan(empty, present)
        second = self.plan(present, empty)
        third = self.plan(empty, present)
        self.assertEqual([t["fact_type"] for t in first],
                         [alert.FACT_ASSET_ADDED])
        self.assertEqual([t["fact_type"] for t in second],
                         [alert.FACT_ASSET_REMOVED])
        self.assertEqual([t["fact_type"] for t in third],
                         [alert.FACT_ASSET_ADDED])

        subject = first[0]["semantic_subject_id"]
        self.assertEqual(second[0]["semantic_subject_id"], subject)
        self.assertEqual(third[0]["semantic_subject_id"], subject)
        ids = {
            alert.occurrence_id(subject, 1, first[0]["transition_signature"]),
            alert.occurrence_id(subject, 2, second[0]["transition_signature"]),
            alert.occurrence_id(subject, 3, third[0]["transition_signature"]),
        }
        self.assertEqual(len(ids), 3)

    def test_the_first_and_third_transition_share_a_signature_not_an_id(self):
        empty = scope([])
        present = scope([one()])
        add = self.plan(empty, present)[0]
        again = self.plan(empty, present)[0]
        self.assertEqual(add["transition_signature"],
                         again["transition_signature"])
        subject = add["semantic_subject_id"]
        self.assertNotEqual(
            alert.occurrence_id(subject, 1, add["transition_signature"]),
            alert.occurrence_id(subject, 3, again["transition_signature"]),
        )

    def test_a_retry_replays_the_same_occurrence(self):
        empty = scope([])
        present = scope([one()])
        first = self.plan(empty, present)[0]
        retry = self.plan(empty, present)[0]
        subject = first["semantic_subject_id"]
        self.assertEqual(
            alert.occurrence_id(subject, 1, first["transition_signature"]),
            alert.occurrence_id(subject, 1, retry["transition_signature"]),
        )

    def test_a_value_change_decomposes_into_two_subjects(self):
        before = scope([one(value="https://old.example")])
        after = scope([one(value="https://new.example")])
        planned = self.plan(before, after)
        self.assertEqual(sorted(t["fact_type"] for t in planned),
                         [alert.FACT_ASSET_ADDED, alert.FACT_ASSET_REMOVED])
        self.assertEqual(len({t["semantic_subject_id"] for t in planned}), 2)

    def test_a_type_change_moves_to_a_different_subject(self):
        """The subject is (type, value): moving either half moves the subject.

        Reusing the new type for the departing half collapsed both facts onto
        one subject, which would have made a target simultaneously arrive and
        leave.
        """

        before = scope([one(kind="Url")])
        after = scope([one(kind="Wildcard")])
        planned = self.plan(before, after)
        self.assertEqual(sorted(t["fact_type"] for t in planned),
                         [alert.FACT_ASSET_ADDED, alert.FACT_ASSET_REMOVED])
        self.assertEqual(len({t["semantic_subject_id"] for t in planned}), 2)
        departing = next(t for t in planned
                         if t["fact_type"] == alert.FACT_ASSET_REMOVED)
        arriving = next(t for t in planned
                        if t["fact_type"] == alert.FACT_ASSET_ADDED)
        self.assertEqual(departing["asset_type"], "Url")
        self.assertEqual(arriving["asset_type"], "Wildcard")

    def test_a_tier_change_is_durable_on_one_subject(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier="Tier 3")])
        planned = self.plan(before, after)
        self.assertEqual([t["fact_type"] for t in planned],
                         [alert.FACT_ASSET_TIER_CHANGED])
        self.assertEqual(planned[0]["old_status"], "Tier 1")
        self.assertEqual(planned[0]["new_status"], "Tier 3")

    def test_a_status_change_keeps_one_subject(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier=api.OUT_OF_SCOPE_TIER)])
        planned = self.plan(before, after)
        self.assertEqual(len(planned), 1)
        self.assertEqual(planned[0]["fact_type"],
                         alert.FACT_ASSET_STATUS_CHANGED)

    def test_a_subject_cannot_collide_with_another_provider(self):
        subject = alert.semantic_subject_id(self.key(), "Url", "https://a.example")
        other = alert.semantic_subject_id(
            alert.canonical_program_key(UUID_B), "Url", "https://a.example")
        self.assertNotEqual(subject, other)
        with self.assertRaises(alert.IntigritiAlertError):
            alert.semantic_subject_id("bugcrowd:x", "Url", "https://a.example")

    def test_every_transition_declares_its_provider(self):
        for transition in self.plan(scope([]), scope([one()])):
            self.assertEqual(transition["provider"], alert.PROVIDER)

    def test_an_occurrence_sequence_must_be_positive(self):
        for bad in (0, -1, "1"):
            with self.assertRaises(alert.IntigritiAlertError):
                alert.occurrence_id("subject", bad, "signature")

    def test_an_unsupported_fact_type_is_refused(self):
        with self.assertRaises(alert.IntigritiAlertError):
            alert.transition_signature(self.key(), "Url", "https://a.example",
                                       "ASSET_RENAMED", None, api.SCOPE_IN)


class AlertContentTests(unittest.TestCase):
    def delta(self, count=2):
        before = scope([one()])
        after = scope([one()] + [
            one(value=f"https://n{index}.example",
                asset_id=f"{index:08d}-3434-5656-7878-909090909090")
            for index in range(count)
        ])
        return alert.compute_delta(before, after)

    def render(self, delta, **kwargs):
        options = {
            "program_name": "Acme Programme",
            "program_handle": "acme",
            "confidentiality_level": "Registered",
            "presence": "ACCOUNT_ONLY",
        }
        options.update(kwargs)
        return alert.render_alert(delta, **options)

    def test_the_alert_names_the_platform_program_and_change(self):
        text = self.render(self.delta())
        self.assertIn("Intigriti", text)
        self.assertIn("Acme Programme", text)
        self.assertIn("added 2", text)

    def test_the_alert_leaks_no_internals(self):
        text = self.render(self.delta())
        for forbidden in (UUID_A, VERSION_A, "semantic_sha256", "/var/lib",
                          "cursor", "occurrence_seq", "subject"):
            self.assertNotIn(forbidden, text)

    def test_a_large_delta_is_bounded_but_reports_exact_totals(self):
        delta = self.delta(count=40)
        text = self.render(delta)
        listed = [line for line in text.splitlines()
                  if line.startswith("  +")]
        self.assertEqual(len(listed), alert.MAX_LISTED_ASSETS)
        self.assertIn("40 total", text)

    def test_descriptive_edits_are_mentioned_as_not_scope_changes(self):
        before = scope([one(description="old"), one(value="https://b.example",
                                                    asset_id=ASSET_B)])
        after = scope([one(description="new"),
                       one(value="https://b.example", asset_id=ASSET_B),
                       one(value="https://c.example", asset_id=ASSET_C)])
        text = self.render(alert.compute_delta(before, after))
        self.assertIn("descriptive", text)
        self.assertIn("not scope changes", text)

    def test_a_non_actionable_delta_cannot_be_rendered(self):
        before = scope([one(description="old")])
        after = scope([one(description="new")])
        with self.assertRaises(alert.IntigritiAlertError):
            self.render(alert.compute_delta(before, after))

    def test_the_presence_label_is_not_a_confidentiality_claim(self):
        text = self.render(self.delta(), presence="ACCOUNT_ONLY",
                           confidentiality_level="Public")
        self.assertIn("ACCOUNT_ONLY", text)
        self.assertIn("Public", text)
        for forbidden in ("private", "invite-only", "confidential"):
            self.assertNotIn(forbidden, text.lower())

    def test_an_out_of_scope_move_reads_as_a_status_change(self):
        before = scope([one(tier="Tier 1")])
        after = scope([one(tier=api.OUT_OF_SCOPE_TIER)])
        text = self.render(alert.compute_delta(before, after))
        self.assertIn("in/out changed", text)
        self.assertIn(api.SCOPE_OUT, text)


def untiered(value="https://a.example", asset_id=ASSET_A):
    """A target the provider listed without any tier.

    Not hypothetical: ``tier`` is optional in the provider document and the
    collector carries its absence rather than guessing, so ``_tier`` answers
    None and the canonical status is ``undetermined``.
    """

    return dict(one(value=value, asset_id=asset_id), tier=None)


class GenericIdentityTests(unittest.TestCase):
    """New facts are keyed by the provider-neutral core, and only by it."""

    def key(self):
        return alert.canonical_program_key(UUID_A)

    def plan(self, before, after):
        return alert.plan_occurrences(alert.compute_delta(before, after),
                                      self.key())

    def test_a_new_subject_matches_the_generic_core(self):
        item = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                         canonical_program_key=self.key(), asset_type="Url",
                         canonical_value="https://b.example",
                         fact_type=gate.FACT_ASSET_ADDED,
                         old_state=None, new_state=api.SCOPE_IN)
        transition = self.plan(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))[0]
        self.assertEqual(transition["semantic_subject_id"],
                         gate.semantic_subject_id(item))
        self.assertEqual(transition["transition_signature"],
                         gate.transition_signature(item))

    def test_generic_and_legacy_identity_differ_and_that_is_expected(self):
        """Never assertEqual here.

        Bugcrowd's bridge asserts legacy == generic because its live ledger was
        written under the legacy algorithm.  Intigriti's was not, so equality
        would be asserting the opposite of the cutover.
        """

        transition = self.plan(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))[0]
        legacy_subject = alert._legacy_semantic_subject_id(
            self.key(), transition["asset_type"], transition["value"])
        self.assertNotEqual(transition["semantic_subject_id"], legacy_subject)
        self.assertNotEqual(
            transition["transition_signature"],
            alert._legacy_transition_signature(
                legacy_subject, transition["fact_type"],
                transition["old_status"], transition["new_status"]))
        self.assertNotEqual(
            alert.occurrence_id(transition["semantic_subject_id"], 1,
                                transition["transition_signature"]),
            alert._legacy_occurrence_id(legacy_subject, 1, "signature"))

    def test_occurrence_id_matches_the_generic_core(self):
        transition = self.plan(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))[0]
        subject = transition["semantic_subject_id"]
        signature = transition["transition_signature"]
        self.assertEqual(alert.occurrence_id(subject, 1, signature),
                         gate.occurrence_id(subject, 1, signature))

    def test_a_foreign_program_key_is_still_refused(self):
        with self.assertRaises(alert.IntigritiAlertError):
            alert.semantic_subject_id("bugcrowd:x", "Url", "https://a.example")

    def test_no_write_path_reaches_a_legacy_helper(self):
        """Structural, and deliberately so.

        The legacy algorithm has exactly one remaining job -- letting records
        written before the cutover be verified by recomputation -- and a value
        it produced must never reach a new record.  Names are cheap to grep and
        impossible to reach by accident.
        """

        source = Path(alert.__file__).read_text(encoding="utf-8")
        head, marker, _ = source.partition("def _legacy_semantic_subject_id")
        self.assertTrue(marker, "the historical helpers must still exist")
        # Everything above the helpers is the live module: definitions and
        # every call the write path can make.
        self.assertNotIn("_legacy_", head)
        for name in ("provider_intigriti_alert_worker.py",
                     "provider_intigriti_handoff.py",
                     "provider_intigriti_gate_adapter.py",
                     "provider_intigriti_account_worker.py"):
            self.assertNotIn(
                "_legacy_", (ROOT / name).read_text(encoding="utf-8"))


class UnrepresentableTransitionTests(unittest.TestCase):
    """A transition the shared vocabulary cannot say is kept, not invented."""

    def key(self):
        return alert.canonical_program_key(UUID_A)

    def plan(self, before, after):
        return alert.plan_occurrences(alert.compute_delta(before, after),
                                      self.key())

    def test_a_tier_move_from_no_tier_is_unrepresentable(self):
        planned = self.plan(scope([untiered()]),
                            scope([one(tier="Tier 1")], version_id=VERSION_B))
        self.assertEqual(len(planned), 1)
        transition = planned[0]
        self.assertFalse(transition["deliverable"])
        self.assertEqual(transition["reason"],
                         alert.IDENTITY_TIER_STATE_UNREPRESENTABLE)
        self.assertIn(transition["reason"], alert.UNREPRESENTABLE_REASONS)

    def test_it_carries_no_identity_at_all(self):
        transition = self.plan(
            scope([untiered()]),
            scope([one(tier="Tier 1")], version_id=VERSION_B))[0]
        self.assertNotIn("semantic_subject_id", transition)
        self.assertNotIn("transition_signature", transition)

    def test_it_keeps_the_evidence_of_what_moved(self):
        transition = self.plan(
            scope([untiered()]),
            scope([one(tier="Tier 1")], version_id=VERSION_B))[0]
        self.assertEqual(transition["fact_type"], alert.FACT_ASSET_TIER_CHANGED)
        self.assertIsNone(transition["old_status"])
        self.assertEqual(transition["new_status"], "Tier 1")
        self.assertEqual(transition["value"], "https://a.example")

    def test_one_unrepresentable_target_does_not_cost_the_others(self):
        """The refusal is caught per transition, not per delta."""

        before = scope([untiered(), one(value="https://b.example",
                                        asset_id=ASSET_B)])
        after = scope([one(tier="Tier 1"),
                       one(value="https://b.example", asset_id=ASSET_B),
                       one(value="https://c.example", asset_id=ASSET_C)],
                      version_id=VERSION_B)
        planned = self.plan(before, after)
        deliverable = [t for t in planned if t["deliverable"]]
        refused = [t for t in planned if not t["deliverable"]]
        self.assertEqual(len(refused), 1)
        self.assertEqual(len(deliverable), 1)
        self.assertEqual(deliverable[0]["fact_type"], alert.FACT_ASSET_ADDED)

    def test_representable_transitions_still_carry_identity(self):
        planned = self.plan(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        for transition in planned:
            self.assertTrue(transition["deliverable"])
            self.assertNotIn("reason", transition)
            self.assertIn("semantic_subject_id", transition)


class OccurrenceRenderingTests(unittest.TestCase):
    """One occurrence, one message, and only the claims the evidence carries.

    The transitions here are produced by ``plan_occurrences`` from real deltas
    rather than hand-written, so what is rendered is what the dry-run consumer
    actually receives.
    """

    OPTIONS = {
        "program_name": "Acme Programme",
        "program_handle": "acme",
        "confidentiality_level": "Registered",
    }

    def transitions(self, before, after):
        key = alert.canonical_program_key(UUID_A)
        return alert.plan_occurrences(alert.compute_delta(before, after), key)

    def only(self, before, after):
        planned = self.transitions(before, after)
        self.assertEqual(len(planned), 1)
        return planned[0]

    def render(self, transition, **kwargs):
        options = dict(self.OPTIONS)
        options.update(kwargs)
        return alert.render_occurrence(transition, **options)

    def assert_absent(self, text, forbidden):
        lowered = text.lower()
        for phrase in forbidden:
            self.assertNotIn(phrase, lowered)

    # ----------------------------------------------------------------- shape

    def test_the_message_names_the_platform_the_programme_and_one_target(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        text = self.render(transition)
        self.assertIn("Intigriti", text)
        self.assertIn("Acme Programme", text)
        self.assertIn("acme", text)
        self.assertIn("https://b.example", text)
        self.assertNotIn("https://a.example", text)

    def test_the_message_leaks_no_internals(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        text = self.render(transition)
        for forbidden in (UUID_A, VERSION_A, ASSET_B, "semantic_sha256",
                          "/var/lib", "cursor", "occurrence_seq", "subject"):
            self.assertNotIn(forbidden, text)

    def test_every_label_is_reviewed_vocabulary(self):
        cases = (
            (scope([one()]), scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)])),
            (scope([one(), one(value="https://b.example", asset_id=ASSET_B)]),
             scope([one()])),
            (scope([one(tier=api.OUT_OF_SCOPE_TIER)]), scope([one(tier="Tier 1")])),
            (scope([one(tier="Tier 1")]), scope([one(tier=api.OUT_OF_SCOPE_TIER)])),
            (scope([one(tier="Tier 4")]), scope([one(tier="Tier 5")])),
        )
        for before, after in cases:
            for transition in self.transitions(before, after):
                self.assertIn(alert.occurrence_label(transition),
                              alert.OCCURRENCE_LABELS)

    # ------------------------------------------- B: None -> out_of_scope

    def test_an_out_of_scope_addition_claims_no_new_testable_surface(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B,
                              tier=api.OUT_OF_SCOPE_TIER)]))
        self.assertEqual(transition["fact_type"], alert.FACT_ASSET_ADDED)
        self.assertIsNone(transition["old_status"])
        self.assertEqual(transition["new_status"], api.SCOPE_OUT)
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_ADDED_OUT_OF_SCOPE)
        text = self.render(transition)
        self.assertIn(alert.OCC_ADDED_OUT_OF_SCOPE, text)
        self.assert_absent(text, (
            "new target", "new attack surface", "attack surface",
            "added to scope", "program expanded", "programme expanded",
            "in scope", "in-scope", "entered scope", "now testable",
        ))

    # ------------------------------------------- C: in_scope -> None

    def test_an_absent_in_scope_record_stays_a_document_level_claim(self):
        transition = self.only(
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]),
            scope([one()]))
        self.assertEqual(transition["fact_type"], alert.FACT_ASSET_REMOVED)
        self.assertEqual(transition["old_status"], api.SCOPE_IN)
        self.assertIsNone(transition["new_status"])
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_ABSENT_WAS_IN_SCOPE)
        text = self.render(transition)
        self.assertIn("not present in the current readable scope document",
                      text)
        self.assert_absent(text, (
            "left scope", "descoped", "removed from the program",
            "removed from the programme", "removed from scope",
            "no longer allowed", "no longer in scope", "out of the program",
        ))

    # ------------------------------------------- D: out_of_scope -> in_scope

    def test_an_out_to_in_move_is_named_as_entry_into_scope(self):
        transition = self.only(scope([one(tier=api.OUT_OF_SCOPE_TIER)]),
                               scope([one(tier="Tier 1")]))
        self.assertEqual(transition["fact_type"],
                         alert.FACT_ASSET_STATUS_CHANGED)
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_ENTERED_SCOPE)
        text = self.render(transition)
        self.assertIn(alert.OCC_ENTERED_SCOPE, text)
        self.assertIn("entry into scope", text)
        self.assert_absent(text, ("scope effect unknown", "unresolved"))

    # ------------------------------------------- E: in_scope -> out_of_scope

    def test_an_in_to_out_move_is_named_as_movement_out_of_scope(self):
        transition = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier=api.OUT_OF_SCOPE_TIER)]))
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_LEFT_SCOPE)
        text = self.render(transition)
        self.assertIn(alert.OCC_LEFT_SCOPE, text)
        self.assertIn("movement out of scope", text)
        self.assert_absent(text, ("scope effect unknown", "unresolved"))

    def test_entry_and_exit_are_not_confusable_with_one_another(self):
        entering = self.render(self.only(
            scope([one(tier=api.OUT_OF_SCOPE_TIER)]), scope([one(tier="Tier 1")])))
        leaving = self.render(self.only(
            scope([one(tier="Tier 1")]), scope([one(tier=api.OUT_OF_SCOPE_TIER)])))
        self.assertNotEqual(entering, leaving)
        self.assertNotIn(alert.OCC_LEFT_SCOPE, entering)
        self.assertNotIn(alert.OCC_ENTERED_SCOPE, leaving)

    # ------------------------------------------- F: unresolved tiers

    def test_an_uninterpretable_tier_move_stays_unresolved(self):
        transition = self.only(scope([one(tier="Tier 4")]),
                               scope([one(tier="Tier 5")]))
        self.assertEqual(transition["fact_type"], alert.FACT_ASSET_TIER_CHANGED)
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_TIER_UNRESOLVED)
        text = self.render(transition)
        self.assertIn("scope effect unknown", text)
        self.assert_absent(text, ("entered scope", "left scope", "now in scope",
                                  "now out of scope", "entry into scope",
                                  "movement out of scope"))

    def test_a_resolvable_tier_move_says_the_answer_did_not_change(self):
        """Tier 1 -> Tier 3 keeps a readable in/out answer, and now says so.

        The comparison already knew this; the occurrence used to throw it away
        and report "unknown" for a move it had positively resolved.
        """

        transition = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier="Tier 3")]))
        self.assertEqual(transition["scope_effect"],
                         alert.SCOPE_EFFECT_UNCHANGED)
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_TIER_SCOPE_UNCHANGED)
        text = self.render(transition)
        self.assertIn("in/out answer for this target is unchanged", text)
        self.assert_absent(text, ("scope effect unknown", "entered scope",
                                  "left scope"))

    def test_an_addition_on_an_uninterpretable_tier_is_unresolved(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B,
                              tier="Tier 4")]))
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_ADDED_UNRESOLVED)
        text = self.render(transition)
        self.assertIn("scope effect unknown", text)
        self.assert_absent(text, ("in scope", "in-scope", "out of scope"))

    # --------------------------------------------------- in-scope addition

    def test_an_in_scope_addition_may_be_called_a_new_in_scope_record(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_ADDED_IN_SCOPE)
        text = self.render(transition)
        self.assertIn(alert.OCC_ADDED_IN_SCOPE, text)
        self.assertIn("in-scope tier", text)

    # --------------------------------------------------------- rejections

    def test_an_unsupported_fact_type_is_refused_rather_than_guessed(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        broken = dict(transition, fact_type="ASSET_TELEPORTED")
        with self.assertRaises(alert.IntigritiAlertError):
            alert.occurrence_label(broken)

    def test_a_status_change_that_is_not_a_scope_move_is_refused(self):
        transition = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        broken = dict(transition,
                      fact_type=alert.FACT_ASSET_STATUS_CHANGED,
                      old_status="undetermined", new_status=api.SCOPE_IN)
        with self.assertRaises(alert.IntigritiAlertError):
            alert.occurrence_label(broken)

    def test_the_renderer_takes_no_delta_and_cannot_see_sibling_facts(self):
        """Structural, not textual: the signature has no way in for a delta."""

        import inspect
        parameters = inspect.signature(alert.render_occurrence).parameters
        self.assertEqual(list(parameters)[0], "transition")
        for forbidden in ("delta", "record", "changes", "counts"):
            self.assertNotIn(forbidden, parameters)


class TierScopeEffectTests(unittest.TestCase):
    """What a change did to the in/out answer survives to the occurrence."""

    OPTIONS = {
        "program_name": "Acme Programme",
        "program_handle": "acme",
        "confidentiality_level": "Registered",
    }

    def key(self):
        return alert.canonical_program_key(UUID_A)

    def only(self, before, after):
        planned = alert.plan_occurrences(alert.compute_delta(before, after),
                                         self.key())
        self.assertEqual(len(planned), 1)
        return planned[0]

    def render(self, transition):
        return alert.render_occurrence(transition, **self.OPTIONS)

    # ------------------------------------------------------ the distinction

    def test_a_resolvable_tier_move_is_recorded_as_unchanged(self):
        transition = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier="Tier 3")]))
        self.assertEqual(transition["fact_type"], alert.FACT_ASSET_TIER_CHANGED)
        self.assertEqual(transition["scope_effect"],
                         alert.SCOPE_EFFECT_UNCHANGED)

    def test_an_uninterpretable_tier_move_is_recorded_as_unresolved(self):
        transition = self.only(scope([one(tier="Tier 4")]),
                               scope([one(tier="Tier 5")]))
        self.assertEqual(transition["fact_type"], alert.FACT_ASSET_TIER_CHANGED)
        self.assertEqual(transition["scope_effect"],
                         alert.SCOPE_EFFECT_UNRESOLVED)

    def test_the_two_tier_cases_are_no_longer_the_same_occurrence_meaning(self):
        resolvable = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier="Tier 3")]))
        unresolved = self.only(scope([one(tier="Tier 4")]),
                               scope([one(tier="Tier 5")]))
        self.assertNotEqual(alert.occurrence_label(resolvable),
                            alert.occurrence_label(unresolved))

    def test_a_status_move_records_entry_and_exit(self):
        entering = self.only(scope([one(tier=api.OUT_OF_SCOPE_TIER)]),
                             scope([one(tier="Tier 1")]))
        leaving = self.only(scope([one(tier="Tier 1")]),
                            scope([one(tier=api.OUT_OF_SCOPE_TIER)]))
        self.assertEqual(entering["scope_effect"], alert.SCOPE_EFFECT_ENTERED)
        self.assertEqual(leaving["scope_effect"], alert.SCOPE_EFFECT_LEFT)

    def test_an_appearing_or_vanishing_record_makes_no_scope_claim(self):
        added = self.only(
            scope([one()]),
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]))
        removed = self.only(
            scope([one(), one(value="https://b.example", asset_id=ASSET_B)]),
            scope([one()]))
        for transition in (added, removed):
            self.assertEqual(transition["scope_effect"],
                             alert.SCOPE_EFFECT_NOT_APPLICABLE)

    def test_every_scope_effect_is_reviewed_vocabulary(self):
        cases = (
            (scope([one(tier="Tier 1")]), scope([one(tier="Tier 3")])),
            (scope([one(tier="Tier 4")]), scope([one(tier="Tier 5")])),
            (scope([one(tier=api.OUT_OF_SCOPE_TIER)]), scope([one(tier="Tier 1")])),
            (scope([one()]), scope([one(), one(value="https://b.example",
                                               asset_id=ASSET_B)])),
        )
        for before, after in cases:
            for transition in alert.plan_occurrences(
                    alert.compute_delta(before, after), self.key()):
                self.assertIn(transition["scope_effect"], alert.SCOPE_EFFECTS)

    def test_an_unreviewed_scope_effect_is_refused(self):
        with self.assertRaises(alert.IntigritiAlertError):
            alert._transition(self.key(), "Url", "https://a.example",
                              alert.FACT_ASSET_ADDED, None, api.SCOPE_IN,
                              "probably_fine")

    # ------------------------------------- the renderer reads it, not the tiers

    def test_the_renderer_reads_the_field_and_not_the_tier_names(self):
        """Same tier strings, opposite answers, different meaning.

        If the label came from the text, flipping only the recorded answer
        would change nothing.
        """

        transition = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier="Tier 3")]))
        flipped = dict(transition,
                       scope_effect=alert.SCOPE_EFFECT_UNRESOLVED)
        self.assertEqual(transition["old_status"], flipped["old_status"])
        self.assertEqual(transition["new_status"], flipped["new_status"])
        self.assertEqual(alert.occurrence_label(transition),
                         alert.OCC_TIER_SCOPE_UNCHANGED)
        self.assertEqual(alert.occurrence_label(flipped),
                         alert.OCC_TIER_UNRESOLVED)
        self.assertIn("scope effect unknown", self.render(flipped))

    def test_a_tier_transition_without_a_reviewed_answer_fails_closed(self):
        transition = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier="Tier 3")]))
        for broken in (dict(transition, scope_effect="whatever"),
                       {k: v for k, v in transition.items()
                        if k != "scope_effect"}):
            with self.assertRaises(alert.IntigritiAlertError):
                alert.occurrence_label(broken)

    def test_an_unresolved_move_still_claims_nothing_about_scope(self):
        text = self.render(self.only(scope([one(tier="Tier 4")]),
                                     scope([one(tier="Tier 5")])))
        for forbidden in ("entered scope", "left scope", "in scope",
                          "out of scope", "now in", "now out"):
            self.assertNotIn(forbidden, text.lower())

    # --------------------------------------------------- identity is untouched

    def test_the_field_moves_no_identity(self):
        """It is not hashed, and the proof is that the gate never sees it."""

        transition = self.only(scope([one(tier="Tier 1")]),
                               scope([one(tier="Tier 3")]))
        item = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                         canonical_program_key=self.key(), asset_type="Url",
                         canonical_value="https://a.example",
                         fact_type=gate.FACT_ASSET_TIER_CHANGED,
                         old_state="Tier 1", new_state="Tier 3")
        self.assertNotIn("scope_effect", item)
        self.assertEqual(transition["semantic_subject_id"],
                         gate.semantic_subject_id(item))
        self.assertEqual(transition["transition_signature"],
                         gate.transition_signature(item))
        for effect in alert.SCOPE_EFFECTS:
            moved = dict(transition, scope_effect=effect)
            self.assertEqual(moved["semantic_subject_id"],
                             transition["semantic_subject_id"])
            self.assertEqual(
                alert.occurrence_id(moved["semantic_subject_id"], 1,
                                    moved["transition_signature"]),
                alert.occurrence_id(transition["semantic_subject_id"], 1,
                                    transition["transition_signature"]))


class ContractTests(unittest.TestCase):
    def test_the_module_sends_nothing_and_stores_nothing(self):
        text = Path(alert.__file__).read_text(encoding="utf-8")
        for forbidden in ("TG_ASSETS", "TG_PROGRAMS", "api.telegram.org",
                          "sendMessage", "urllib", "open("):
            self.assertNotIn(forbidden, text)

    def test_the_module_uses_no_wall_clock(self):
        text = Path(alert.__file__).read_text(encoding="utf-8")
        for forbidden in ("time.time", "datetime.now", "utcnow"):
            self.assertNotIn(forbidden, text)

    def test_delta_classes_are_split_into_targeting_and_descriptive(self):
        self.assertEqual(
            set(alert.DELTA_CLASSES),
            set(alert.TARGETING_DELTAS) | set(alert.DESCRIPTIVE_DELTAS))
        self.assertFalse(
            set(alert.TARGETING_DELTAS) & set(alert.DESCRIPTIVE_DELTAS))

    def test_the_layer_never_claims_a_signal_proves_anything(self):
        text = Path(alert.__file__).read_text(encoding="utf-8")
        self.assertNotIn("PROVEN", text)
        self.assertIn("falsified", text.lower())


if __name__ == "__main__":
    unittest.main()
