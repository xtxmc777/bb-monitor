#!/usr/bin/env python3

"""Offline tests for Bugcrowd public/auth reconciliation (2A-2d.1).

Pure derivation: no network, no store, no delivery, no Telegram.
"""

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_bugcrowd_reconcile as rec  # noqa: E402


ACCOUNT = "bugcrowd-a"
OTHER_ACCOUNT = "bugcrowd-b"


def key(slug):
    return f"bugcrowd:{slug}"


def provider_key(slug):
    return f"bugcrowd:https://bugcrowd.com/engagements/{slug}"


def scope(asset_type, value, status, program="acme"):
    return {
        "asset_type": asset_type,
        "canonical_value": value,
        "provider_program_key": provider_key(program),
        "record_kind": "scope",
        "scope_status": status,
    }


def presence(public, auth, *, public_health=rec.HEALTH_OK,
             auth_health=rec.HEALTH_OK, account=ACCOUNT, public_held=()):
    return rec.reconcile_presence(
        public_keys={key(s) for s in public},
        auth_keys={key(s) for s in auth},
        public_held_keys={key(s) for s in public_held},
        public_health=public_health,
        auth_health=auth_health,
        account_alias=account,
        public_generation=4,
        public_accepted_root_id="r" * 64,
        auth_catalog_digest="c" * 64,
    )


class JoinIdentityTestCase(unittest.TestCase):
    def test_the_join_key_case_folds_the_engagement_slug(self):
        self.assertEqual(
            rec.canonical_program_key(provider_key("CCData-mbb-og")),
            "bugcrowd:ccdata-mbb-og",
        )
        self.assertEqual(
            rec.canonical_program_key(provider_key("ccdata-mbb-og")),
            "bugcrowd:ccdata-mbb-og",
        )

    def test_two_spellings_of_one_program_join(self):
        """The whole reason the join is not the provider key itself."""

        left = rec.canonical_program_key(provider_key("Acme-MBB-OG"))
        right = rec.canonical_program_key(provider_key("acme-mbb-og"))
        self.assertEqual(left, right)
        self.assertNotEqual(provider_key("Acme-MBB-OG"), provider_key("acme-mbb-og"))

    def test_the_slug_form_agrees_with_the_provider_key_form(self):
        self.assertEqual(
            rec.canonical_program_key(provider_key("Acme-MBB-OG")),
            rec.canonical_program_key_from_slug("Acme-MBB-OG"),
        )

    def test_a_foreign_or_malformed_key_is_refused(self):
        for value in (
            "hackerone:https://bugcrowd.com/engagements/acme",
            "bugcrowd:https://evil.example.com/engagements/acme",
            "bugcrowd:https://bugcrowd.com/engagements/../etc",
            "bugcrowd:acme",
            "", None, 7,
        ):
            with self.subTest(value=value):
                with self.assertRaises(rec.ReconcileError):
                    rec.canonical_program_key(value)

    def test_the_join_never_uses_display_text_or_source_id(self):
        text = (ROOT / "provider_bugcrowd_reconcile.py").read_text(encoding="utf-8")
        self.assertNotIn("program_name", text)
        self.assertNotIn("source_id", text)


class PresenceTestCase(unittest.TestCase):
    def test_a_two_healthy_views_classify_normally(self):
        artifact = presence(["both", "pub"], ["both", "acct"])
        self.assertEqual(
            artifact["counts"],
            {
                rec.VISIBILITY_BOTH: 1,
                rec.VISIBILITY_PUBLIC_ONLY: 1,
                rec.VISIBILITY_AUTH_ONLY: 1,
                rec.VISIBILITY_UNRESOLVED: 0,
            },
        )

    def test_b_a_stale_public_view_cannot_prove_auth_only(self):
        artifact = presence(
            [], ["acct"], public_health=rec.HEALTH_UNUSABLE
        )
        self.assertEqual(artifact["counts"][rec.VISIBILITY_AUTH_ONLY], 0)
        self.assertEqual(artifact["counts"][rec.VISIBILITY_UNRESOLVED], 1)

    def test_c_a_failed_auth_view_cannot_prove_public_only(self):
        artifact = presence(
            ["pub"], [], auth_health=rec.HEALTH_UNUSABLE
        )
        self.assertEqual(artifact["counts"][rec.VISIBILITY_PUBLIC_ONLY], 0)
        self.assertEqual(artifact["counts"][rec.VISIBILITY_UNRESOLVED], 1)

    def test_agreement_survives_an_unhealthy_side(self):
        """Both sides positively saw it; health has nothing to add."""

        artifact = presence(
            ["both"], ["both"], public_health=rec.HEALTH_UNUSABLE
        )
        self.assertEqual(artifact["counts"][rec.VISIBILITY_BOTH], 1)

    def test_both_sides_unusable_resolves_nothing(self):
        artifact = presence(
            ["pub"], ["acct"],
            public_health=rec.HEALTH_UNUSABLE, auth_health=rec.HEALTH_UNUSABLE,
        )
        self.assertEqual(artifact["counts"][rec.VISIBILITY_UNRESOLVED], 2)

    def test_an_empty_but_valid_view_is_not_a_failed_view(self):
        healthy = presence(["pub"], [])
        failed = presence(["pub"], [], auth_health=rec.HEALTH_UNUSABLE)
        self.assertEqual(healthy["counts"][rec.VISIBILITY_PUBLIC_ONLY], 1)
        self.assertEqual(failed["counts"][rec.VISIBILITY_UNRESOLVED], 1)
        self.assertNotEqual(healthy["semantic_sha256"], failed["semantic_sha256"])

    def test_set_invariants_hold(self):
        public = {"a", "b", "c", "d"}
        auth = {"c", "d", "e"}
        artifact = presence(public, auth)
        rows = {row["canonical_program_key"]: row for row in artifact["programs"]}
        self.assertEqual(len(rows), len(public | auth))
        both = {k for k, r in rows.items() if r["visibility"] == rec.VISIBILITY_BOTH}
        pub_only = {
            k for k, r in rows.items() if r["visibility"] == rec.VISIBILITY_PUBLIC_ONLY
        }
        auth_only = {
            k for k, r in rows.items() if r["visibility"] == rec.VISIBILITY_AUTH_ONLY
        }
        self.assertEqual(both, {key(s) for s in public & auth})
        self.assertEqual(pub_only, {key(s) for s in public - auth})
        self.assertEqual(auth_only, {key(s) for s in auth - public})
        self.assertEqual(both & pub_only, set())
        self.assertEqual(both & auth_only, set())
        self.assertEqual(pub_only & auth_only, set())
        self.assertEqual(
            sum(artifact["counts"].values()), len(artifact["programs"])
        )

    def test_a_program_held_by_our_own_normalizer_is_not_auth_only(self):
        """The 234-vs-250 trap: our hold is not the provider's absence."""

        artifact = presence(["kept"], ["kept", "held"], public_held=["held"])
        self.assertEqual(artifact["counts"][rec.VISIBILITY_AUTH_ONLY], 0)
        self.assertEqual(artifact["counts"][rec.VISIBILITY_UNRESOLVED], 1)
        self.assertEqual(artifact["counts"][rec.VISIBILITY_BOTH], 1)
        self.assertEqual(artifact["public_held_count"], 1)
        rows = {r["canonical_program_key"]: r for r in artifact["programs"]}
        self.assertEqual(
            rows[key("held")]["unresolved_reason"],
            rec.UNRESOLVED_PUBLIC_LOCAL_HOLD,
        )
        self.assertIsNone(rows[key("kept")]["unresolved_reason"])

    def test_every_unresolved_row_names_a_closed_reason(self):
        cases = (
            (presence([], ["a"], public_health=rec.HEALTH_UNUSABLE),
             rec.UNRESOLVED_PUBLIC_UNHEALTHY),
            (presence(["a"], [], auth_health=rec.HEALTH_UNUSABLE),
             rec.UNRESOLVED_AUTH_UNHEALTHY),
            (presence([], ["a"], public_held=["b"]),
             None),
        )
        for artifact, expected in cases:
            for row in artifact["programs"]:
                if row["visibility"] != rec.VISIBILITY_UNRESOLVED:
                    self.assertIsNone(row["unresolved_reason"])
                    continue
                self.assertIn(row["unresolved_reason"], rec.UNRESOLVED_REASONS)
                if expected is not None:
                    self.assertEqual(row["unresolved_reason"], expected)

    def test_a_resolved_program_never_carries_a_reason(self):
        artifact = presence(["a", "b"], ["b", "c"])
        for row in artifact["programs"]:
            if row["visibility"] == rec.VISIBILITY_UNRESOLVED:
                continue
            self.assertIsNone(row["unresolved_reason"])

    def test_a_reason_on_a_resolved_row_is_refused_on_read(self):
        artifact = presence(["a"], ["a"])
        artifact["programs"][0]["unresolved_reason"] = rec.UNRESOLVED_PUBLIC_LOCAL_HOLD
        with self.assertRaises(rec.ReconcileError):
            rec.validate_artifact(artifact)

    def test_a_genuinely_absent_program_is_still_auth_only(self):
        artifact = presence(["kept"], ["kept", "unseen"], public_held=["held"])
        rows = {r["canonical_program_key"]: r["visibility"] for r in artifact["programs"]}
        self.assertEqual(rows[key("unseen")], rec.VISIBILITY_AUTH_ONLY)
        self.assertEqual(rows[key("held")], rec.VISIBILITY_UNRESOLVED)

    def test_a_held_program_absent_from_both_views_is_unresolved(self):
        artifact = presence(["kept"], ["kept"], public_held=["held"])
        rows = {r["canonical_program_key"]: r["visibility"] for r in artifact["programs"]}
        self.assertEqual(rows[key("held")], rec.VISIBILITY_UNRESOLVED)
        self.assertEqual(len(artifact["programs"]), 2)

    def test_a_program_cannot_be_both_accepted_and_held(self):
        with self.assertRaises(rec.ReconcileError):
            presence(["x"], ["x"], public_held=["x"])

    def test_the_corrected_set_invariants_hold_with_holds_present(self):
        public, auth, held = {"a", "b"}, {"b", "c", "d"}, {"d"}
        artifact = presence(public, auth, public_held=held)
        rows = {r["canonical_program_key"]: r["visibility"] for r in artifact["programs"]}
        got = lambda name: {k for k, v in rows.items() if v == name}
        K = lambda s: {key(x) for x in s}
        self.assertEqual(got(rec.VISIBILITY_BOTH), K(public & auth))
        self.assertEqual(got(rec.VISIBILITY_PUBLIC_ONLY), K(public - auth))
        # The correction: a held program is subtracted out of AUTH_ONLY.
        self.assertEqual(got(rec.VISIBILITY_AUTH_ONLY), K((auth - public) - held))
        self.assertEqual(got(rec.VISIBILITY_UNRESOLVED), K(held))
        self.assertEqual(len(rows), len(public | auth | held))
        classes = [got(name) for name in rec.VISIBILITIES]
        for i, left in enumerate(classes):
            for right in classes[i + 1:]:
                self.assertEqual(left & right, set())

    def test_the_model_never_says_private_or_invite(self):
        text = (ROOT / "provider_bugcrowd_reconcile.py").read_text(encoding="utf-8")
        for forbidden in ("INVITE", "PRIVATE_PROGRAM", "invite_only"):
            self.assertNotIn(forbidden, text)
        for name in rec.VISIBILITIES:
            self.assertNotIn("PRIVATE", name)
            self.assertNotIn("INVITE", name)

    def test_visibility_values_are_closed(self):
        artifact = presence(["a"], ["b"])
        for row in artifact["programs"]:
            self.assertIn(row["visibility"], rec.VISIBILITIES)
            self.assertEqual(sorted(row), sorted(rec.PROGRAM_FIELDS))


class ArtifactTestCase(unittest.TestCase):
    def test_identical_inputs_produce_an_identical_digest(self):
        one = presence(["a", "b"], ["b", "c"])
        two = presence(["b", "a"], ["c", "b"])
        self.assertEqual(one["semantic_sha256"], two["semantic_sha256"])
        self.assertEqual(rec._canonical_bytes(one), rec._canonical_bytes(two))

    def test_the_account_is_part_of_the_artifact_not_of_program_identity(self):
        one = presence(["a"], ["a"])
        two = presence(["a"], ["a"], account=OTHER_ACCOUNT)
        self.assertNotEqual(one["semantic_sha256"], two["semantic_sha256"])
        self.assertEqual(
            [row["canonical_program_key"] for row in one["programs"]],
            [row["canonical_program_key"] for row in two["programs"]],
        )

    def test_programs_are_sorted_by_canonical_key(self):
        artifact = presence(["zeta", "alpha"], ["mid"])
        keys = [row["canonical_program_key"] for row in artifact["programs"]]
        self.assertEqual(keys, sorted(keys))

    def test_the_artifact_carries_no_wall_clock_in_its_body(self):
        artifact = presence(["a"], ["a"])
        blob = json.dumps(artifact)
        for forbidden in ("observed_at", "generated_at", "timestamp", "checked_at"):
            self.assertNotIn(forbidden, blob)
        self.assertEqual(sorted(artifact), sorted(rec.ARTIFACT_FIELDS))

    def test_a_tampered_artifact_is_refused(self):
        artifact = presence(["a"], ["a"])
        rec.validate_artifact(artifact)
        artifact["public_program_count"] = 99
        with self.assertRaises(rec.ReconcileError):
            rec.validate_artifact(artifact)

    def test_the_artifact_binds_both_input_generations(self):
        artifact = presence(["a"], ["a"])
        self.assertEqual(artifact["public_generation"], 4)
        self.assertEqual(artifact["public_accepted_root_id"], "r" * 64)
        self.assertEqual(artifact["auth_catalog_digest"], "c" * 64)
        self.assertEqual(artifact["auth_account_alias"], ACCOUNT)

    def test_an_invalid_account_alias_is_refused(self):
        with self.assertRaises(rec.ReconcileError):
            presence(["a"], ["a"], account="../escape")


class SemanticFactTestCase(unittest.TestCase):
    def facts(self, source, before, after, program="acme", account=None):
        return rec.facts_between(
            before, after,
            canonical_key=key(program), source=source, account_alias=account,
        )

    def added(self, program="acme", value="https://a.example.com",
              asset_type="url", source=rec.SOURCE_AUTH, account=None):
        return rec.fact(
            canonical_key=key(program), asset_type=asset_type,
            canonical_value=value, fact_type=rec.FACT_SCOPE_ADDED,
            new_status="in_scope", source=source, account_alias=account,
        )

    def removed(self, program="acme", value="https://a.example.com",
                asset_type="url", source=rec.SOURCE_AUTH, account=None):
        return rec.fact(
            canonical_key=key(program), asset_type=asset_type,
            canonical_value=value, fact_type=rec.FACT_SCOPE_REMOVED,
            old_status="in_scope", source=source, account_alias=account,
        )

    # ------------------------------------------------ the three identities

    def test_the_subject_ignores_the_transition(self):
        self.assertEqual(
            rec.semantic_subject_id(self.added()),
            rec.semantic_subject_id(self.removed()),
        )

    def test_the_signature_separates_the_transitions(self):
        self.assertNotEqual(
            rec.transition_signature(self.added()),
            rec.transition_signature(self.removed()),
        )

    def test_a_recurrence_shares_its_signature_and_that_is_the_whole_problem(self):
        """Two additions a month apart are one signature and two occurrences."""

        first, third = self.added(), self.added()
        self.assertEqual(
            rec.transition_signature(first), rec.transition_signature(third)
        )
        subject = rec.semantic_subject_id(first)
        signature = rec.transition_signature(first)
        self.assertNotEqual(
            rec.occurrence_id(subject, 1, signature),
            rec.occurrence_id(subject, 3, signature),
        )

    def test_occurrence_identity_carries_no_source_account_or_clock(self):
        subject = rec.semantic_subject_id(self.added())
        signature = rec.transition_signature(self.added())
        self.assertEqual(
            rec.occurrence_id(subject, 4, signature),
            rec.occurrence_id(subject, 4, signature),
        )
        auth = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        public = self.added(source=rec.SOURCE_PUBLIC)
        self.assertEqual(
            rec.transition_signature(auth), rec.transition_signature(public)
        )
        self.assertEqual(
            rec.semantic_subject_id(auth), rec.semantic_subject_id(public)
        )
        self.assertNotIn("source", rec.SUBJECT_KEY_FIELDS + rec.SIGNATURE_KEY_FIELDS)
        self.assertNotIn(
            "account_alias", rec.SUBJECT_KEY_FIELDS + rec.SIGNATURE_KEY_FIELDS
        )

    def test_an_invalid_occurrence_sequence_is_refused(self):
        subject = rec.semantic_subject_id(self.added())
        signature = rec.transition_signature(self.added())
        for bad in (0, -1, "1", True, 1.0):
            with self.subTest(bad=bad):
                with self.assertRaises(rec.ReconcileError):
                    rec.occurrence_id(subject, bad, signature)

    def test_g_two_different_assets_are_different_subjects(self):
        self.assertNotEqual(
            rec.semantic_subject_id(self.added(value="https://a.example.com")),
            rec.semantic_subject_id(self.added(value="https://b.example.com")),
        )
        self.assertNotEqual(
            rec.semantic_subject_id(self.added(asset_type="url")),
            rec.semantic_subject_id(self.added(asset_type="wildcard")),
        )

    def test_h_the_same_asset_in_two_programs_is_two_subjects(self):
        self.assertNotEqual(
            rec.semantic_subject_id(self.added(program="acme")),
            rec.semantic_subject_id(self.added(program="other")),
        )

    # --------------------------------------------------------- derivation

    def test_derivation_matches_across_sources(self):
        before = [scope("url", "https://a.example.com", "in_scope")]
        after = before + [scope("wildcard", "*.new.example.com", "in_scope")]
        auth = self.facts(rec.SOURCE_AUTH, before, after, account=ACCOUNT)
        public = self.facts(rec.SOURCE_PUBLIC, before, after)
        self.assertEqual(len(auth), 1)
        self.assertEqual(
            rec.transition_signature(auth[0]), rec.transition_signature(public[0])
        )
        self.assertEqual(rec.overlap(auth, public)["matched"], 1)

    def test_f_the_same_asset_with_a_different_transition_is_not_a_duplicate(self):
        asset = scope("url", "https://a.example.com", "in_scope")
        added = self.facts(rec.SOURCE_AUTH, [], [asset])
        removed = self.facts(rec.SOURCE_PUBLIC, [asset], [])
        self.assertNotEqual(
            rec.transition_signature(added[0]), rec.transition_signature(removed[0])
        )
        self.assertEqual(rec.overlap(added, removed)["matched"], 0)

    def test_a_status_flip_is_one_fact_not_a_removal_and_an_addition(self):
        before = [scope("url", "https://f.example.com", "in_scope")]
        after = [scope("url", "https://f.example.com", "out_of_scope")]
        facts = self.facts(rec.SOURCE_AUTH, before, after)
        self.assertEqual([item["fact_type"] for item in facts],
                         [rec.FACT_SCOPE_STATUS_CHANGED])

    def test_facts_are_derived_in_a_deterministic_order(self):
        before = [
            scope("url", "https://keep.example.com", "in_scope"),
            scope("url", "https://drop.example.com", "in_scope"),
            scope("url", "https://flip.example.com", "in_scope"),
        ]
        after = [
            scope("url", "https://keep.example.com", "in_scope"),
            scope("url", "https://flip.example.com", "out_of_scope"),
            scope("url", "https://add.example.com", "in_scope"),
        ]
        first = self.facts(rec.SOURCE_AUTH, before, after)
        second = self.facts(rec.SOURCE_AUTH, list(reversed(before)),
                            list(reversed(after)))
        self.assertEqual(
            [rec.transition_signature(i) for i in first],
            [rec.transition_signature(i) for i in second],
        )
        self.assertEqual(
            [item["fact_type"] for item in first],
            [rec.FACT_SCOPE_ADDED, rec.FACT_SCOPE_REMOVED,
             rec.FACT_SCOPE_STATUS_CHANGED],
        )

    def test_a_repeated_canonical_asset_identity_is_refused(self):
        rows = [
            scope("url", "https://a.example.com", "in_scope"),
            scope("url", "https://a.example.com", "out_of_scope"),
        ]
        with self.assertRaises(rec.ReconcileError):
            rec.facts_between([], rows, canonical_key=key("acme"),
                              source=rec.SOURCE_AUTH)

    def test_a_malformed_scope_record_is_refused(self):
        for bad in (
            {"record_kind": "scope", "canonical_value": "x", "scope_status": "in_scope"},
            {"record_kind": "scope", "asset_type": "url", "scope_status": "in_scope"},
            {"record_kind": "scope", "asset_type": "url", "canonical_value": "x",
             "scope_status": "maybe"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(rec.ReconcileError):
                    rec.facts_between([], [bad], canonical_key=key("acme"),
                                      source=rec.SOURCE_AUTH)

    def test_a_program_record_is_not_a_scope_fact(self):
        rows = [{"record_kind": "program", "provider_program_key": provider_key("acme")}]
        self.assertEqual(
            rec.facts_between([], rows, canonical_key=key("acme"),
                              source=rec.SOURCE_AUTH),
            [],
        )


class OccurrenceTestCase(SemanticFactTestCase):
    """The correction: duplicates are per occurrence, never per signature."""

    def start(self, item):
        return rec.new_subject_state(rec.semantic_subject_id(item))

    def feed(self, state, *items):
        decisions = []
        for item in items:
            state, decision = rec.admit(state, item)
            decisions.append(decision)
        return state, decisions

    def test_a_auth_then_public_is_one_occurrence_and_one_delivery(self):
        first = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        second = self.added(source=rec.SOURCE_PUBLIC)
        state, decisions = self.feed(self.start(first), first, second)
        self.assertEqual([d["deliver"] for d in decisions], [True, False])
        self.assertEqual(
            [d["outcome"] for d in decisions],
            [rec.OUTCOME_OPENED, rec.OUTCOME_WITNESSED],
        )
        self.assertEqual(decisions[0]["occurrence_id"], decisions[1]["occurrence_id"])
        self.assertEqual(state["witnessed_sources"], ["auth", "public"])
        self.assertEqual(state["occurrence_seq"], 1)
        self.assertEqual(state["state"], rec.SUBJECT_PRESENT)

    def test_b_public_then_auth_behaves_the_same(self):
        first = self.added(source=rec.SOURCE_PUBLIC)
        second = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        state, decisions = self.feed(self.start(first), first, second)
        self.assertEqual([d["deliver"] for d in decisions], [True, False])
        self.assertEqual(state["witnessed_sources"], ["auth", "public"])
        self.assertEqual(state["occurrence_seq"], 1)

    def test_c_add_remove_add_is_three_occurrences_and_three_deliveries(self):
        """The regression that Slice 1 was missing."""

        one = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        two = self.removed(source=rec.SOURCE_AUTH, account=ACCOUNT)
        three = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        state, decisions = self.feed(self.start(one), one, two, three)
        self.assertEqual([d["deliver"] for d in decisions], [True, True, True])
        self.assertEqual(state["occurrence_seq"], 3)
        self.assertEqual(len({d["occurrence_id"] for d in decisions}), 3)
        # Identical signature, different occurrence: this is the whole point.
        self.assertEqual(
            rec.transition_signature(one), rec.transition_signature(three)
        )

    def test_d_remove_add_remove_is_three_occurrences_and_three_deliveries(self):
        one = self.removed(source=rec.SOURCE_PUBLIC)
        two = self.added(source=rec.SOURCE_PUBLIC)
        three = self.removed(source=rec.SOURCE_PUBLIC)
        state, decisions = self.feed(self.start(one), one, two, three)
        self.assertEqual([d["deliver"] for d in decisions], [True, True, True])
        self.assertEqual(state["occurrence_seq"], 3)
        self.assertEqual(len({d["occurrence_id"] for d in decisions}), 3)

    def test_e_a_second_source_before_the_opposite_attaches_as_a_witness(self):
        one = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        two = self.added(source=rec.SOURCE_PUBLIC)
        three = self.removed(source=rec.SOURCE_AUTH, account=ACCOUNT)
        state, decisions = self.feed(self.start(one), one, two, three)
        self.assertEqual([d["deliver"] for d in decisions], [True, False, True])
        self.assertEqual(state["occurrence_seq"], 2)

    def test_f_a_matching_signature_after_the_opposite_is_never_attached(self):
        """Bias: a possible duplicate alert beats a suppressed real change."""

        one = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        two = self.removed(source=rec.SOURCE_AUTH, account=ACCOUNT)
        late = self.added(source=rec.SOURCE_PUBLIC)
        state, decisions = self.feed(self.start(one), one, two, late)
        self.assertTrue(decisions[2]["deliver"])
        self.assertEqual(decisions[2]["outcome"], rec.OUTCOME_OPENED)
        self.assertNotEqual(decisions[0]["occurrence_id"], decisions[2]["occurrence_id"])
        self.assertEqual(state["occurrence_seq"], 3)

    def test_the_same_witness_twice_is_idempotent_and_silent(self):
        one = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        state, decisions = self.feed(self.start(one), one, one, one)
        self.assertEqual([d["deliver"] for d in decisions], [True, False, False])
        self.assertEqual(decisions[2]["outcome"], rec.OUTCOME_REPEATED)
        self.assertEqual(state["occurrence_seq"], 1)
        self.assertEqual(state["witnessed_sources"], ["auth"])

    def test_g_two_assets_keep_independent_occurrence_sequences(self):
        left = self.added(value="https://a.example.com")
        right = self.added(value="https://b.example.com")
        left_state, _ = self.feed(self.start(left), left)
        right_state, _ = self.feed(self.start(right), right)
        self.assertEqual(left_state["occurrence_seq"], 1)
        self.assertEqual(right_state["occurrence_seq"], 1)
        self.assertNotEqual(
            left_state["occurrence_id"], right_state["occurrence_id"]
        )
        with self.assertRaises(rec.ReconcileError):
            rec.admit(left_state, right)

    def test_h_the_same_asset_in_two_programs_stays_independent(self):
        here = self.added(program="acme")
        there = self.added(program="other")
        state, _ = self.feed(self.start(here), here)
        with self.assertRaises(rec.ReconcileError):
            rec.admit(state, there)

    def test_i_two_accounts_share_the_subject_and_keep_their_provenance(self):
        first = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        second = self.added(source=rec.SOURCE_AUTH, account=OTHER_ACCOUNT)
        self.assertEqual(
            rec.semantic_subject_id(first), rec.semantic_subject_id(second)
        )
        state, decisions = self.feed(self.start(first), first, second)
        self.assertEqual([d["deliver"] for d in decisions], [True, False])
        self.assertEqual(state["witnessed_accounts"], [ACCOUNT, OTHER_ACCOUNT])
        self.assertEqual(state["occurrence_seq"], 1)

    def test_j_a_status_change_opens_no_occurrence_and_is_never_suppressed(self):
        flip = rec.fact(
            canonical_key=key("acme"), asset_type="url",
            canonical_value="https://a.example.com",
            fact_type=rec.FACT_SCOPE_STATUS_CHANGED,
            old_status="in_scope", new_status="out_of_scope",
            source=rec.SOURCE_AUTH, account_alias=ACCOUNT,
        )
        state = self.start(flip)
        for _ in range(3):
            state, decision = rec.admit(state, flip)
            self.assertTrue(decision["deliver"])
            self.assertEqual(decision["outcome"], rec.OUTCOME_NOT_SYMMETRIC)
            self.assertIsNone(decision["occurrence_id"])
        self.assertEqual(state["occurrence_seq"], 0)
        self.assertEqual(state["state"], rec.SUBJECT_UNKNOWN)
        self.assertFalse(rec.dedupe_candidate(flip))

    def test_a_status_change_does_not_disturb_presence_state(self):
        add = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        flip = rec.fact(
            canonical_key=key("acme"), asset_type="url",
            canonical_value="https://a.example.com",
            fact_type=rec.FACT_SCOPE_STATUS_CHANGED,
            old_status="in_scope", new_status="out_of_scope",
            source=rec.SOURCE_AUTH, account_alias=ACCOUNT,
        )
        state, decisions = self.feed(self.start(add), add, flip, add)
        self.assertEqual([d["deliver"] for d in decisions], [True, True, False])
        self.assertEqual(state["occurrence_seq"], 1)

    def test_the_subject_state_schema_is_closed(self):
        state, _ = self.feed(self.start(self.added()), self.added())
        self.assertEqual(sorted(state), sorted(rec.SUBJECT_STATE_FIELDS))
        self.assertIn(state["state"], rec.SUBJECT_STATES)

    def test_a_malformed_subject_state_is_refused(self):
        with self.assertRaises(rec.ReconcileError):
            rec.admit({}, self.added())
        broken = self.start(self.added())
        broken["subject_state_schema_version"] = 99
        with self.assertRaises(rec.ReconcileError):
            rec.admit(broken, self.added())

    def test_correctness_does_not_depend_on_a_retention_horizon(self):
        """Old occurrences may be discarded; the current state is enough."""

        self.assertIsNone(rec.HISTORICAL_OCCURRENCE_RETENTION_DAYS)
        one = self.added(source=rec.SOURCE_AUTH, account=ACCOUNT)
        two = self.removed(source=rec.SOURCE_AUTH, account=ACCOUNT)
        three = self.added(source=rec.SOURCE_PUBLIC)
        state, decisions = self.feed(self.start(one), one, two, three)
        # Nothing about occurrence 1 was consulted to deliver occurrence 3.
        self.assertTrue(decisions[2]["deliver"])
        self.assertEqual(state["occurrence_seq"], 3)

    def test_time_never_appears_in_any_identity(self):
        text = (ROOT / "provider_bugcrowd_reconcile.py").read_text(encoding="utf-8")
        for forbidden in ("time.time", "datetime", "utcnow", "monotonic"):
            self.assertNotIn(forbidden, text)

    def test_nothing_here_delivers_or_suppresses_anything_live(self):
        text = (ROOT / "provider_bugcrowd_reconcile.py").read_text(encoding="utf-8")
        for forbidden in ("send_message", "telegram", "Telegram", "urllib",
                          "provider_auth_alert", "provider_observation_telegram"):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
