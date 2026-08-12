#!/usr/bin/env python3

"""Offline tests for deterministic rotation state (AUTH-1B slice 3).

Nothing here reaches the network, curl or an auth profile: the module under
test is pure state, and these tests build catalog documents by hand. One
test imports the collector module to compare its identity rule against this
one's; it reads two module attributes and calls no collector entry point.

The cases worth having are the ones where a plausible implementation goes
wrong quietly — a sweep that never finishes, a failing program that starves
the rest, a case-only respelling that forks into two identities, a partial
batch that is applied anyway — rather than one microtest per branch.
"""

import ast
import importlib.util
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_auth_rotation as rotation  # noqa: E402


EPOCH_ONE = "2026-08-12T09:00:00.000Z"
EPOCH_TWO = "2026-08-13T09:00:00.000Z"
EPOCH_THREE = "2026-08-14T09:00:00.000Z"

WRONG_DIGEST = "0" * 64

FOREIGN_URL = "https://programs.partner.invalid/engagements/partner-listing"


def catalog(slugs, *, observed_at=EPOCH_ONE, digest=None, alias="pilot",
            non_native=0, count=None):
    """A catalog document holding only the fields rotation reads.

    The digest is derived from the slugs, exactly as the catalog module
    derives it, so a fixture cannot accidentally be internally inconsistent.
    Passing `digest` explicitly is how the integrity tests make it so.
    """

    if digest is None:
        digest = rotation.slug_digest(slugs)

    return {
        "account_alias": alias,
        "catalog_schema_version": 1,
        "native_program_count": len(slugs) if count is None else count,
        "non_native_count": non_native,
        "non_native_entries": [
            {"briefUrl": f"{FOREIGN_URL}-{index}", "name": "Partner Listing"}
            for index in range(non_native)
        ],
        "observed_at": observed_at,
        "programs": [{"slug": slug} for slug in slugs],
        "raw_total_count": len(slugs) + non_native,
        "slug_digest": digest,
        "unique_slug_count": len(slugs),
    }


def outcomes_for(batch, *, failed=()):
    return [
        {
            "canonical_slug": record["canonical_slug"],
            "outcome": (
                rotation.OUTCOME_SOURCE_FAILED
                if record["canonical_slug"] in failed
                else rotation.OUTCOME_OBSERVED
            ),
        }
        for record in batch
    ]


def run_sweep(state, view, *, batch_size, completed_at, failed=()):
    """Select and apply batches until the sweep is complete.

    Returns (state, [batch sizes]) so a test can assert how the work was
    divided as well as that it finished.
    """

    sizes = []
    while True:
        batch = rotation.select_batch(state, view, batch_size)
        if not batch:
            break
        sizes.append(len(batch))
        state = rotation.apply_completed_batch(
            state, batch, outcomes_for(batch, failed=failed), completed_at
        )

    return state, sizes


class RotationTestCase(unittest.TestCase):
    def assertReason(self, context, reason_code):
        self.assertEqual(context.exception.reason_code, reason_code)

    def start(self, slugs, **kwargs):
        view = rotation.catalog_view(catalog(slugs, **kwargs))
        return rotation.begin_sweep(None, view), view


class InitialSweepTests(RotationTestCase):
    def test_every_program_starts_pending_with_null_history(self):
        state, view = self.start(["alpha", "bravo", "charlie"])

        self.assertEqual(state["rotation_schema_version"], 1)
        self.assertEqual(state["account_alias"], "pilot")
        self.assertEqual(
            state["sweep"],
            {
                "catalog_slug_digest": rotation.slug_digest(
                    ["alpha", "bravo", "charlie"]
                ),
                "epoch": EPOCH_ONE,
                "native_program_count": 3,
            },
        )
        self.assertEqual(set(state["programs"]), {"alpha", "bravo", "charlie"})
        for entry in state["programs"].values():
            self.assertEqual(
                entry,
                {
                    "absent_from_catalog_since": None,
                    "last_attempt_at": None,
                    "last_outcome": None,
                },
            )
        self.assertFalse(rotation.is_sweep_complete(state))

    def test_the_first_batch_is_deterministic_and_carries_the_raw_slug(self):
        state, view = self.start(["Charlie", "alpha", "Bravo"])

        first = rotation.select_batch(state, view, 2)
        again = rotation.select_batch(state, view, 2)

        self.assertEqual(first, again)
        self.assertEqual(
            first,
            [
                {"canonical_slug": "alpha", "raw_slug": "alpha"},
                {"canonical_slug": "bravo", "raw_slug": "Bravo"},
            ],
        )

    def test_an_empty_catalog_completes_its_sweep_immediately(self):
        state, view = self.start([])

        self.assertTrue(rotation.is_sweep_complete(state))
        self.assertEqual(rotation.select_batch(state, view, 5), [])
        self.assertTrue(rotation.summary(state)["sweep_complete"])

    def test_begin_sweep_is_idempotent_for_the_same_catalog(self):
        state, view = self.start(["alpha", "bravo"])
        batch = rotation.select_batch(state, view, 1)
        state = rotation.apply_completed_batch(
            state, batch, outcomes_for(batch), EPOCH_TWO
        )

        self.assertEqual(rotation.begin_sweep(state, view), state)


class BatchProgressTests(RotationTestCase):
    def test_seven_programs_at_batch_three_go_three_three_one_exactly_once(self):
        slugs = ["p1", "p2", "p3", "p4", "p5", "p6", "p7"]
        state, view = self.start(slugs)

        visited = []
        sizes = []
        while True:
            batch = rotation.select_batch(state, view, 3)
            if not batch:
                break
            sizes.append(len(batch))
            visited.extend(record["canonical_slug"] for record in batch)
            state = rotation.apply_completed_batch(
                state, batch, outcomes_for(batch), EPOCH_TWO
            )

        self.assertEqual(sizes, [3, 3, 1])
        self.assertEqual(sorted(visited), slugs)
        self.assertEqual(len(visited), len(set(visited)))
        self.assertTrue(rotation.is_sweep_complete(state))
        self.assertEqual(
            rotation.summary(state)["pending_count"], 0
        )

    def test_every_batch_size_terminates_and_visits_each_program_once(self):
        """3/3/1 is not special: the property holds for any batch size."""

        slugs = [f"p{index}" for index in range(1, 8)]
        for size in range(1, 9):
            state, view = self.start(slugs)
            visited = []
            sizes = []
            while True:
                batch = rotation.select_batch(state, view, size)
                if not batch:
                    break
                sizes.append(len(batch))
                visited.extend(record["canonical_slug"] for record in batch)
                state = rotation.apply_completed_batch(
                    state, batch, outcomes_for(batch), EPOCH_TWO
                )

            with self.subTest(batch_size=size):
                self.assertEqual(sorted(visited), sorted(slugs))
                self.assertEqual(len(visited), len(set(visited)))
                self.assertEqual(sum(sizes), len(slugs))
                self.assertTrue(all(count <= size for count in sizes))
                self.assertTrue(rotation.is_sweep_complete(state))

    def test_a_batch_larger_than_the_catalog_takes_what_there_is(self):
        state, view = self.start(["alpha", "bravo"])

        self.assertEqual(len(rotation.select_batch(state, view, 50)), 2)

    def test_the_longest_waiting_program_is_selected_first(self):
        state, view = self.start(["alpha", "bravo", "charlie"])

        # Finish the first sweep one program at a time, giving each a
        # different attempt time in reverse alphabetical order. If selection
        # sorted by name the next sweep would return alpha first.
        for identity, stamp in (
            ("charlie", "2026-08-12T10:00:00.000Z"),
            ("bravo", "2026-08-12T11:00:00.000Z"),
            ("alpha", "2026-08-12T12:00:00.000Z"),
        ):
            batch = [{"canonical_slug": identity, "raw_slug": identity}]
            state = rotation.apply_completed_batch(
                state, batch, outcomes_for(batch), stamp
            )
        self.assertTrue(rotation.is_sweep_complete(state))

        view = rotation.catalog_view(
            catalog(["alpha", "bravo", "charlie"], observed_at=EPOCH_TWO)
        )
        state = rotation.begin_sweep(state, view)

        self.assertEqual(
            [record["canonical_slug"]
             for record in rotation.select_batch(state, view, 3)],
            ["charlie", "bravo", "alpha"],
        )

    def test_batch_size_must_be_a_bounded_positive_integer(self):
        state, view = self.start(["alpha"])

        for value in (0, -1, True, False, 1.0, "3", None,
                      rotation.MAX_BATCH_SIZE + 1):
            with self.assertRaises(rotation.RotationError) as context:
                rotation.select_batch(state, view, value)
            self.assertReason(context, "batch_size_invalid")


class FailureRetryTests(RotationTestCase):
    def test_a_failed_program_is_attempted_and_not_reselected_this_sweep(self):
        slugs = ["p1", "p2", "p3", "p4"]
        state, view = self.start(slugs)

        first = rotation.select_batch(state, view, 2)
        state = rotation.apply_completed_batch(
            state, first, outcomes_for(first, failed={"p1"}), EPOCH_TWO
        )

        self.assertEqual(state["programs"]["p1"]["last_outcome"], "SOURCE_FAILED")
        self.assertEqual(state["programs"]["p1"]["last_attempt_at"], EPOCH_TWO)
        self.assertEqual(state["programs"]["p2"]["last_outcome"], "OBSERVED")

        second = rotation.select_batch(state, view, 2)
        self.assertNotIn("p1", [record["canonical_slug"] for record in second])
        self.assertEqual(
            [record["canonical_slug"] for record in second], ["p3", "p4"]
        )

        state = rotation.apply_completed_batch(
            state, second, outcomes_for(second), EPOCH_TWO
        )
        self.assertTrue(rotation.is_sweep_complete(state))
        self.assertEqual(rotation.summary(state)["failed_count"], 1)
        self.assertEqual(rotation.summary(state)["completed_count"], 4)

    def test_a_program_failing_every_sweep_never_blocks_the_others(self):
        slugs = ["p1", "p2", "p3"]
        state, view = self.start(slugs)
        state, sizes = run_sweep(
            state, view, batch_size=1, completed_at=EPOCH_TWO, failed={"p1"}
        )

        self.assertEqual(sizes, [1, 1, 1])
        self.assertTrue(rotation.is_sweep_complete(state))

    def test_a_failed_program_is_pending_again_at_the_next_sweep(self):
        state, view = self.start(["p1", "p2"])
        state, _ = run_sweep(
            state, view, batch_size=2, completed_at=EPOCH_TWO, failed={"p1"}
        )

        view = rotation.catalog_view(
            catalog(["p1", "p2"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, view)

        self.assertEqual(
            sorted(record["canonical_slug"]
                   for record in rotation.select_batch(state, view, 5)),
            ["p1", "p2"],
        )
        # History survives the sweep boundary; only pendingness resets.
        self.assertEqual(state["programs"]["p1"]["last_outcome"], "SOURCE_FAILED")
        self.assertEqual(state["programs"]["p1"]["last_attempt_at"], EPOCH_TWO)


class NextSweepTests(RotationTestCase):
    def test_a_new_catalog_makes_every_program_pending_again(self):
        state, view = self.start(["alpha", "bravo"])
        state, _ = run_sweep(state, view, batch_size=2, completed_at=EPOCH_TWO)
        self.assertTrue(rotation.is_sweep_complete(state))

        view = rotation.catalog_view(
            catalog(["alpha", "bravo"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, view)

        self.assertEqual(state["sweep"]["epoch"], EPOCH_THREE)
        self.assertFalse(rotation.is_sweep_complete(state))
        self.assertEqual(rotation.summary(state)["pending_count"], 2)

    def test_a_catalog_no_newer_than_the_finished_sweep_is_refused(self):
        state, view = self.start(["alpha"])
        state, _ = run_sweep(state, view, batch_size=1, completed_at=EPOCH_TWO)

        # A different catalog — it holds `delta` too — but stamped no later
        # than the sweep that just finished. Re-presenting the *identical*
        # catalog is idempotent and is covered separately; this is the case
        # where an older artifact would otherwise open a sweep whose epoch
        # marks everything already attempted as done.
        stale = rotation.catalog_view(
            catalog(["alpha", "delta"], observed_at=EPOCH_ONE)
        )
        with self.assertRaises(rotation.RotationError) as context:
            rotation.begin_sweep(state, stale)
        self.assertReason(context, "sweep_epoch_not_advancing")

    def test_a_new_sweep_whose_epoch_would_pre_mark_a_member_is_refused(self):
        """No member may start a new sweep already counted as attempted."""

        state, view = self.start(["alpha", "bravo"],
                                 observed_at="2026-08-12T09:00:00.000Z")
        state, _ = run_sweep(state, view, batch_size=2,
                             completed_at="2026-08-12T12:00:00.000Z")
        self.assertTrue(rotation.is_sweep_complete(state))
        before = json.dumps(state, sort_keys=True)

        # Newer than the finished sweep's epoch, but not newer than the
        # attempt it recorded: the pending rule would read alpha as done.
        early = rotation.catalog_view(
            catalog(["alpha", "bravo"], observed_at="2026-08-12T11:00:00.000Z")
        )
        with self.assertRaises(rotation.RotationError) as context:
            rotation.begin_sweep(state, early)
        self.assertReason(context, "sweep_epoch_not_advancing")
        self.assertEqual(json.dumps(state, sort_keys=True), before)

        later = rotation.catalog_view(
            catalog(["alpha", "bravo"], observed_at="2026-08-12T13:00:00.000Z")
        )
        state = rotation.begin_sweep(state, later)

        self.assertEqual(
            sorted(record["canonical_slug"]
                   for record in rotation.select_batch(state, later, 5)),
            ["alpha", "bravo"],
        )
        self.assertEqual(rotation.summary(state)["pending_count"], 2)

    def test_a_reappearing_program_with_a_future_attempt_is_refused(self):
        state, view = self.start(["alpha", "gone"],
                                 observed_at="2026-08-12T09:00:00.000Z")
        state, _ = run_sweep(state, view, batch_size=2,
                             completed_at="2026-08-12T12:00:00.000Z")
        away = rotation.catalog_view(
            catalog(["alpha"], observed_at="2026-08-12T13:00:00.000Z")
        )
        state = rotation.begin_sweep(state, away)
        state, _ = run_sweep(state, away, batch_size=2,
                             completed_at="2026-08-12T14:00:00.000Z")
        before = json.dumps(state, sort_keys=True)

        # `gone` returns carrying an attempt stamped after this epoch.
        back = rotation.catalog_view(
            catalog(["alpha", "gone"], observed_at="2026-08-12T13:30:00.000Z")
        )
        with self.assertRaises(rotation.RotationError) as context:
            rotation.begin_sweep(state, back)
        self.assertReason(context, "sweep_epoch_not_advancing")
        self.assertEqual(json.dumps(state, sort_keys=True), before)

    def test_a_catalog_for_another_account_is_refused(self):
        state, view = self.start(["alpha"])
        other = rotation.catalog_view(
            catalog(["alpha"], observed_at=EPOCH_TWO, alias="second")
        )

        with self.assertRaises(rotation.RotationError) as context:
            rotation.begin_sweep(state, other)
        self.assertReason(context, "account_alias_mismatch")


class MembershipChangeTests(RotationTestCase):
    def _finished_first_sweep(self, slugs):
        state, view = self.start(slugs)
        state, _ = run_sweep(state, view, batch_size=len(slugs) or 1,
                             completed_at=EPOCH_TWO)
        return state

    def test_a_program_added_by_the_next_catalog_is_pending_immediately(self):
        state = self._finished_first_sweep(["alpha"])
        view = rotation.catalog_view(
            catalog(["alpha", "delta"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, view)

        self.assertEqual(
            state["programs"]["delta"],
            {
                "absent_from_catalog_since": None,
                "last_attempt_at": None,
                "last_outcome": None,
            },
        )
        # Never attempted, so it sorts ahead of a program that has been.
        self.assertEqual(
            [record["canonical_slug"]
             for record in rotation.select_batch(state, view, 2)],
            ["delta", "alpha"],
        )

    def test_a_removed_program_is_kept_flagged_and_never_selected(self):
        state = self._finished_first_sweep(["alpha", "gone"])
        view = rotation.catalog_view(
            catalog(["alpha"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, view)

        self.assertIn("gone", state["programs"])
        self.assertEqual(
            state["programs"]["gone"]["absent_from_catalog_since"], EPOCH_THREE
        )
        self.assertEqual(state["programs"]["gone"]["last_attempt_at"], EPOCH_TWO)
        self.assertEqual(
            [record["canonical_slug"]
             for record in rotation.select_batch(state, view, 5)],
            ["alpha"],
        )
        # An absent program cannot hold the sweep open.
        state, _ = run_sweep(state, view, batch_size=5,
                             completed_at="2026-08-14T10:00:00.000Z")
        self.assertTrue(rotation.is_sweep_complete(state))
        self.assertEqual(rotation.summary(state)["native_program_count"], 1)

    def test_an_absence_timestamp_is_not_rewritten_by_a_later_sweep(self):
        state = self._finished_first_sweep(["alpha", "gone"])
        view = rotation.catalog_view(
            catalog(["alpha"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, view)
        state, _ = run_sweep(state, view, batch_size=5,
                             completed_at="2026-08-14T10:00:00.000Z")

        later = rotation.catalog_view(
            catalog(["alpha"], observed_at="2026-08-15T09:00:00.000Z")
        )
        state = rotation.begin_sweep(state, later)

        self.assertEqual(
            state["programs"]["gone"]["absent_from_catalog_since"], EPOCH_THREE
        )

    def test_a_removed_program_does_not_break_the_binding_it_is_absent_from(self):
        """History lives outside the active set, so it cannot look like drift.

        `beta` stays in the state after it leaves the catalog. If the binding
        compared the whole state against the catalog, calling begin_sweep a
        second time on the very catalog that produced the state would report
        a mismatch — the reconcile would be unrepeatable.
        """

        state = self._finished_first_sweep(["alpha", "beta"])
        view = rotation.catalog_view(
            catalog(["alpha"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, view)
        before = json.dumps(state, sort_keys=True)

        self.assertEqual(set(state["programs"]), {"alpha", "beta"})
        self.assertEqual(rotation._sweep_members(state), {"alpha"})

        again = rotation.begin_sweep(state, view)

        self.assertEqual(json.dumps(again, sort_keys=True), before)
        self.assertEqual(
            [record["canonical_slug"]
             for record in rotation.select_batch(state, view, 5)],
            ["alpha"],
        )
        state, _ = run_sweep(state, view, batch_size=5,
                             completed_at="2026-08-14T10:00:00.000Z")
        self.assertTrue(rotation.is_sweep_complete(state))
        self.assertEqual(rotation.summary(state)["pending_count"], 0)

    def test_a_reappearing_program_reuses_its_entry_and_is_pending(self):
        state = self._finished_first_sweep(["alpha", "gone"])
        away = rotation.catalog_view(
            catalog(["alpha"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, away)
        state, _ = run_sweep(state, away, batch_size=5,
                             completed_at="2026-08-14T10:00:00.000Z")

        back = rotation.catalog_view(
            catalog(["alpha", "gone"], observed_at="2026-08-15T09:00:00.000Z")
        )
        state = rotation.begin_sweep(state, back)

        self.assertEqual(len(state["programs"]), 2)
        self.assertIsNone(state["programs"]["gone"]["absent_from_catalog_since"])
        self.assertEqual(state["programs"]["gone"]["last_attempt_at"], EPOCH_TWO)
        self.assertIn(
            "gone",
            [record["canonical_slug"]
             for record in rotation.select_batch(state, back, 5)],
        )


class CaseOnlyRespellTests(RotationTestCase):
    def test_a_respelled_slug_keeps_one_identity_and_its_history(self):
        state, view = self.start(["Example-IJ", "alpha"])
        self.assertEqual(set(state["programs"]), {"example-ij", "alpha"})
        state, _ = run_sweep(state, view, batch_size=2, completed_at=EPOCH_TWO)

        respelled = rotation.catalog_view(
            catalog(["example-ij", "alpha"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, respelled)

        self.assertEqual(len(state["programs"]), 2)
        self.assertNotIn("Example-IJ", state["programs"])
        self.assertEqual(state["programs"]["example-ij"]["last_attempt_at"],
                         EPOCH_TWO)
        # Pending because the attempt predates the new epoch, not because the
        # provider respelled it.
        self.assertIn(
            "example-ij",
            [record["canonical_slug"]
             for record in rotation.select_batch(state, respelled, 5)],
        )

    def test_the_raw_spelling_comes_from_the_current_catalog(self):
        state, view = self.start(["Example-IJ"])
        self.assertEqual(
            rotation.select_batch(state, view, 1),
            [{"canonical_slug": "example-ij", "raw_slug": "Example-IJ"}],
        )

        state, _ = run_sweep(state, view, batch_size=1, completed_at=EPOCH_TWO)
        respelled = rotation.catalog_view(
            catalog(["example-ij"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, respelled)

        self.assertEqual(
            rotation.select_batch(state, respelled, 1),
            [{"canonical_slug": "example-ij", "raw_slug": "example-ij"}],
        )

    def test_two_spellings_of_one_identity_in_one_catalog_are_refused(self):
        with self.assertRaises(rotation.RotationError) as context:
            rotation.catalog_view(catalog(["Example-IJ", "example-ij"]))
        self.assertReason(context, "catalog_invalid")

    def test_canonical_identity_matches_the_collector(self):
        """The identity rule is restated here, so pin it to Slice 1's."""

        path = ROOT / "provider_auth_scope_collect.py"
        spec = importlib.util.spec_from_file_location(
            "provider_auth_scope_collect_rotation_test", path
        )
        collector = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = collector
        try:
            spec.loader.exec_module(collector)
            for raw in ("Example-IJ", "nubank", "A", "z0", "a.b_c-d", "MiXeD"):
                self.assertEqual(
                    rotation.canonical_slug(raw),
                    collector.canonical_slug_for_identity(raw),
                )
            self.assertEqual(
                rotation.SLUG_RE.pattern, collector.SLUG_RE.pattern
            )
        finally:
            sys.modules.pop(spec.name, None)


class ActiveSweepBindingTests(RotationTestCase):
    def setUp(self):
        self.state, self.view = self.start(["alpha", "bravo", "charlie"])
        batch = rotation.select_batch(self.state, self.view, 1)
        self.state = rotation.apply_completed_batch(
            self.state, batch, outcomes_for(batch), EPOCH_TWO
        )
        self.before = json.dumps(self.state, sort_keys=True)
        self.assertFalse(rotation.is_sweep_complete(self.state))

    def _refuses(self, document):
        with self.assertRaises(rotation.RotationError) as context:
            rotation.begin_sweep(self.state, rotation.catalog_view(document))
        self.assertReason(context, "active_sweep_catalog_mismatch")
        self.assertEqual(json.dumps(self.state, sort_keys=True), self.before)

    def test_a_different_epoch_is_refused_while_the_sweep_is_owed_programs(self):
        self._refuses(catalog(["alpha", "bravo", "charlie"],
                              observed_at=EPOCH_TWO))

    def test_a_different_program_count_is_refused(self):
        self._refuses(catalog(["alpha", "bravo"]))

    def test_a_different_program_set_at_the_same_count_is_refused(self):
        # Same epoch and count, one identity swapped. The digest now follows
        # membership, so it moves too — the binding cannot agree while the
        # program set does not.
        self._refuses(catalog(["alpha", "bravo", "delta"]))

    def test_selection_against_an_unbound_catalog_is_refused(self):
        other = rotation.catalog_view(
            catalog(["alpha", "bravo", "charlie"], observed_at=EPOCH_TWO)
        )
        with self.assertRaises(rotation.RotationError) as context:
            rotation.select_batch(self.state, other, 2)
        self.assertReason(context, "active_sweep_catalog_mismatch")


class BatchAtomicityTests(RotationTestCase):
    def setUp(self):
        self.state, self.view = self.start(["p1", "p2", "p3"])
        self.batch = rotation.select_batch(self.state, self.view, 3)
        self.before = json.dumps(self.state, sort_keys=True)

    def _refuses(self, outcomes, reason_code, *, completed_at=EPOCH_TWO):
        with self.assertRaises(rotation.RotationError) as context:
            rotation.apply_completed_batch(
                self.state, self.batch, outcomes, completed_at
            )
        self.assertReason(context, reason_code)
        self.assertEqual(json.dumps(self.state, sort_keys=True), self.before)

    def test_a_missing_outcome_rejects_the_whole_batch(self):
        self._refuses(outcomes_for(self.batch)[:2], "outcomes_incomplete")

    def test_an_outcome_for_an_unselected_program_is_rejected(self):
        extra = outcomes_for(self.batch) + [
            {"canonical_slug": "p9", "outcome": "OBSERVED"}
        ]
        self._refuses(extra, "outcomes_unexpected")

    def test_a_duplicated_outcome_is_rejected(self):
        outcomes = outcomes_for(self.batch)
        self._refuses(outcomes + outcomes[:1], "outcomes_duplicated")

    def test_an_unreviewed_outcome_value_is_rejected(self):
        outcomes = outcomes_for(self.batch)
        outcomes[1]["outcome"] = "SKIPPED"
        self._refuses(outcomes, "outcome_invalid")

    def test_a_batch_naming_an_unknown_identity_is_rejected(self):
        batch = self.batch + [{"canonical_slug": "p9", "raw_slug": "p9"}]
        with self.assertRaises(rotation.RotationError) as context:
            rotation.apply_completed_batch(
                self.state, batch, outcomes_for(batch), EPOCH_TWO
            )
        self.assertReason(context, "batch_invalid")

    def test_a_batch_naming_one_identity_twice_is_rejected(self):
        batch = self.batch + self.batch[:1]
        with self.assertRaises(rotation.RotationError) as context:
            rotation.apply_completed_batch(
                self.state, batch, outcomes_for(batch), EPOCH_TWO
            )
        self.assertReason(context, "batch_invalid")

    def test_a_completion_stamp_before_the_epoch_or_not_utc_is_rejected(self):
        for stamp in ("2026-08-11T09:00:00.000Z", "2026-08-12T09:00:00.000",
                      "2026-08-12T11:00:00.000+02:00", None, ""):
            self._refuses(
                outcomes_for(self.batch),
                "completed_at_invalid",
                completed_at=stamp,
            )

    def test_a_rejected_batch_leaves_the_next_selection_unchanged(self):
        with self.assertRaises(rotation.RotationError):
            rotation.apply_completed_batch(
                self.state, self.batch, outcomes_for(self.batch)[:1], EPOCH_TWO
            )

        self.assertEqual(
            rotation.select_batch(self.state, self.view, 3), self.batch
        )

    def test_the_same_batch_cannot_be_applied_twice(self):
        """An application records an attempt that happened, not a restamp."""

        state, view = self.start(["alpha", "bravo"],
                                 observed_at="2026-08-12T10:00:00.000Z")
        batch = rotation.select_batch(state, view, 1)
        self.assertEqual(batch[0]["canonical_slug"], "alpha")

        state = rotation.apply_completed_batch(
            state, batch, outcomes_for(batch), "2026-08-12T10:05:00.000Z"
        )
        self.assertEqual(state["programs"]["alpha"]["last_attempt_at"],
                         "2026-08-12T10:05:00.000Z")
        before = json.dumps(state, sort_keys=True)

        with self.assertRaises(rotation.RotationError) as context:
            rotation.apply_completed_batch(
                state, batch, outcomes_for(batch), "2026-08-12T10:10:00.000Z"
            )
        self.assertReason(context, "batch_invalid")

        self.assertEqual(json.dumps(state, sort_keys=True), before)
        self.assertEqual(state["programs"]["alpha"]["last_attempt_at"],
                         "2026-08-12T10:05:00.000Z")
        self.assertEqual(state["programs"]["alpha"]["last_outcome"], "OBSERVED")

    def test_a_batch_holding_an_identity_absent_from_the_catalog_is_rejected(self):
        state = self.start(["alpha", "gone"])[0]
        view = rotation.catalog_view(
            catalog(["alpha", "gone"])
        )
        state, _ = run_sweep(state, view, batch_size=2, completed_at=EPOCH_TWO)
        away = rotation.catalog_view(
            catalog(["alpha"], observed_at=EPOCH_THREE)
        )
        state = rotation.begin_sweep(state, away)
        before = json.dumps(state, sort_keys=True)

        stale = [{"canonical_slug": "gone", "raw_slug": "gone"}]
        with self.assertRaises(rotation.RotationError) as context:
            rotation.apply_completed_batch(
                state, stale, outcomes_for(stale), EPOCH_THREE
            )
        self.assertReason(context, "batch_invalid")
        self.assertEqual(json.dumps(state, sort_keys=True), before)

    def test_applying_does_not_mutate_the_state_it_was_given(self):
        rotation.apply_completed_batch(
            self.state, self.batch, outcomes_for(self.batch), EPOCH_TWO
        )

        self.assertEqual(json.dumps(self.state, sort_keys=True), self.before)


class NonNativeTests(RotationTestCase):
    def test_non_native_entries_never_become_identities_or_candidates(self):
        document = catalog(["alpha"], non_native=3)
        view = rotation.catalog_view(document)
        state = rotation.begin_sweep(None, view)

        self.assertEqual(set(view["programs"]), {"alpha"})
        self.assertEqual(set(state["programs"]), {"alpha"})
        self.assertEqual(state["sweep"]["native_program_count"], 1)
        self.assertEqual(
            rotation.select_batch(state, view, 10),
            [{"canonical_slug": "alpha", "raw_slug": "alpha"}],
        )
        rendered = json.dumps(state)
        self.assertNotIn("partner.invalid", rendered)
        self.assertNotIn("Partner Listing", rendered)

    def test_a_native_count_that_disagrees_with_the_rows_is_refused(self):
        with self.assertRaises(rotation.RotationError) as context:
            rotation.catalog_view(catalog(["alpha"], non_native=2, count=3))
        self.assertReason(context, "catalog_invalid")


class CatalogIntegrityTests(RotationTestCase):
    """Metadata is a claim about `programs[]`, and the first sweep has no
    previous state that could contradict it."""

    # The count-mismatch half of this contract is already pinned by
    # NonNativeTests.test_a_native_count_that_disagrees_with_the_rows_is_refused.

    def test_a_digest_describing_another_slug_set_produces_no_state(self):
        # Well-formed rows, right count, but the digest belongs to a catalog
        # that also held `gamma`.
        document = catalog(
            ["alpha", "bravo"],
            digest=rotation.slug_digest(["alpha", "bravo", "gamma"]),
        )

        with self.assertRaises(rotation.RotationError) as context:
            rotation.catalog_view(document)
        self.assertReason(context, "catalog_invalid")

        with self.assertRaises(rotation.RotationError):
            rotation.catalog_view(catalog(["alpha"], digest=WRONG_DIGEST))

        # The digest is over the raw, case-preserving spelling. Hashing the
        # canonical form instead would make this pair agree.
        self.assertNotEqual(
            rotation.slug_digest(["Example-IJ"]),
            rotation.slug_digest(["example-ij"]),
        )
        with self.assertRaises(rotation.RotationError):
            rotation.catalog_view(
                catalog(["Example-IJ"],
                        digest=rotation.slug_digest(["example-ij"]))
            )

    def test_the_digest_matches_the_catalog_module(self):
        """The rule is restated here, so pin it to Slice 2's."""

        path = ROOT / "provider_auth_catalog.py"
        spec = importlib.util.spec_from_file_location(
            "provider_auth_catalog_rotation_test", path
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
            for slugs in ([], ["alpha"], ["Example-IJ", "alpha", "b.c_d-e"],
                          ["Zeta", "alpha", "Alpha"]):
                self.assertEqual(
                    rotation.slug_digest(slugs), module.slug_digest(set(slugs))
                )
        finally:
            sys.modules.pop(spec.name, None)


class SummaryTests(RotationTestCase):
    def test_the_summary_carries_counts_and_no_inventory(self):
        state, view = self.start(["Example-IJ", "bravo", "charlie"])
        batch = rotation.select_batch(state, view, 2)
        state = rotation.apply_completed_batch(
            state, batch, outcomes_for(batch, failed={"bravo"}), EPOCH_TWO
        )

        report = rotation.summary(state)

        self.assertEqual(
            set(report),
            {
                "catalog_slug_digest",
                "completed_count",
                "failed_count",
                "native_program_count",
                "pending_count",
                "rotation_schema_version",
                "sweep_complete",
                "sweep_epoch",
            },
        )
        self.assertEqual(report["pending_count"], 1)
        self.assertEqual(report["completed_count"], 2)
        self.assertEqual(report["failed_count"], 1)
        self.assertFalse(report["sweep_complete"])

        rendered = json.dumps(report)
        for value in ("Example-IJ", "example-ij", "bravo", "charlie"):
            self.assertNotIn(value, rendered)


class PersistenceTests(RotationTestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.directory.chmod(0o700)
        self.path = self.directory / "rotation.json"
        self.state, self.view = self.start(["alpha", "bravo"])

    def tearDown(self):
        for child in self.directory.iterdir():
            child.unlink()
        self.directory.rmdir()

    def test_a_written_state_is_private_and_reads_back_identical(self):
        rotation.write_private_state(self.state, self.path)

        mode = stat.S_IMODE(self.path.lstat().st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(rotation.load_private_state(self.path), self.state)

    def test_an_absent_state_reads_as_none(self):
        self.assertIsNone(rotation.load_private_state(self.path))

    def test_a_replacement_is_atomic_and_leaves_no_temporary_behind(self):
        rotation.write_private_state(self.state, self.path)
        batch = rotation.select_batch(self.state, self.view, 1)
        updated = rotation.apply_completed_batch(
            self.state, batch, outcomes_for(batch), EPOCH_TWO
        )
        rotation.write_private_state(updated, self.path)

        self.assertEqual(rotation.load_private_state(self.path), updated)
        self.assertEqual([child.name for child in self.directory.iterdir()],
                         ["rotation.json"])

    def test_an_invalid_state_never_replaces_a_valid_one(self):
        rotation.write_private_state(self.state, self.path)
        broken = json.loads(json.dumps(self.state))
        del broken["programs"]["alpha"]["last_outcome"]

        with self.assertRaises(rotation.RotationError) as context:
            rotation.write_private_state(broken, self.path)
        self.assertReason(context, "state_invalid")
        self.assertEqual(rotation.load_private_state(self.path), self.state)

    def test_a_symlink_destination_is_refused(self):
        target = self.directory / "real.json"
        target.write_text("{}\n")
        link = self.directory / "link.json"
        link.symlink_to(target)

        with self.assertRaises(rotation.RotationError) as context:
            rotation.write_private_state(self.state, link)
        self.assertReason(context, "state_write_failed")
        with self.assertRaises(rotation.RotationError) as context:
            rotation.load_private_state(link)
        self.assertReason(context, "state_unavailable")
        self.assertEqual(target.read_text(), "{}\n")
        link.unlink()

    def test_a_group_readable_parent_is_refused(self):
        self.directory.chmod(0o750)
        try:
            with self.assertRaises(rotation.RotationError) as context:
                rotation.write_private_state(self.state, self.path)
            self.assertReason(context, "state_write_failed")
        finally:
            self.directory.chmod(0o700)

    def test_a_corrupt_or_oversized_state_is_an_error_not_an_absence(self):
        self.path.write_text("{not json")
        with self.assertRaises(rotation.RotationError) as context:
            rotation.load_private_state(self.path)
        self.assertReason(context, "state_invalid")

        self.path.write_text(" " * (rotation.MAX_STATE_BYTES + 1))
        with self.assertRaises(rotation.RotationError) as context:
            rotation.load_private_state(self.path)
        self.assertReason(context, "state_too_large")

    def test_a_state_holding_a_raw_uppercase_identity_is_refused(self):
        broken = json.loads(json.dumps(self.state))
        broken["programs"]["Alpha"] = broken["programs"].pop("alpha")

        with self.assertRaises(rotation.RotationError) as context:
            rotation.write_private_state(broken, self.path)
        self.assertReason(context, "state_invalid")

    def test_the_serialization_is_deterministic(self):
        rotation.write_private_state(self.state, self.path)
        first = self.path.read_bytes()
        rotation.write_private_state(self.state, self.path)

        self.assertEqual(first, self.path.read_bytes())


class ReasonCodeTests(unittest.TestCase):
    def test_an_unreviewed_reason_code_cannot_be_raised(self):
        with self.assertRaises(ValueError):
            raise rotation.RotationError("something_new")

    def test_the_module_imports_no_transport_and_no_sibling(self):
        """Pure state logic: nothing it imports can reach the network."""

        tree = ast.parse((ROOT / "provider_auth_rotation.py").read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)

        self.assertEqual(
            imported,
            {"__future__", "datetime", "hashlib", "json", "os", "pathlib",
             "re", "stat", "tempfile"},
        )
        # An import set alone would not exclude a dynamic one, so the two
        # ways of getting a module without an import statement are checked
        # as call targets rather than as text: the module's own prose talks
        # about subprocesses it does not run.
        called = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertEqual(called & {"__import__", "exec", "eval", "compile"},
                         set())


if __name__ == "__main__":
    unittest.main(verbosity=2)
