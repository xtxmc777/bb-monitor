#!/usr/bin/env python3

"""Proofs for the programme hold bundle.

A bundle is the only thing standing between "the provider did not return this
programme" and "this programme lost its scope", so almost everything here is
about refusing to accept a claim nobody proved.
"""

import copy
import json
import os
import stat
import tempfile
import unittest

import provider_program_holds as holds

SOURCE_KEY = "a" * 64
OTHER_KEY = "b" * 64
RUN_ID = "run-2026-08-21-1"


def hold(key, reason, subreason):
    return {
        "provider_program_key": key,
        "reason_code": reason,
        "subreason": subreason,
    }


def bundle(keys=("p:one", "p:two"), rows=()):
    return holds.build_bundle(
        source_key=SOURCE_KEY, run_id=RUN_ID,
        current_program_keys=list(keys), holds=list(rows),
    )


class Shape(unittest.TestCase):
    """Closed fields, closed vocabulary, deterministic order."""

    def test_a_bundle_is_sorted_and_closed(self):
        document = bundle(
            keys=("p:two", "p:one", "p:three"),
            rows=(
                hold("p:two", "program_unavailable", "provider_declined"),
                hold("p:one", "program_contract_unsafe", "scope_field_missing"),
            ),
        )
        self.assertEqual(set(document), set(holds.BUNDLE_FIELDS))
        self.assertEqual(document["current_program_keys"], ["p:one", "p:three", "p:two"])
        self.assertEqual(
            [row["provider_program_key"] for row in document["holds"]],
            ["p:one", "p:two"],
        )
        for row in document["holds"]:
            self.assertEqual(set(row), set(holds.HOLD_FIELDS))

    def test_the_same_content_always_serializes_the_same_bytes(self):
        first = bundle(
            keys=("p:b", "p:a"),
            rows=(hold("p:a", "program_unavailable", "provider_declined"),),
        )
        second = bundle(
            keys=("p:a", "p:b"),
            rows=(hold("p:a", "program_unavailable", "provider_declined"),),
        )
        self.assertEqual(
            holds._canonical_bytes(first), holds._canonical_bytes(second)
        )

    def test_reason_and_subreason_are_closed_as_a_pair(self):
        self.assertEqual(
            holds.REASON_CODES, ("program_contract_unsafe", "program_unavailable")
        )
        for reason, subreason in (
            ("program_unavailable", "scope_field_missing"),
            ("program_contract_unsafe", "provider_declined"),
            ("program_gone", "provider_declined"),
            ("program_unavailable", "because"),
            ("program_unavailable", None),
        ):
            with self.assertRaises(holds.ProgramHoldError, msg=(reason, subreason)):
                bundle(rows=(hold("p:one", reason, subreason),))

    def test_duplicate_keys_are_refused_on_both_lists(self):
        with self.assertRaises(holds.ProgramHoldError):
            bundle(keys=("p:one", "p:one"))
        with self.assertRaises(holds.ProgramHoldError):
            bundle(
                rows=(
                    hold("p:one", "program_unavailable", "provider_declined"),
                    hold("p:one", "program_contract_unsafe", "scope_field_missing"),
                )
            )

    def test_identities_are_bounded_and_control_free(self):
        for bad in ("", None, "x" * 600, "with\x01control"):
            with self.assertRaises(holds.ProgramHoldError):
                bundle(keys=("p:one", bad))

    def test_coordinates_are_validated(self):
        for key in ("", None, "z" * 64, "a" * 63):
            with self.assertRaises(holds.ProgramHoldError):
                holds.build_bundle(
                    source_key=key, run_id=RUN_ID,
                    current_program_keys=["p:one"], holds=[],
                )
        for run in ("", None, "bad run id", "x" * 200):
            with self.assertRaises(holds.ProgramHoldError):
                holds.build_bundle(
                    source_key=SOURCE_KEY, run_id=run,
                    current_program_keys=["p:one"], holds=[],
                )

    def test_reason_counts_match_the_eligibility_shape(self):
        document = bundle(
            rows=(
                hold("p:one", "program_unavailable", "provider_declined"),
                hold("p:two", "program_contract_unsafe", "scope_status_conflict"),
            )
        )
        self.assertEqual(
            holds.reason_counts_of(document),
            {
                "p:one": {"program_unavailable:provider_declined": 1},
                "p:two": {"program_contract_unsafe:scope_status_conflict": 1},
            },
        )
        self.assertEqual(holds.held_keys_of(document), {"p:one", "p:two"})


class Durable(unittest.TestCase):
    """Written once at a coordinate, never overwritten, never half-read."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="hold-", dir=os.path.expanduser("~"))
        os.chmod(self.root, 0o700)
        self.addCleanup(self._clean)

    def _clean(self):
        import shutil

        shutil.rmtree(self.root, ignore_errors=True)

    def test_round_trip_is_private_and_coordinate_bound(self):
        document = bundle(rows=(hold("p:one", "program_unavailable", "provider_declined"),))
        holds.write_bundle(self.root, document)
        path = holds.bundle_path(self.root, SOURCE_KEY, RUN_ID)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(path.parent).st_mode), 0o700)
        self.assertEqual(holds.read_bundle(self.root, SOURCE_KEY, RUN_ID), document)

    def test_an_identical_replay_is_idempotent(self):
        document = bundle()
        holds.write_bundle(self.root, document)
        before = holds.bundle_path(self.root, SOURCE_KEY, RUN_ID).read_bytes()
        holds.write_bundle(self.root, copy.deepcopy(document))
        self.assertEqual(
            holds.bundle_path(self.root, SOURCE_KEY, RUN_ID).read_bytes(), before
        )
        # No stray temporary files left behind by the no-clobber path.
        self.assertEqual(
            sorted(
                name for name in os.listdir(
                    holds.bundle_path(self.root, SOURCE_KEY, RUN_ID).parent
                )
            ),
            [f"{RUN_ID}.json"],
        )

    def test_a_different_bundle_for_the_same_run_fails_closed(self):
        holds.write_bundle(self.root, bundle())
        before = holds.bundle_path(self.root, SOURCE_KEY, RUN_ID).read_bytes()
        conflicting = bundle(
            rows=(hold("p:one", "program_unavailable", "provider_declined"),)
        )
        with self.assertRaises(holds.ProgramHoldError):
            holds.write_bundle(self.root, conflicting)
        self.assertEqual(
            holds.bundle_path(self.root, SOURCE_KEY, RUN_ID).read_bytes(), before
        )

    def test_an_absent_bundle_is_none_and_a_corrupt_one_is_not(self):
        self.assertIsNone(holds.read_bundle(self.root, SOURCE_KEY, RUN_ID))
        holds.write_bundle(self.root, bundle())
        path = holds.bundle_path(self.root, SOURCE_KEY, RUN_ID)
        for corruption in (
            b"not json",
            b"[]",
            json.dumps({"bundle_kind": "program_hold_bundle_v1"}).encode(),
        ):
            path.write_bytes(corruption)
            with self.assertRaises(holds.ProgramHoldError):
                holds.read_bundle(self.root, SOURCE_KEY, RUN_ID)

    def test_a_bundle_from_another_source_or_run_is_refused(self):
        document = bundle()
        holds.write_bundle(self.root, document)
        path = holds.bundle_path(self.root, SOURCE_KEY, RUN_ID)
        moved = copy.deepcopy(document)
        moved["source_key"] = OTHER_KEY
        path.write_bytes(holds._canonical_bytes(moved))
        with self.assertRaises(holds.ProgramHoldError):
            holds.read_bundle(self.root, SOURCE_KEY, RUN_ID)
        moved = copy.deepcopy(document)
        moved["run_id"] = "another-run"
        path.write_bytes(holds._canonical_bytes(moved))
        with self.assertRaises(holds.ProgramHoldError):
            holds.read_bundle(self.root, SOURCE_KEY, RUN_ID)

    def test_an_unsorted_or_reopened_bundle_is_refused(self):
        document = bundle(keys=("p:one", "p:two"))
        holds.write_bundle(self.root, document)
        path = holds.bundle_path(self.root, SOURCE_KEY, RUN_ID)
        unsorted = copy.deepcopy(document)
        unsorted["current_program_keys"] = ["p:two", "p:one"]
        path.write_bytes(holds._canonical_bytes(unsorted))
        with self.assertRaises(holds.ProgramHoldError):
            holds.read_bundle(self.root, SOURCE_KEY, RUN_ID)

    def test_a_relative_root_is_refused(self):
        with self.assertRaises(holds.ProgramHoldError):
            holds.write_bundle("relative/path", bundle())


if __name__ == "__main__":
    unittest.main()
