#!/usr/bin/env python3

"""Offline tests for deterministic accepted-state deltas (2A-2b.7l)."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
TOOLKIT_ROOT = Path(
    os.environ.get(
        "BB_TOOLKIT_ROOT",
        "/home/mich45/bb-toolkit",
    )
)
PI_ROOT = TOOLKIT_ROOT / "program-intelligence"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PI_ROOT) not in sys.path:
    sys.path.insert(0, str(PI_ROOT))

import provider_observation_accept as accept  # noqa: E402
import provider_observation_delta as delta  # noqa: E402
from provider_observation_store import (  # noqa: E402
    FilesystemObservationStore,
    TOOLKIT_HEAD,
    _source_key,
)
from test_provider_observation_store import (  # noqa: E402
    RAW_TEXT,
    artifact_for,
    source_of,
)
from test_provider_observation_accept import (  # noqa: E402
    build_multi_program_result,
    program_key,
)


class DeltaTestCase(unittest.TestCase):
    """Every delta here comes from a real observation -> acceptance chain."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-delta.")
        self.root = Path(self.temporary.name) / "store"
        self.store = FilesystemObservationStore(self.root)
        self.run = 0

    def tearDown(self):
        self.temporary.cleanup()

    def observe_and_accept(self, slugs, *, quarantined=(), suffix=""):
        self.run += 1
        document = build_multi_program_result(
            slugs,
            quarantined=quarantined,
            value_suffix=suffix,
            fetched_at=f"2026-08-09T12:0{self.run}:00Z",
        )
        receipt = self.store.put_observation(
            artifact_for(document),
            run_id=f"run-{self.run}",
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT),
        )
        self.source = source_of(document)
        self.source_key = _source_key(self.source)
        return accept.accept_receipt(
            self.root,
            source_identity=self.source,
            receipt_id=receipt["receipt_id"],
        )

    def current_root(self):
        return accept.current_accepted_root(
            accept.read_accepted_roots(self.store), self.source_key
        )

    def delta_since(self, root):
        return delta.delta_for_source(
            self.root,
            source_key=self.source_key,
            from_root_id=root["accepted_root_id"],
        )

    def changed_keys(self, document):
        return [row["provider_program_key"] for row in document["programs_changed"]]

    def added_keys(self, document):
        return [row["provider_program_key"] for row in document["programs_added"]]

    def removed_keys(self, document):
        return [row["provider_program_key"] for row in document["programs_removed"]]


class EmptyDeltaTests(DeltaTestCase):
    def test_a_the_same_accepted_root_is_an_empty_delta(self):
        self.observe_and_accept(["alpha", "beta"])
        root = self.current_root()
        document = self.delta_since(root)
        self.assertTrue(delta.is_empty(document))
        self.assertEqual(document["from_accepted_root_id"], root["accepted_root_id"])
        self.assertEqual(document["to_accepted_root_id"], root["accepted_root_id"])
        self.assertEqual(document["from_generation"], root["generation"])
        self.assertEqual(document["to_generation"], root["generation"])

    def test_an_unchanged_observation_mints_no_generation_and_no_delta(self):
        self.observe_and_accept(["alpha", "beta"])
        root = self.current_root()
        # A second observation of identical provider data, from a new run.
        acknowledgement = self.observe_and_accept(["alpha", "beta"])
        self.assertEqual(acknowledgement["status"], accept.ACCEPT_STATUS_UNCHANGED)
        self.assertEqual(self.current_root()["generation"], root["generation"])
        self.assertTrue(delta.is_empty(self.delta_since(root)))


class ProgramMembershipDeltaTests(DeltaTestCase):
    def test_b_a_program_added(self):
        self.observe_and_accept(["alpha"])
        root = self.current_root()
        self.observe_and_accept(["alpha", "beta"])
        document = self.delta_since(root)
        self.assertEqual(document["program_added_count"], 1)
        self.assertEqual(self.added_keys(document), [program_key("beta")])
        self.assertEqual(document["program_removed_count"], 0)
        self.assertEqual(document["program_changed_count"], 0)

    def test_c_a_program_removed(self):
        self.observe_and_accept(["alpha", "beta", "gamma"])
        root = self.current_root()
        self.observe_and_accept(["alpha", "beta"])
        document = self.delta_since(root)
        self.assertEqual(document["program_removed_count"], 1)
        self.assertEqual(self.removed_keys(document), [program_key("gamma")])
        self.assertEqual(document["program_added_count"], 0)

    def test_d_a_held_program_produces_no_delta_at_all(self):
        """The critical one: a hold must never look like a removal."""

        self.observe_and_accept(["alpha", "beta", "gamma"])
        root = self.current_root()
        # gamma becomes held upstream; alpha and beta are untouched.
        self.observe_and_accept(["alpha", "beta", "gamma"], quarantined=["gamma"])
        document = self.delta_since(root)
        self.assertTrue(
            delta.is_empty(document),
            msg=f"a hold produced a delta: {document}",
        )
        self.assertEqual(self.removed_keys(document), [])
        self.assertEqual(self.changed_keys(document), [])

    def test_a_hold_and_a_removal_are_distinguishable(self):
        self.observe_and_accept(["alpha", "beta", "gamma"])
        root = self.current_root()
        # beta held, gamma genuinely gone.
        self.observe_and_accept(["alpha", "beta"], quarantined=["beta"])
        document = self.delta_since(root)
        self.assertEqual(self.removed_keys(document), [program_key("gamma")])
        self.assertNotIn(program_key("beta"), self.removed_keys(document))
        self.assertEqual(self.changed_keys(document), [])


class ChangedProgramDeltaTests(DeltaTestCase):
    def test_e_and_f_assets_added_and_removed_are_reported_separately(self):
        self.observe_and_accept(["alpha"])
        root = self.current_root()
        # The same program, one different canonical scope record.
        self.observe_and_accept(["alpha"], suffix="-v2")
        document = self.delta_since(root)
        self.assertEqual(self.changed_keys(document), [program_key("alpha")])
        row = document["programs_changed"][0]
        self.assertEqual(row["assets_added_count"], 1)
        self.assertEqual(row["assets_removed_count"], 1)
        self.assertEqual(len(row["assets_added"]), 1)
        self.assertEqual(len(row["assets_removed"]), 1)
        self.assertNotEqual(
            row["assets_added"][0]["record_id"],
            row["assets_removed"][0]["record_id"],
        )
        for asset in row["assets_added"] + row["assets_removed"]:
            self.assertIn("canonical_value", asset)
            self.assertIn("asset_type", asset)

    def test_g_a_metadata_only_change_is_changed_with_no_asset_movement(self):
        first = self.observe_and_accept(["alpha"])
        root = self.current_root()
        view = accept.read_accepted_view(self.store, root["view"])
        entry = dict(view["programs"][0])
        renamed = dict(entry["program"])
        renamed["program_name"] = "A Different Name"
        entry["program"] = renamed
        after = dict(view)
        after["programs"] = [entry]

        document = delta.build_delta(view, after)
        self.assertEqual(self.changed_keys(document), [program_key("alpha")])
        row = document["programs_changed"][0]
        self.assertEqual(row["assets_added_count"], 0)
        self.assertEqual(row["assets_removed_count"], 0)
        self.assertEqual(first["status"], accept.ACCEPT_STATUS_ACCEPTED)

    def test_a_provenance_only_difference_is_not_a_change(self):
        self.observe_and_accept(["alpha"])
        root = self.current_root()
        view = accept.read_accepted_view(self.store, root["view"])
        entry = dict(view["programs"][0])
        entry["accepted_from"] = {"receipt_id": "0" * 64, "run_id": "other-run"}
        after = dict(view)
        after["programs"] = [entry]
        self.assertTrue(delta.is_empty(delta.build_delta(view, after)))

    def test_quarantine_records_never_appear_as_accepted_assets(self):
        self.observe_and_accept(["alpha", "beta"])
        root = self.current_root()
        self.observe_and_accept(
            ["alpha", "beta"], quarantined=["beta"], suffix="-v2"
        )
        document = self.delta_since(root)
        payload = json.dumps(document, sort_keys=True)
        self.assertNotIn("quarantine", payload)
        # beta is held, so it keeps its previous accepted state untouched.
        self.assertNotIn(program_key("beta"), self.changed_keys(document))


class DeltaContractTests(DeltaTestCase):
    def test_h_output_is_deterministically_ordered(self):
        self.observe_and_accept(["alpha"])
        root = self.current_root()
        self.observe_and_accept(["gamma", "alpha", "beta", "delta"])
        document = self.delta_since(root)
        self.assertEqual(
            self.added_keys(document), sorted(self.added_keys(document))
        )
        self.assertEqual(
            json.dumps(document, sort_keys=True),
            json.dumps(self.delta_since(root), sort_keys=True),
        )
        self.assertEqual(document["delta_schema_version"], 1)

    def test_i_two_different_sources_are_refused(self):
        self.observe_and_accept(["alpha"])
        view = accept.read_accepted_view(self.store, self.current_root()["view"])
        foreign = dict(view)
        foreign["source_key"] = "f" * 64
        with self.assertRaises(delta.ObservationDeltaError):
            delta.build_delta(view, foreign)
        with self.assertRaises(delta.ObservationDeltaError):
            delta.delta_for_source(
                self.root,
                source_key="f" * 64,
                from_root_id=self.current_root()["accepted_root_id"],
            )

    def test_j_a_missing_accepted_view_fails_closed(self):
        self.observe_and_accept(["alpha"])
        root = self.current_root()
        self.observe_and_accept(["alpha", "beta"])
        digest = root["view"]["semantic_sha256"]
        (
            self.root / "v1" / "objects" / accept.ACCEPTED_VIEW_KIND
            / "sha256" / digest[:2] / f"{digest}.json"
        ).unlink()
        with self.assertRaises(delta.ObservationDeltaError):
            self.delta_since(root)

    def test_an_unknown_recorded_root_is_refused(self):
        self.observe_and_accept(["alpha"])
        with self.assertRaises(delta.ObservationDeltaError):
            delta.delta_for_source(
                self.root, source_key=self.source_key, from_root_id="a" * 64
            )

    def test_roots_out_of_order_are_refused(self):
        self.observe_and_accept(["alpha"])
        first = self.current_root()
        self.observe_and_accept(["alpha", "beta"])
        second = self.current_root()
        with self.assertRaises(delta.ObservationDeltaError):
            delta.delta_between_roots(self.store, second, first)

    def test_the_delta_never_carries_a_whole_accepted_view(self):
        self.observe_and_accept(["alpha"])
        root = self.current_root()
        self.observe_and_accept(["alpha", "beta"])
        document = self.delta_since(root)
        payload = json.dumps(document, sort_keys=True)
        self.assertNotIn("accepted_view_schema_version", payload)
        self.assertNotIn("provider_provenance", payload)
        self.assertNotIn("source_observations", payload)


class DeferredSourceDeltaTests(unittest.TestCase):
    def test_k_a_deferred_source_has_no_accepted_state_to_compare(self):
        import provider_shadow as shadow

        deferred = [row for row in shadow.load_registry() if not row.enabled]
        self.assertEqual([row.partition for row in deferred], ["hackerone"])
        with tempfile.TemporaryDirectory(prefix="bb-delta-deferred.") as parent:
            root = Path(parent) / "store"
            FilesystemObservationStore(root)
            with self.assertRaises(delta.ObservationDeltaError):
                delta.delta_for_source(
                    root, source_key="0" * 64, from_root_id="0" * 64
                )


if __name__ == "__main__":
    unittest.main()
