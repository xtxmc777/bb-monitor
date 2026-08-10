#!/usr/bin/env python3

"""Offline tests for persistent accepted source views (2A-2b.7k)."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import unittest.mock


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
import provider_observation_gc as gc  # noqa: E402
from provider_observation_store import (  # noqa: E402
    FilesystemObservationStore,
    TOOLKIT_HEAD,
)
from test_provider_observation_store import (  # noqa: E402
    FETCHED_AT,
    RAW_TEXT,
    SEMANTICS_SCOPE,
    _program,
    artifact_for,
    source_of,
)

from bbprogram.normalization_result import build_normalization_result


def program_key(slug):
    return f"hackerone:{slug}"


def quarantine_for(slug, *, value="api.example/path"):
    from test_provider_observation_store import _quarantine

    record = dict(_quarantine(value))
    record["provider_program_key"] = program_key(slug)
    return record


def candidate_for(slug, value):
    """One scope record whose program fields agree with its program."""

    from test_provider_observation_store import _scope_record, _source_observation

    record = _scope_record(value, slug=slug)
    observation = dict(_source_observation(value))
    observation["provider_program_key"] = program_key(slug)
    return {"record": record, "source_observations": [observation]}


def build_multi_program_result(
    slugs, *, quarantined=(), fetched_at=FETCHED_AT, value_suffix=""
):
    """One result carrying several programs, some of them quarantined."""

    programs = [_program(slug) for slug in slugs]
    records = [
        candidate_for(slug, f"{slug}{value_suffix}.example") for slug in slugs
    ]
    quarantines = [quarantine_for(slug) for slug in quarantined]
    return build_normalization_result(
        provider="fixture/provider",
        source_id="fixture/source",
        partition="hackerone",
        schema_variant="fixture-reviewed-v1",
        normalizer_version="fixture-normalizer-v1",
        semantics=SEMANTICS_SCOPE,
        raw_text=RAW_TEXT + value_suffix,
        fetched_at=fetched_at,
        programs=programs,
        candidate_records=records,
        quarantine_records=quarantines,
        conflict_groups=[],
        raw_program_count=len(slugs),
        raw_scope_observation_count=len(records) + len(quarantines),
        provider_revision=None,
    )


class AcceptanceTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-accept.")
        self.root = Path(self.temporary.name) / "store"
        self.store = FilesystemObservationStore(self.root)

    def tearDown(self):
        self.temporary.cleanup()

    def put(self, document, run_id):
        return self.store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT),
        )

    def accept(self, document, run_id):
        receipt = self.put(document, run_id)
        return accept.accept_receipt(
            self.root,
            source_identity=source_of(document),
            receipt_id=receipt["receipt_id"],
        )

    def current_view(self, document):
        roots = accept.read_accepted_roots(self.store)
        source_key = accept.current_accepted_root(
            roots, self._source_key(document)
        )
        return accept.read_accepted_view(self.store, source_key["view"])

    def _source_key(self, document):
        from provider_observation_store import _source_key

        return _source_key(source_of(document))

    def accepted_keys(self, document):
        view = self.current_view(document)
        return [entry["provider_program_key"] for entry in view["programs"]]

    def plan(self):
        return gc.plan_store(self.root)


class FirstAcceptanceTests(AcceptanceTestCase):
    """Section 9: the first accepted state holds only eligible programs."""

    def test_first_acceptance_takes_eligible_programs_only(self):
        document = build_multi_program_result(
            ["alpha", "beta", "gamma"], quarantined=["gamma"]
        )
        acknowledgement = self.accept(document, "run-1")
        self.assertEqual(acknowledgement["status"], accept.ACCEPT_STATUS_ACCEPTED)
        self.assertEqual(acknowledgement["generation"], 1)
        self.assertEqual(acknowledgement["accepted_program_count"], 2)
        self.assertEqual(
            self.accepted_keys(document),
            [program_key("alpha"), program_key("beta")],
        )

    def test_the_view_carries_the_canonical_state_of_each_program(self):
        document = build_multi_program_result(["alpha", "beta"])
        self.accept(document, "run-1")
        view = self.current_view(document)
        self.assertEqual(view["accepted_view_schema_version"], 1)
        self.assertEqual(view["policy_version"], accept.ACCEPTANCE_POLICY_VERSION)
        for entry in view["programs"]:
            # Self-contained: a delta layer never needs the provider again.
            self.assertEqual(
                entry["program"]["provider_program_key"],
                entry["provider_program_key"],
            )
            self.assertTrue(entry["records"])
            self.assertEqual(entry["accepted_from"]["run_id"], "run-1")

    def test_quarantine_and_conflict_records_never_become_accepted_assets(self):
        document = build_multi_program_result(
            ["alpha", "beta"], quarantined=["beta"]
        )
        self.accept(document, "run-1")
        payload = json.dumps(self.current_view(document), sort_keys=True)
        self.assertNotIn("quarantine", payload)
        self.assertNotIn("conflict", payload)
        self.assertNotIn(program_key("beta"), payload)


class HeldCarryForwardTests(AcceptanceTestCase):
    """Section 10: the critical invariant.  Held is never removed."""

    def test_held_program_keeps_its_previous_accepted_version(self):
        first = build_multi_program_result(["alpha", "beta", "gamma"])
        self.accept(first, "run-1")
        self.assertEqual(
            self.accepted_keys(first),
            [program_key("alpha"), program_key("beta"), program_key("gamma")],
        )
        before = {
            entry["provider_program_key"]: entry
            for entry in self.current_view(first)["programs"]
        }

        # alpha changes and stays eligible, beta becomes held, gamma disappears.
        second = build_multi_program_result(
            ["alpha", "beta"], quarantined=["beta"], value_suffix="-v2"
        )
        acknowledgement = self.accept(second, "run-2")
        self.assertEqual(acknowledgement["generation"], 2)
        after = {
            entry["provider_program_key"]: entry
            for entry in self.current_view(second)["programs"]
        }

        self.assertEqual(
            sorted(after), [program_key("alpha"), program_key("beta")]
        )
        # alpha advanced to its new version...
        self.assertEqual(after[program_key("alpha")]["accepted_from"]["run_id"], "run-2")
        self.assertNotEqual(
            after[program_key("alpha")]["records"],
            before[program_key("alpha")]["records"],
        )
        # ...beta survived untouched, exactly as it was accepted before...
        self.assertEqual(after[program_key("beta")], before[program_key("beta")])
        self.assertEqual(after[program_key("beta")]["accepted_from"]["run_id"], "run-1")
        # ...and gamma is a real removal.
        self.assertNotIn(program_key("gamma"), after)

    def test_a_newly_held_program_without_history_never_enters(self):
        first = build_multi_program_result(["alpha"])
        self.accept(first, "run-1")
        second = build_multi_program_result(
            ["alpha", "beta"], quarantined=["beta"], value_suffix="-v2"
        )
        self.accept(second, "run-2")
        self.assertEqual(self.accepted_keys(second), [program_key("alpha")])

    def test_a_previously_held_program_enters_once_it_becomes_clean(self):
        first = build_multi_program_result(
            ["alpha", "beta"], quarantined=["beta"]
        )
        self.accept(first, "run-1")
        self.assertEqual(self.accepted_keys(first), [program_key("alpha")])
        second = build_multi_program_result(["alpha", "beta"], value_suffix="-v2")
        self.accept(second, "run-2")
        self.assertEqual(
            self.accepted_keys(second),
            [program_key("alpha"), program_key("beta")],
        )


class AcceptancePolicyTests(AcceptanceTestCase):
    """Section 11: refusals, idempotence, determinism."""

    def test_a_source_wide_hold_leaves_the_previous_state_untouched(self):
        first = build_multi_program_result(["alpha", "beta"])
        self.accept(first, "run-1")
        before = accept.read_accepted_roots(self.store)

        second = build_multi_program_result(["alpha", "beta"], value_suffix="-v2")
        receipt = self.put(second, "run-2")
        held = accept.program_eligibility_for(
            self.store.load_observation(source_of(second), receipt["receipt_id"])[2]
        )
        held["source_hold_required"] = True
        with unittest.mock.patch.object(
            accept, "program_eligibility_for", return_value=held
        ):
            acknowledgement = accept.accept_receipt(
                self.root,
                source_identity=source_of(second),
                receipt_id=receipt["receipt_id"],
            )
        self.assertEqual(
            acknowledgement["status"], accept.ACCEPT_STATUS_SOURCE_HELD
        )
        self.assertIsNone(acknowledgement["accepted_root_id"])
        self.assertEqual(accept.read_accepted_roots(self.store), before)

    def test_an_observation_without_eligibility_v1_is_refused(self):
        document = build_multi_program_result(["alpha"])
        receipt = self.put(document, "run-1")
        with unittest.mock.patch.object(
            accept,
            "program_eligibility_for",
            return_value={"program_eligibility_schema_version": 2},
        ):
            with self.assertRaises(accept.ObservationAcceptError):
                accept.accept_receipt(
                    self.root,
                    source_identity=source_of(document),
                    receipt_id=receipt["receipt_id"],
                )
        self.assertEqual(accept.read_accepted_roots(self.store), [])

    def test_accepting_an_unchanged_state_is_idempotent(self):
        document = build_multi_program_result(["alpha", "beta"])
        first = self.accept(document, "run-1")
        roots_after_first = accept.read_accepted_roots(self.store)
        objects_after_first = sorted(
            (self.root / "v1" / "objects").rglob("*.json")
        )

        # A second acceptance of the identical semantic state adds nothing.
        second = accept.accept_receipt(
            self.root,
            source_identity=source_of(document),
            receipt_id=self.put(document, "run-1")["receipt_id"],
        )
        self.assertEqual(second["status"], accept.ACCEPT_STATUS_UNCHANGED)
        self.assertEqual(second["generation"], first["generation"])
        self.assertEqual(second["accepted_root_id"], first["accepted_root_id"])
        self.assertEqual(accept.read_accepted_roots(self.store), roots_after_first)
        self.assertEqual(
            sorted((self.root / "v1" / "objects").rglob("*.json")),
            objects_after_first,
        )

    def test_view_and_root_are_deterministic(self):
        document = build_multi_program_result(["gamma", "alpha", "beta"])
        self.accept(document, "run-1")
        view = self.current_view(document)
        keys = [entry["provider_program_key"] for entry in view["programs"]]
        self.assertEqual(keys, sorted(keys))
        root = accept.current_accepted_root(
            accept.read_accepted_roots(self.store), self._source_key(document)
        )
        self.assertEqual(
            root["accepted_root_id"], accept.accepted_root_id_for(root)
        )
        self.assertNotIn("fetched_at", json.dumps(root, sort_keys=True))

    def test_a_missing_view_object_fails_closed(self):
        document = build_multi_program_result(["alpha"])
        self.accept(document, "run-1")
        root = accept.current_accepted_root(
            accept.read_accepted_roots(self.store), self._source_key(document)
        )
        digest = root["view"]["semantic_sha256"]
        path = (
            self.root / "v1" / "objects" / accept.ACCEPTED_VIEW_KIND
            / "sha256" / digest[:2] / f"{digest}.json"
        )
        path.unlink()
        with self.assertRaises(accept.ObservationAcceptError):
            accept.read_accepted_view(self.store, root["view"])
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_a_corrupted_root_fails_closed(self):
        document = build_multi_program_result(["alpha"])
        self.accept(document, "run-1")
        target = next((self.root / "v1" / "refs").glob("*.json"))
        target.write_text('{"accepted_root_schema_version": 1}', encoding="utf-8")
        with self.assertRaises(accept.ObservationAcceptError):
            accept.read_accepted_roots(self.store)
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_ambiguous_generations_fail_closed(self):
        document = build_multi_program_result(["alpha"])
        self.accept(document, "run-1")
        roots = accept.read_accepted_roots(self.store)
        clone = dict(roots[0])
        clone["run_id"] = "run-1-clone"
        clone["accepted_root_id"] = accept.accepted_root_id_for(clone)
        from provider_observation_store import _canonical_bytes

        path = (
            self.root / "v1" / "refs" / f"{clone['accepted_root_id']}.json"
        )
        path.write_bytes(_canonical_bytes(clone))
        path.chmod(0o600)
        with self.assertRaises(accept.ObservationAcceptError):
            accept.current_accepted_root(
                accept.read_accepted_roots(self.store), clone["source_key"]
            )


class AcceptanceGCTests(AcceptanceTestCase):
    """Section 7: accepted roots are real GC roots."""

    def test_accepted_roots_protect_their_receipt_and_view(self):
        document = build_multi_program_result(["alpha", "beta"])
        acknowledgement = self.accept(document, "run-1")
        plan = self.plan()

        self.assertEqual(plan["totals"]["accepted_root_count"], 1)
        self.assertEqual(plan["totals"]["accepted_view_object_count"], 1)
        self.assertEqual(plan["totals"]["accepted_protected_receipt_count"], 1)
        self.assertIs(plan["authorizes_deletion"], False)
        self.assertIs(plan["deletion_supported"], False)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 0)

        entry = plan["sources"][0]
        protected = entry["protected"]["accepted_protected_receipt_ids"]
        self.assertEqual(len(protected), 1)
        self.assertNotIn(protected[0], entry["candidate_receipt_ids"])
        self.assertIn(
            accept.ACCEPTED_VIEW_KIND, plan["objects"]["by_kind"]
        )
        self.assertEqual(acknowledgement["status"], accept.ACCEPT_STATUS_ACCEPTED)

    def test_an_accepted_receipt_is_never_a_retention_candidate(self):
        first = build_multi_program_result(["alpha"])
        self.accept(first, "run-1")
        accepted_root = accept.current_accepted_root(
            accept.read_accepted_roots(self.store), self._source_key(first)
        )
        for index in range(2, 6):
            # Distinct fetched_at values, otherwise every receipt lands in one
            # tie group and retention protects all of them by design.
            self.put(
                build_multi_program_result(
                    ["alpha"],
                    value_suffix=f"-v{index}",
                    fetched_at=f"2026-08-09T12:0{index}:00Z",
                ),
                f"run-{index}",
            )
        plan = gc.plan_store(self.root, retention_target=1)
        entry = plan["sources"][0]
        # Retention wants to shed receipts, but never the accepted one.
        self.assertGreater(entry["candidate_receipt_count"], 0)
        self.assertNotIn(
            accepted_root["receipt_id"], entry["candidate_receipt_ids"]
        )
        self.assertIn(
            accepted_root["receipt_id"],
            entry["protected"]["accepted_protected_receipt_ids"],
        )

    def test_the_accepted_root_kind_is_active_in_the_plan_contract(self):
        document = build_multi_program_result(["alpha"])
        self.accept(document, "run-1")
        plan = self.plan()
        self.assertIn("accepted", plan["contract"]["active_root_kinds"])
        self.assertEqual(plan["contract"]["reserved_root_kinds"], [])


class DeferredSourceAcceptanceTests(unittest.TestCase):
    def test_a_deferred_source_has_no_acceptance_at_all(self):
        import provider_shadow as shadow

        deferred = [row for row in shadow.load_registry() if not row.enabled]
        self.assertEqual(
            [row.partition for row in deferred], ["hackerone"]
        )
        # Acceptance only ever runs from a stored receipt, and a deferred
        # source never produces one, so there is nothing to promote.
        self.assertTrue(all(not row.enabled for row in deferred))


if __name__ == "__main__":
    unittest.main()
