#!/usr/bin/env python3

"""Proofs for live HackenProof discovery and provider-proven retention.

Two questions run through all of it.  Can the sweep's input set change when the
world changes -- and can it silently shrink when something breaks?
"""

import copy
import json
import os
import pathlib
import shutil
import stat
import tempfile
import unittest

import provider_hackenproof_discovery as disc
import provider_hackenproof_shadow as shadow

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "hackenproof"
PRODUCTION_VIEW = FIXTURES / "accepted-catalog.json"


def program_row(url):
    return {"program": {"program_url": url}}


def view_of(*urls, source=None):
    return {
        "accepted_view_schema_version": 1,
        "policy_version": 1,
        "program_count": len(urls),
        "programs": [program_row(url) for url in urls],
        "source": source if source is not None else dict(disc.DISCOVERY_SOURCE),
        "source_key": "f" * 64,
    }


class LiveCatalogue(unittest.TestCase):
    """Rows come from the accepted view, and only from there."""

    def test_two_segment_rows_resolve_and_one_segment_rows_do_not(self):
        view = view_of(
            "https://hackenproof.com/coin98/coin98",
            "https://hackenproof.com/1inch/1inch-smart-contract",
            "https://hackenproof.com/aurora",
            "https://bugcrowd.com/something/else",
        )
        discovery = disc.build_discovery(view, [])
        self.assertEqual(discovery["public_rows"], 3)
        self.assertEqual(discovery["exact"], ["1inch-smart-contract", "coin98"])
        self.assertEqual(discovery["public_unresolved"], 1)
        self.assertEqual(discovery["unresolved"], 1)
        self.assertEqual(discovery["inputs"], ["1inch-smart-contract", "coin98"])

    def test_a_new_public_programme_enters_the_next_discovery_set(self):
        before = disc.build_discovery(
            view_of("https://hackenproof.com/coin98/coin98"), []
        )
        after = disc.build_discovery(
            view_of(
                "https://hackenproof.com/coin98/coin98",
                "https://hackenproof.com/newco/newco-web",
            ),
            [],
        )
        self.assertNotIn("newco-web", before["inputs"])
        self.assertEqual(after["inputs"], ["coin98", "newco-web"])

    def test_a_one_segment_row_is_never_guessed_into_an_input(self):
        discovery = disc.build_discovery(
            view_of("https://hackenproof.com/myetherwallet"), []
        )
        self.assertEqual(discovery["inputs"], [])
        self.assertEqual(discovery["public_unresolved"], 1)
        self.assertEqual(discovery["unresolved"], 1)

    def test_a_malformed_programme_url_is_a_contract_break(self):
        for bad in (17, "", "x" * 5000):
            view = view_of("https://hackenproof.com/coin98/coin98")
            view["programs"].append({"program": {"program_url": bad}})
            with self.assertRaises(disc.HackenProofDiscoveryError, msg=repr(bad)):
                disc.build_discovery(view, [])
        view = view_of("https://hackenproof.com/coin98/coin98")
        view["programs"].append({"program": "not an object"})
        with self.assertRaises(disc.HackenProofDiscoveryError):
            disc.build_discovery(view, [])

    def test_a_row_without_a_programme_url_is_skipped_not_refused(self):
        view = view_of("https://hackenproof.com/coin98/coin98")
        view["programs"].append({"program": {"program_url": None}})
        self.assertEqual(disc.build_discovery(view, [])["exact"], ["coin98"])


class Retention(unittest.TestCase):
    """What the provider proved outlives the catalogue row that introduced it."""

    def test_a_proven_slug_survives_its_public_row_disappearing(self):
        discovery = disc.build_discovery(
            view_of("https://hackenproof.com/coin98/coin98"), ["myetherwallet"]
        )
        self.assertEqual(discovery["inputs"], ["coin98", "myetherwallet"])
        self.assertEqual(discovery["provider_proven"], ["myetherwallet"])
        # Its public row is gone entirely, so it is not an unresolved row either.
        self.assertEqual(discovery["public_unresolved"], 0)
        self.assertEqual(discovery["unresolved"], 0)

    def test_a_proven_slug_covers_its_own_one_segment_row(self):
        discovery = disc.build_discovery(
            view_of(
                "https://hackenproof.com/coin98/coin98",
                "https://hackenproof.com/myetherwallet",
                "https://hackenproof.com/aurora",
            ),
            ["myetherwallet"],
        )
        self.assertEqual(discovery["public_unresolved"], 2)
        # Two one-segment rows, one of them already covered by a retained key.
        self.assertEqual(discovery["unresolved"], 1)
        self.assertEqual(discovery["inputs"], ["coin98", "myetherwallet"])

    def test_an_unproven_slug_disappearing_is_simply_gone(self):
        discovery = disc.build_discovery(
            view_of("https://hackenproof.com/coin98/coin98"), []
        )
        self.assertNotIn("okcoin", discovery["inputs"])
        self.assertEqual(discovery["provider_proven"], [])

    def test_a_slug_that_is_both_public_and_proven_is_not_double_counted(self):
        discovery = disc.build_discovery(
            view_of("https://hackenproof.com/coin98/coin98"), ["coin98"]
        )
        self.assertEqual(discovery["inputs"], ["coin98"])
        self.assertEqual(discovery["provider_proven"], [])


def summarize(slug, outcome, *, program=None, failure_reason=None,
              hold_reason=None):
    return shadow._summarize(
        slug, outcome, program=program, failure_reason=failure_reason,
        hold_reason=hold_reason,
    )


def sweep_with(*summaries):
    keys = sorted(row["provider_program_key"] for row in summaries)
    return shadow.build_sweep(
        {"exact": keys, "inputs": keys, "provider_proven": [], "unresolved": 0},
        list(summaries),
    )


def readable(slug, records=()):
    return {
        "end_date": None,
        "lifecycle_state": "published",
        "program_schema_version": 1,
        "provider": "hackenproof",
        "provider_program_key": slug,
        "published_date": None,
        "raw_document_sha256": "0" * 64,
        "raw_scopes": [],
        "records": list(records),
        "rejected_target_counts": {},
        "semantic_sha256": "1" * 64,
        "source": "hackenproof-account",
        "start_date": None,
        "status_downtime": None,
        "status_name": "Active",
        "title": slug,
        "unending_program": True,
    }


class Promotion(unittest.TestCase):
    """Only a readable document that names itself proves a slug."""

    def test_a_successful_matching_response_promotes(self):
        sweep = sweep_with(
            summarize("coin98", shadow.OUTCOME_CANDIDATE, program=readable("coin98"))
        )
        self.assertEqual(disc.promoted_by(sweep), ["coin98"])

    def test_failures_never_promote(self):
        sweep = sweep_with(
            summarize("okcoin", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="tool_error"),
            summarize("difx", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="malformed_document"),
            summarize("plisio", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="program_mismatch"),
            summarize("iotex", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="http_status_error"),
            summarize("metis", shadow.OUTCOME_HELD,
                      hold_reason="scope_out_of_scope_missing"),
        )
        self.assertEqual(disc.promoted_by(sweep), [])

    def test_a_programme_that_names_a_different_slug_promotes_neither(self):
        # read_one already refuses this, so it cannot reach a CANDIDATE; the
        # guard is repeated here because promotion must not depend on that.
        row = summarize("coin98", shadow.OUTCOME_CANDIDATE,
                        program=readable("myetherwallet"))
        row["provider_program_key"] = "coin98"
        sweep = shadow.build_sweep(
            {"exact": ["coin98"], "inputs": ["coin98"],
             "provider_proven": [], "unresolved": 0},
            [row],
        )
        self.assertEqual(disc.promoted_by(sweep), [])


class ProvenState(unittest.TestCase):
    """Durable, sorted, atomic, and never quietly emptied."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="hp-proven-", dir=os.path.expanduser("~"))
        os.chmod(self.root, 0o700)
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_the_seed_is_present_before_anything_is_written(self):
        self.assertIsNone(disc.read_proven(self.root))
        self.assertEqual(disc.proven_slugs(self.root), ["myetherwallet"])
        self.assertEqual(disc.PROVEN_SEED, ("myetherwallet",))

    def test_writes_union_and_stay_sorted_and_unique(self):
        disc.write_proven(self.root, ["coin98", "coin98"])
        disc.write_proven(self.root, ["allbridge"])
        self.assertEqual(
            disc.read_proven(self.root)["slugs"], ["allbridge", "coin98"]
        )
        self.assertEqual(
            disc.proven_slugs(self.root), ["allbridge", "coin98", "myetherwallet"]
        )

    def test_an_identical_replay_writes_identical_bytes(self):
        disc.write_proven(self.root, ["coin98"])
        before = disc.proven_path(self.root).read_bytes()
        disc.write_proven(self.root, ["coin98"])
        self.assertEqual(disc.proven_path(self.root).read_bytes(), before)

    def test_state_is_owner_only(self):
        disc.write_proven(self.root, ["coin98"])
        path = disc.proven_path(self.root)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(path.parent).st_mode), 0o700)

    def test_corrupt_state_fails_closed(self):
        disc.write_proven(self.root, ["coin98"])
        path = disc.proven_path(self.root)
        good = json.loads(path.read_text())
        for corruption in (
            b"not json",
            b"[]",
            json.dumps({"proven_kind": disc.PROVEN_KIND}).encode(),
            json.dumps({**good, "slugs": ["Coin98"]}).encode(),
            json.dumps({**good, "slugs": ["b", "a"]}).encode(),
            json.dumps({**good, "provider_proven_schema_version": 2}).encode(),
        ):
            path.write_bytes(corruption)
            with self.assertRaises(disc.HackenProofDiscoveryError):
                disc.read_proven(self.root)
            with self.assertRaises(disc.HackenProofDiscoveryError):
                disc.proven_slugs(self.root)

    def test_an_invalid_slug_is_never_recorded(self):
        for bad in ("Coin98", "", None, "../x", "a" * 200):
            with self.assertRaises(disc.HackenProofDiscoveryError):
                disc.write_proven(self.root, [bad])
        self.assertIsNone(disc.read_proven(self.root))

    def test_recording_a_sweep_is_idempotent(self):
        sweep = sweep_with(
            summarize("coin98", shadow.OUTCOME_CANDIDATE, program=readable("coin98")),
            summarize("okcoin", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="tool_error"),
        )
        disc.record_from_sweep(self.root, sweep)
        before = disc.proven_path(self.root).read_bytes()
        disc.record_from_sweep(self.root, copy.deepcopy(sweep))
        self.assertEqual(disc.proven_path(self.root).read_bytes(), before)
        self.assertEqual(disc.read_proven(self.root)["slugs"], ["coin98"])

    def test_a_relative_root_is_refused(self):
        with self.assertRaises(disc.HackenProofDiscoveryError):
            disc.write_proven("relative/path", ["coin98"])


class DiscoveryFailure(unittest.TestCase):
    """A broken discovery source stops the sweep; it never looks empty."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="hp-disc-", dir=os.path.expanduser("~"))
        os.chmod(self.root, 0o700)
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_a_store_that_cannot_be_opened_fails_closed(self):
        with self.assertRaises(disc.HackenProofDiscoveryError):
            disc.discover(os.path.join(self.root, "absent"))

    ROOT = {"view": {"object_kind": "accepted_source_view_v1",
                     "object_payload_sha256": "e" * 64,
                     "semantic_sha256": "e" * 64}}

    def _modules(self, *, root="default", view=None, raises=None):
        """A stand-in for the store and accept modules, exercising the reader."""

        test = self
        if root == "default":
            root = self.ROOT

        class Store:
            @staticmethod
            def FilesystemObservationStore(_root):
                return object()

            @staticmethod
            def _source_key(_identity):
                return "d" * 64

        class Accept:
            @staticmethod
            def read_accepted_roots(_store):
                if raises == "roots":
                    raise RuntimeError("unreadable")
                return []

            @staticmethod
            def current_accepted_root(_roots, _key):
                return root

            @staticmethod
            def read_accepted_view(_store, _reference):
                if raises == "view":
                    raise RuntimeError("unreadable")
                test.assertIsNotNone(view)
                return view

        return Store, Accept

    def test_a_missing_accepted_root_fails_closed(self):
        with self.assertRaises(disc.HackenProofDiscoveryError) as caught:
            disc.read_accepted_catalog(
                self.root, modules=self._modules(root=None)
            )
        self.assertIn("no accepted root", str(caught.exception))

    def test_unreadable_roots_or_view_fail_closed(self):
        for stage in ("roots", "view"):
            with self.assertRaises(disc.HackenProofDiscoveryError):
                disc.read_accepted_catalog(
                    self.root, modules=self._modules(raises=stage)
                )

    def test_a_view_of_another_source_is_refused(self):
        other = dict(disc.DISCOVERY_SOURCE)
        other["provider"] = "arkadiyt/bounty-targets-data"
        with self.assertRaises(disc.HackenProofDiscoveryError) as caught:
            disc.read_accepted_catalog(
                self.root,
                modules=self._modules(
                    view=view_of(
                        "https://hackenproof.com/coin98/coin98", source=other
                    )
                ),
            )
        self.assertIn("another source", str(caught.exception))

    def test_a_view_without_a_programs_list_is_refused(self):
        broken = view_of("https://hackenproof.com/coin98/coin98")
        broken["programs"] = {}
        with self.assertRaises(disc.HackenProofDiscoveryError):
            disc.read_accepted_catalog(
                self.root, modules=self._modules(view=broken)
            )

    def test_a_valid_view_of_the_right_source_is_returned(self):
        good = view_of("https://hackenproof.com/coin98/coin98")
        returned = disc.read_accepted_catalog(
            self.root, modules=self._modules(view=good)
        )
        self.assertEqual(returned, good)

    def test_the_sweep_cli_refuses_to_start_without_a_discovery_source(self):
        self.assertEqual(shadow.main([]), 3)
        self.assertEqual(
            shadow.main(["--store-root", os.path.join(self.root, "absent"),
                         "--discovery-only"]),
            3,
        )

    def test_there_is_no_snapshot_fallback_in_the_production_path(self):
        source = pathlib.Path(disc.__file__).read_text(encoding="utf-8")
        for marker in ("current.json", "state/programs", "load_rows"):
            self.assertNotIn(marker, source, marker)

    def test_no_secret_or_provider_prose_can_reach_the_state(self):
        disc.write_proven(self.root, ["coin98"])
        text = disc.proven_path(self.root).read_text(encoding="utf-8")
        self.assertEqual(set(json.loads(text)), set(disc.PROVEN_FIELDS))
        for marker in ("x-api-key", "mcp-session", "authorization", "bearer",
                       "404", "error"):
            self.assertNotIn(marker, text.lower(), marker)


class ProductionCopy(unittest.TestCase):
    """The real accepted ProjectDiscovery view, read offline."""

    @classmethod
    def setUpClass(cls):
        cls.view = json.loads(PRODUCTION_VIEW.read_text(encoding="utf-8"))

    def test_the_live_catalogue_yields_the_measured_discovery_set(self):
        discovery = disc.build_discovery(self.view, disc.PROVEN_SEED)
        self.assertEqual(discovery["public_rows"], 95)
        self.assertEqual(len(discovery["exact"]), 77)
        self.assertEqual(discovery["public_unresolved"], 18)
        self.assertEqual(discovery["provider_proven"], ["myetherwallet"])
        self.assertEqual(len(discovery["inputs"]), 78)
        self.assertEqual(discovery["unresolved"], 17)

    def test_the_view_really_is_the_projectdiscovery_source(self):
        self.assertEqual(self.view["source"], disc.DISCOVERY_SOURCE)
        self.assertEqual(self.view["program_count"], 95)

    def test_without_the_seed_the_one_segment_rows_stay_out(self):
        discovery = disc.build_discovery(self.view, [])
        self.assertEqual(len(discovery["inputs"]), 77)
        self.assertEqual(discovery["unresolved"], 18)


if __name__ == "__main__":
    unittest.main()
