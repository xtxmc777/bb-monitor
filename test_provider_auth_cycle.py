#!/usr/bin/env python3

"""Offline tests for the manual authenticated rotation cycle (AUTH-1B slice 4).

Nothing here reaches the network. The catalog snapshot and the collector's
per-program boundary are replaced with counting stubs, so every test can
assert not only what the cycle did but how many requests it caused — which
is the point of most of them, because the central invariant is that a cycle
resuming an unfinished sweep must fetch nothing at all.

The cases worth having are the ones where a plausible runner goes wrong
quietly: refreshing the catalog mid-sweep, healing a missing frozen catalog
by fetching a replacement, recording attempts after an internal error, or
losing a batch because one program failed.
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

import provider_auth_cycle as cycle  # noqa: E402


ALIAS = "pilot"
EPOCH_ONE = "2026-08-12T09:00:00.000Z"
EPOCH_TWO = "2026-08-13T09:00:00.000Z"


def catalog_document(slugs, *, observed_at=EPOCH_ONE, non_native=0):
    """A catalog artifact of the shape Slice 2 writes."""

    return {
        "account_alias": ALIAS,
        "catalog_schema_version": 1,
        "limit": 24,
        "native_program_count": len(slugs),
        "non_native_count": non_native,
        "non_native_entries": [
            {"briefUrl": f"https://partner.invalid/e/x-{index}"}
            for index in range(non_native)
        ],
        "observed_at": observed_at,
        "page_count": 1,
        "programs": [{"slug": slug} for slug in slugs],
        "raw_total_count": len(slugs) + non_native,
        "slug_digest": cycle._rotation.slug_digest(slugs),
        "unique_slug_count": len(slugs),
    }


def catalog_summary(document):
    return {
        "catalog_schema_version": 1,
        "category": "bug_bounty",
        "native_program_count": document["native_program_count"],
        "non_native_count": document["non_native_count"],
        "observed_at": document["observed_at"],
        "page_count": document["page_count"],
        "raw_total_count": document["raw_total_count"],
        "slug_digest": document["slug_digest"],
        "status": "COMPLETE",
        "unique_slug_count": document["unique_slug_count"],
    }


class CatalogStub:
    """Stands in for provider_auth_catalog.snapshot, counting every call."""

    def __init__(self, documents):
        self.documents = list(documents)
        self.calls = 0

    def __call__(self, *, account_alias, auth_root, **_kwargs):
        self.calls += 1
        if not self.documents:
            raise AssertionError("catalog fetched more often than expected")
        document = self.documents.pop(0)
        if document is None:
            return (
                {
                    "catalog_schema_version": 1,
                    "http_code": 503,
                    "page": 2,
                    "programs_removed": None,
                    "reason_code": "http_non_2xx",
                    "status": "CATALOG_INCOMPLETE",
                },
                None,
            )
        return catalog_summary(document), document


class CollectorStub:
    """Stands in for collect_entry, recording each program it was given."""

    def __init__(self, outcomes=None, explode_on=None, auth_failure_on=None,
                 reason_codes=None, rejections=None):
        self.outcomes = dict(outcomes or {})
        self.reason_codes = dict(reason_codes or {})
        # slug -> (normalizer_reason, normalizer_subreason)
        self.rejections = dict(rejections or {})
        self.explode_on = explode_on
        # `__first__` means whichever program the batch reaches first.
        self.auth_failure_on = auth_failure_on
        self.seen = []
        self.prepared = 0

    def prepare_store(self, store_root, *, spool, toolkit_root):
        self.prepared += 1
        Path(store_root).mkdir(mode=0o700, parents=True, exist_ok=True)

    def collect_entry(self, entry, **kwargs):
        raw = entry["slug"]
        self.seen.append(raw)
        if self.explode_on is not None and raw == self.explode_on:
            raise RuntimeError(f"boom for https://bugcrowd.com/{raw}")
        if self.auth_failure_on is not None and (
            raw == self.auth_failure_on
            or (self.auth_failure_on == "__first__" and len(self.seen) == 1)
        ):
            return {
                "accepted_state": "UNCHANGED",
                "account_alias": entry["account_alias"],
                "reason_code": "auth_required",
                "receipt": "NONE",
                "slug": raw,
                "source_id": f"bugcrowd:auth-scope:{ALIAS}:{raw.lower()}",
                "status": "SOURCE_FAILED",
            }
        status = self.outcomes.get(raw, "OBSERVED")
        rejection = self.rejections.get(raw) or (None, None)
        return {
            "accepted_state": "NOT_EVALUATED",
            "account_alias": entry["account_alias"],
            "normalizer_reason_code": rejection[0],
            "normalizer_subreason_code": rejection[1],
            "reason_code": self.reason_codes.get(raw) or (
                None if status == "OBSERVED" else "transport_error"),
            "receipt": "WRITTEN" if status == "OBSERVED" else "NONE",
            "slug": raw,
            "source_id": f"bugcrowd:auth-scope:{ALIAS}:{raw.lower()}",
            "status": status,
        }


class CycleTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.directory.chmod(0o700)
        self.shadow = self.directory / "shadow"
        self.config = self.directory / "cycle.json"
        self.write_config(
            {"schema_version": 2,
             "accounts": [{"account_alias": ALIAS, "enabled": True}]}
        )
        self._saved = (cycle._catalog.snapshot,
                       cycle._collector.collect_entry,
                       cycle._collector.prepare_store,
                       cycle._collector.probe_entry_auth)
        # Every cycle now proves the session before it spends anything, so a
        # passing oracle is the neutral default; AuthGuardTests installs its
        # own to exercise the interesting verdicts.
        cycle._collector.probe_entry_auth = (
            lambda entry, **_k: cycle._collector.AUTH_OK
        )

    def tearDown(self):
        (cycle._catalog.snapshot,
         cycle._collector.collect_entry,
         cycle._collector.prepare_store,
         cycle._collector.probe_entry_auth) = self._saved
        for path in sorted(self.directory.rglob("*"), reverse=True):
            if path.is_dir() and not path.is_symlink():
                path.rmdir()
            else:
                path.unlink()
        self.directory.rmdir()

    def write_config(self, document):
        self.config.write_text(json.dumps(document))
        self.config.chmod(0o600)

    def install(self, catalog_stub, collector_stub):
        cycle._catalog.snapshot = catalog_stub
        cycle._collector.collect_entry = collector_stub.collect_entry
        cycle._collector.prepare_store = collector_stub.prepare_store
        return catalog_stub, collector_stub

    def run_cycle(self, *, batch_size=2, account=ALIAS, observed_at=None,
                  completed_at=None):
        return cycle.run_cycle(
            config_path=self.config,
            account_alias=account,
            shadow_root=self.shadow,
            batch_size=batch_size,
            toolkit_root=self.directory / "toolkit",
            auth_root=self.directory / "auth",
            observed_at=observed_at or "2026-08-12T10:00:00.000Z",
            # These tests drive a synthetic clock. Defaulting completion to
            # the cycle's own instant keeps every existing case deterministic;
            # the cases that care about ordering pass an explicit value.
            completed_at=completed_at
            or observed_at
            or "2026-08-12T10:00:00.000Z",
        )

    def paths(self):
        return cycle.account_paths(self.shadow, ALIAS)

    def rotation_state(self):
        return cycle._rotation.load_private_state(self.paths()["rotation"])


    def sequenced_probe(self, verdicts):
        """An oracle returning each verdict in turn, recording every call."""

        seen = []
        original = cycle._collector.probe_entry_auth

        def stub(entry, **_kwargs):
            verdict = verdicts[len(seen)] if len(seen) < len(verdicts) else verdicts[-1]
            seen.append(verdict)
            return verdict

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )
        return seen

class ConfigTests(CycleTestCase):
    def test_a_valid_v2_config_names_one_enabled_account(self):
        self.assertEqual(cycle.load_config(self.config), {ALIAS: True})

    def test_a_v1_watch_config_is_rejected(self):
        self.write_config(
            {
                "schema_version": 1,
                "watch": [
                    {
                        "account_alias": ALIAS,
                        "slug": "example-program",
                        "uuid": "00000000-0000-4000-8000-000000000001",
                        "enabled": True,
                    }
                ],
            }
        )

        with self.assertRaises(cycle.CycleError):
            cycle.load_config(self.config)

    def test_a_duplicate_account_alias_is_rejected(self):
        self.write_config(
            {
                "schema_version": 2,
                "accounts": [
                    {"account_alias": ALIAS, "enabled": True},
                    {"account_alias": ALIAS, "enabled": False},
                ],
            }
        )

        with self.assertRaises(cycle.CycleError):
            cycle.load_config(self.config)

    def test_wrong_schema_and_legacy_leftovers_are_rejected(self):
        for document in (
            {"schema_version": 3,
             "accounts": [{"account_alias": ALIAS, "enabled": True}]},
            {"schema_version": True,
             "accounts": [{"account_alias": ALIAS, "enabled": True}]},
            # A v2 shell still carrying a v1 field.
            {"schema_version": 2,
             "accounts": [{"account_alias": ALIAS, "enabled": True,
                           "slug": "example-program"}]},
            {"schema_version": 2,
             "accounts": [{"account_alias": ALIAS}]},
            {"schema_version": 2,
             "accounts": [{"account_alias": ALIAS, "enabled": "yes"}]},
            {"schema_version": 2,
             "accounts": [{"account_alias": "Not A Slug", "enabled": True}]},
            {"schema_version": 2, "accounts": []},
            {"schema_version": 2, "accounts": {}},
            {"schema_version": 2,
             "accounts": [{"account_alias": ALIAS, "enabled": True}],
             "watch": []},
        ):
            self.write_config(document)
            with self.assertRaises(cycle.CycleError):
                cycle.load_config(self.config)

    def test_a_group_readable_config_is_rejected(self):
        self.config.chmod(0o640)

        with self.assertRaises(cycle.CycleError):
            cycle.load_config(self.config)

    def test_a_disabled_account_is_refused_before_any_request(self):
        self.write_config(
            {"schema_version": 2,
             "accounts": [{"account_alias": ALIAS, "enabled": False}]}
        )
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha"])]), CollectorStub()
        )

        with self.assertRaises(cycle.CycleError):
            self.run_cycle()

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertFalse(self.paths()["rotation"].exists())

    def test_an_unknown_account_is_refused_before_any_request(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha"])]), CollectorStub()
        )

        with self.assertRaises(cycle.CycleError):
            self.run_cycle(account="absent")

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])

    def test_the_shipped_example_config_is_valid_v2(self):
        example = ROOT / "bugcrowd-auth-watch.example.json"
        document = json.loads(example.read_text())

        self.assertEqual(document["schema_version"], 2)
        self.assertEqual(set(document), {"schema_version", "accounts"})
        for row in document["accounts"]:
            self.assertEqual(set(row), {"account_alias", "enabled"})
        # Copying it to a private path must produce a config the loader takes.
        self.write_config(document)
        self.assertEqual(cycle.load_config(self.config), {"bugcrowd-a": True})


class FirstCycleTests(CycleTestCase):
    def test_the_first_cycle_fetches_once_and_persists_before_collecting(self):
        document = catalog_document(["alpha", "bravo", "charlie"],
                                    non_native=2)
        catalog, collector = self.install(
            CatalogStub([document]), CollectorStub()
        )

        # The base state must be on disk before the collector runs, so the
        # stub reads it at the moment of the first attempt.
        seen_state = {}
        original = collector.collect_entry

        def watching(entry, **kwargs):
            if not seen_state:
                seen_state["value"] = self.rotation_state()
            return original(entry, **kwargs)

        cycle._collector.collect_entry = watching

        report = self.run_cycle(batch_size=2)

        self.assertEqual(catalog.calls, 1)
        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertEqual(report["catalog_action"], "FETCHED")
        self.assertEqual(report["catalog_request_count"], 1)
        self.assertEqual(report["raw_total_count"], 5)
        self.assertEqual(report["native_program_count"], 3)
        self.assertEqual(report["non_native_count"], 2)
        self.assertEqual(report["batch_requested"], 2)
        self.assertEqual(report["attempted_count"], 2)
        self.assertEqual(report["observed_count"], 2)
        self.assertEqual(report["source_failed_count"], 0)
        self.assertEqual(report["pending_before"], 3)
        self.assertEqual(report["pending_after"], 1)
        self.assertFalse(report["sweep_complete"])
        self.assertEqual(report["sweep_epoch"], EPOCH_ONE)

        self.assertEqual(collector.seen, ["alpha", "bravo"])
        self.assertTrue(self.paths()["catalog"].exists())

        base = seen_state["value"]
        self.assertIsNotNone(base)
        self.assertEqual(base["sweep"]["epoch"], EPOCH_ONE)
        self.assertEqual(
            cycle._rotation.summary(base)["pending_count"], 3
        )

    def test_the_public_report_names_no_program(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["Example-IJ", "bravo"])]),
            CollectorStub(),
        )

        report = self.run_cycle(batch_size=2)

        rendered = json.dumps(report)
        for value in ("Example-IJ", "example-ij", "bravo", "bugcrowd.com",
                      "source_id", "briefUrl", str(self.shadow)):
            self.assertNotIn(value, rendered)

    def test_the_batch_is_deterministic_and_uses_the_raw_spelling(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["Charlie", "alpha", "Bravo"])]),
            CollectorStub(),
        )

        self.run_cycle(batch_size=2)

        self.assertEqual(collector.seen, ["alpha", "Bravo"])


class FrozenCatalogTests(CycleTestCase):
    def test_an_incomplete_sweep_reuses_the_frozen_catalog_and_fetches_nothing(self):
        document = catalog_document(["alpha", "bravo", "charlie", "delta"])
        catalog, collector = self.install(
            CatalogStub([document]), CollectorStub()
        )
        first = self.run_cycle(batch_size=2)
        self.assertEqual(catalog.calls, 1)

        # A second stub with nothing to serve: any fetch is an error.
        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        second = self.run_cycle(batch_size=2)

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(second["catalog_action"], "REUSED")
        self.assertEqual(second["catalog_request_count"], 0)
        self.assertEqual(second["sweep_epoch"], first["sweep_epoch"])
        self.assertEqual(second["catalog_slug_digest"],
                         first["catalog_slug_digest"])
        self.assertEqual(collector.seen, ["charlie", "delta"])
        self.assertEqual(second["pending_before"], 2)
        self.assertEqual(second["pending_after"], 0)
        self.assertTrue(second["sweep_complete"])

    def test_a_missing_frozen_catalog_fails_closed_without_fetching(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)
        before = self.paths()["rotation"].read_bytes()

        self.paths()["catalog"].unlink()
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(),
        )
        report = self.run_cycle(batch_size=1)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "frozen_catalog_unavailable")
        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_a_corrupt_frozen_catalog_fails_closed_without_fetching(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)
        before = self.paths()["rotation"].read_bytes()

        self.paths()["catalog"].write_text("{not json")
        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        report = self.run_cycle(batch_size=1)

        self.assertEqual(report["reason_code"], "frozen_catalog_unavailable")
        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_a_frozen_catalog_that_no_longer_binds_fails_closed(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)
        before = self.paths()["rotation"].read_bytes()

        # Someone replaced the artifact with a different inventory.
        self.paths()["catalog"].write_text(
            json.dumps(catalog_document(["alpha", "delta"]))
        )
        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        report = self.run_cycle(batch_size=1)

        self.assertEqual(report["reason_code"], "frozen_catalog_unavailable")
        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)


class SweepBoundaryTests(CycleTestCase):
    def test_completing_a_sweep_does_not_fetch_the_next_catalog(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )

        report = self.run_cycle(batch_size=2)

        self.assertTrue(report["sweep_complete"])
        self.assertEqual(report["pending_after"], 0)
        # One fetch for this sweep, and none for the next one.
        self.assertEqual(catalog.calls, 1)
        self.assertEqual(report["catalog_request_count"], 1)

    def test_the_next_invocation_starts_the_next_sweep_with_one_fetch(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        first = self.run_cycle(batch_size=2)
        self.assertTrue(first["sweep_complete"])

        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"],
                                          observed_at=EPOCH_TWO)]),
            CollectorStub(),
        )
        second = self.run_cycle(batch_size=1,
                                observed_at="2026-08-13T10:00:00.000Z")

        self.assertEqual(catalog.calls, 1)
        self.assertEqual(second["catalog_action"], "FETCHED")
        self.assertEqual(second["sweep_epoch"], EPOCH_TWO)
        self.assertEqual(second["pending_before"], 2)
        self.assertEqual(second["attempted_count"], 1)
        self.assertEqual(second["pending_after"], 1)
        self.assertFalse(second["sweep_complete"])

    def test_a_failed_catalog_fetch_leaves_the_previous_state_untouched(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=2)
        before = self.paths()["rotation"].read_bytes()
        frozen = self.paths()["catalog"].read_bytes()

        catalog, collector = self.install(CatalogStub([None]), CollectorStub())
        report = self.run_cycle(batch_size=2,
                                observed_at="2026-08-13T10:00:00.000Z")

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "catalog_unavailable")
        self.assertEqual(report["catalog_action"], "FETCHED")
        self.assertEqual(report["catalog_request_count"], 2)
        # The catalog's own bounded reason survives, so an operator can tell
        # an expired session from a rate limit.
        self.assertEqual(report["catalog_reason_code"], "http_non_2xx")
        self.assertEqual(report["attempted_count"], 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)
        # No fallback: the old artifact was neither reused nor replaced.
        self.assertEqual(self.paths()["catalog"].read_bytes(), frozen)

    def test_a_first_run_whose_catalog_fails_writes_no_state(self):
        catalog, collector = self.install(CatalogStub([None]), CollectorStub())

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["reason_code"], "catalog_unavailable")
        self.assertEqual(collector.seen, [])
        self.assertFalse(self.paths()["rotation"].exists())
        self.assertFalse(self.paths()["catalog"].exists())


class BatchOutcomeTests(CycleTestCase):
    def test_a_source_failure_does_not_stop_the_batch(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(outcomes={"bravo": "SOURCE_FAILED"}),
        )

        report = self.run_cycle(batch_size=3)

        self.assertEqual(collector.seen, ["alpha", "bravo", "charlie"])
        self.assertEqual(report["attempted_count"], 3)
        self.assertEqual(report["observed_count"], 2)
        self.assertEqual(report["source_failed_count"], 1)
        self.assertEqual(report["pending_after"], 0)
        self.assertTrue(report["sweep_complete"])

        state = self.rotation_state()
        self.assertEqual(state["programs"]["bravo"]["last_outcome"],
                         "SOURCE_FAILED")
        self.assertEqual(state["programs"]["alpha"]["last_outcome"],
                         "OBSERVED")

    def test_an_unexpected_collector_failure_applies_no_rotation_outcome(self):
        """Work done is reported; work recorded is not."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(explode_on="bravo"),
        )

        report = self.run_cycle(batch_size=3)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertEqual(report["batch_requested"], 3)
        # Two invocations started, one of which returned nothing, so the
        # verdict counts are one short of the attempts.
        self.assertEqual(report["attempted_count"], 2)
        self.assertEqual(report["observed_count"], 1)
        self.assertEqual(report["source_failed_count"], 0)
        # charlie was never reached.
        self.assertEqual(collector.seen, ["alpha", "bravo"])

        # Nothing was applied: alpha's success is not recorded either.
        state = self.rotation_state()
        for identity in ("alpha", "bravo", "charlie"):
            self.assertIsNone(state["programs"][identity]["last_attempt_at"])
        self.assertEqual(
            cycle._rotation.summary(state)["pending_count"], 3
        )
        self.assertNotIn("boom", json.dumps(report))
        self.assertNotIn("bravo", json.dumps(report))

    def test_a_failure_on_the_first_program_reports_one_attempt(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(explode_on="alpha"),
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertEqual(report["attempted_count"], 1)
        self.assertEqual(report["observed_count"], 0)
        self.assertEqual(report["source_failed_count"], 0)
        self.assertEqual(collector.seen, ["alpha"])

    def test_a_batch_repeats_after_an_aborted_one(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(explode_on="bravo"),
        )
        self.run_cycle(batch_size=2)

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        report = self.run_cycle(batch_size=2)

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, ["alpha", "bravo"])
        self.assertEqual(report["attempted_count"], 2)
        self.assertTrue(report["sweep_complete"])

    def test_an_unreviewed_collector_status_aborts_the_batch(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha"])]),
            CollectorStub(outcomes={"alpha": "HOLD"}),
        )

        report = self.run_cycle(batch_size=1)

        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertIsNone(
            self.rotation_state()["programs"]["alpha"]["last_attempt_at"]
        )


class RotationStateFailureTests(CycleTestCase):
    def test_an_unreadable_rotation_state_fails_closed_without_fetching(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)

        self.paths()["rotation"].write_text("{not json")
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        report = self.run_cycle(batch_size=1)

        self.assertEqual(report["reason_code"], "rotation_state_unavailable")
        # A state that cannot be read is not the same as no state at all:
        # starting fresh here would re-sweep the account from scratch.
        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(report["attempted_count"], 0)

    def test_a_failed_state_write_keeps_the_previous_state_and_repeats(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)
        before = self.paths()["rotation"].read_bytes()

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        original = cycle._rotation.write_private_state
        calls = {"n": 0}

        def failing(state, path):
            calls["n"] += 1
            raise cycle._rotation.RotationError("state_write_failed")

        cycle._rotation.write_private_state = failing
        try:
            report = self.run_cycle(batch_size=1)
        finally:
            cycle._rotation.write_private_state = original

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "rotation_state_write_failed")
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)
        self.assertEqual(calls["n"], 1)

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        again = self.run_cycle(batch_size=1)
        self.assertEqual(again["status"], "CYCLE_COMPLETE")
        self.assertEqual(collector.seen, ["bravo"])


class LockTests(CycleTestCase):
    def test_a_second_cycle_reports_busy_and_does_nothing(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)
        before = self.paths()["rotation"].read_bytes()

        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        held = cycle._AccountLock(self.paths()["lock"])
        self.assertTrue(held.__enter__())
        try:
            report = self.run_cycle(batch_size=1)
        finally:
            held.__exit__()

        self.assertEqual(report["status"], "BUSY")
        self.assertEqual(report["reason_code"], "account_busy")
        self.assertEqual(report["catalog_request_count"], 0)
        self.assertEqual(report["attempted_count"], 0)
        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_the_lock_is_released_for_the_next_cycle(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=1)

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        report = self.run_cycle(batch_size=1)

        self.assertEqual(report["status"], "CYCLE_COMPLETE")


class AuthGuardTests(CycleTestCase):
    """An expired session must never spend a sweep on programs it never saw."""

    def probe(self, verdict):
        """Install a counting oracle whose every candidate returns `verdict`."""

        calls = {"n": 0}
        original = cycle._collector.probe_entry_auth

        def stub(entry, **_kwargs):
            calls["n"] += 1
            return verdict

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )
        return calls

    def started_sweep(self, slugs, *, batch_size=2):
        """Run one cycle so the next one resumes a frozen sweep."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(slugs)]), CollectorStub()
        )
        self.probe(cycle._collector.AUTH_OK)
        self.run_cycle(batch_size=batch_size)
        return self.paths()["rotation"].read_bytes()

    def test_a_fresh_catalog_is_not_proof_of_a_session(self):
        """A complete listing proves the endpoint is up, nothing more."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(),
        )
        calls = self.probe(cycle._collector.AUTH_OK)

        report = self.run_cycle(batch_size=2)

        self.assertEqual(calls["n"], 1, "a fetched catalog is still asked to prove auth")
        self.assertEqual(report["auth_preflight"], "PASS")
        self.assertIsNone(report["auth_reason_code"])
        self.assertEqual(report["attempted_count"], 2)

    def test_a_reused_sweep_probes_once_and_proceeds(self):
        before = self.started_sweep(["alpha", "bravo", "charlie", "delta"])

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        calls = self.probe(cycle._collector.AUTH_OK)
        report = self.run_cycle(batch_size=2)

        self.assertEqual(calls["n"], 1)
        self.assertEqual(catalog.calls, 0)
        self.assertEqual(report["auth_preflight"], "PASS")
        self.assertEqual(report["catalog_action"], "REUSED")
        self.assertEqual(report["attempted_count"], 2)
        self.assertNotEqual(self.paths()["rotation"].read_bytes(), before)

    def test_a_failed_preflight_spends_nothing(self):
        before = self.started_sweep(["alpha", "bravo", "charlie", "delta"])
        catalog_before = self.paths()["catalog"].read_bytes()

        for verdict, expected, candidates in (
            (cycle._collector.AUTH_REQUIRED, "auth_required", 1),
            (cycle._collector.AUTH_CANDIDATE_UNAVAILABLE,
             "auth_oracle_unavailable", cycle.MAX_AUTH_ORACLE_CANDIDATES),
        ):
            catalog, collector = self.install(CatalogStub([]), CollectorStub())
            calls = self.probe(verdict)
            report = self.run_cycle(batch_size=2)

            with self.subTest(verdict=verdict):
                self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
                self.assertEqual(report["reason_code"], "auth_preflight_failed")
                self.assertEqual(report["auth_preflight"], "FAILED")
                self.assertEqual(report["auth_reason_code"], expected)
                self.assertEqual(calls["n"], candidates)
                self.assertEqual(catalog.calls, 0)
                self.assertEqual(collector.seen, [])
                self.assertEqual(report["attempted_count"], 0)
                self.assertEqual(self.paths()["rotation"].read_bytes(), before)
                self.assertEqual(self.paths()["catalog"].read_bytes(),
                                 catalog_before)

    def test_a_session_dying_mid_batch_applies_nothing(self):
        """The race: preflight passes, then the session dies on program two."""

        before = self.started_sweep(["p1", "p2", "p3", "p4", "p5", "p6"])
        pending_before = cycle._rotation.summary(self.rotation_state())["pending_count"]

        # p1/p2 are already done, so this batch is p3, p4, p5. The session
        # dies on the second of them.
        catalog, collector = self.install(
            CatalogStub([]), CollectorStub(auth_failure_on="p4")
        )
        # Preflight passes, then the confirming probe finds the session gone.
        self.sequenced_probe([cycle._collector.AUTH_OK, "auth_required"])
        report = self.run_cycle(batch_size=3)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_auth_failed")
        self.assertEqual(report["auth_preflight"], "PASS")
        # p4 raised the guard, so p5 was never contacted.
        self.assertEqual(collector.seen, ["p3", "p4"])
        self.assertEqual(report["attempted_count"], 2)
        self.assertEqual(report["observed_count"], 1)
        # The auth failure is a cycle-level verdict, not a per-program one:
        # p4 did not fail as a program, we failed to be logged in. The gap
        # between attempted (2) and recorded outcomes (1) is that failure,
        # and `reason_code` names it.
        self.assertEqual(report["source_failed_count"], 0)
        self.assertGreaterEqual(
            report["attempted_count"],
            report["observed_count"] + report["source_failed_count"],
        )

        # Nothing applied — not even the program that succeeded first.
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"],
            pending_before,
        )

    def test_an_auth_failure_on_the_first_program_stops_there(self):
        before = self.started_sweep(["p1", "p2", "p3", "p4"])

        catalog, collector = self.install(
            CatalogStub([]), CollectorStub(auth_failure_on="__first__")
        )
        self.sequenced_probe([cycle._collector.AUTH_OK, "auth_required"])
        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["reason_code"], "batch_auth_failed")
        self.assertEqual(report["attempted_count"], 1)
        self.assertEqual(len(collector.seen), 1)
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_a_normal_source_failure_still_completes_the_batch(self):
        """The guard must not make every failure fatal."""

        self.started_sweep(["p1", "p2", "p3", "p4"])

        catalog, collector = self.install(
            CatalogStub([]),
            CollectorStub(outcomes={"p3": "SOURCE_FAILED"}),
        )
        self.probe(cycle._collector.AUTH_OK)
        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertEqual(report["attempted_count"], 2)
        self.assertEqual(report["observed_count"], 1)
        self.assertEqual(report["source_failed_count"], 1)
        state = self.rotation_state()
        self.assertEqual(state["programs"]["p3"]["last_outcome"], "SOURCE_FAILED")
        self.assertIsNotNone(state["programs"]["p3"]["last_attempt_at"])

    def test_a_program_local_403_is_confirmed_and_does_not_deadlock(self):
        """The probe says the session is fine, so the 403 belongs to p3."""

        self.started_sweep(["p1", "p2", "p3", "p4"])

        catalog, collector = self.install(
            CatalogStub([]),
            CollectorStub(outcomes={"p3": "SOURCE_FAILED"},
                          reason_codes={"p3": "forbidden"}),
        )
        # First call is the pre-batch preflight, second is the confirmation.
        probes = self.sequenced_probe(
            [cycle._collector.AUTH_OK, cycle._collector.AUTH_OK]
        )
        report = self.run_cycle(batch_size=2)

        self.assertEqual(len(probes), 2, "one preflight, one confirmation")
        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertEqual(report["auth_preflight"], "PASS")
        self.assertEqual(report["attempted_count"], 2)
        self.assertEqual(report["observed_count"], 1)
        self.assertEqual(report["source_failed_count"], 1)
        self.assertEqual(collector.seen, ["p3", "p4"])

        state = self.rotation_state()
        self.assertEqual(state["programs"]["p3"]["last_outcome"], "SOURCE_FAILED")
        self.assertIsNotNone(
            state["programs"]["p3"]["last_attempt_at"],
            "a genuinely forbidden program must retire, not block the sweep",
        )
        self.assertEqual(state["programs"]["p4"]["last_outcome"], "OBSERVED")

    def test_a_403_from_a_dead_session_aborts_the_batch(self):
        """Same collector verdict, opposite meaning — the probe decides."""

        before = self.started_sweep(["p1", "p2", "p3", "p4", "p5", "p6"])

        for confirming in (cycle._collector.AUTH_REQUIRED,):
            catalog, collector = self.install(
                CatalogStub([]),
                CollectorStub(outcomes={"p4": "SOURCE_FAILED"},
                              reason_codes={"p4": "forbidden"}),
            )
            probes = self.sequenced_probe([cycle._collector.AUTH_OK, confirming])
            report = self.run_cycle(batch_size=3)

            with self.subTest(confirming=confirming):
                self.assertEqual(len(probes), 2)
                self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
                self.assertEqual(report["reason_code"], "batch_auth_failed")
                self.assertEqual(report["auth_preflight"], "PASS")
                self.assertEqual(report["auth_reason_code"], "auth_required")
                # p5 was never contacted.
                self.assertEqual(collector.seen, ["p3", "p4"])
                self.assertEqual(report["attempted_count"], 2)
                self.assertEqual(report["observed_count"], 1)
                # Nothing applied, including p3's success.
                self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_an_unconfirmable_403_fails_closed(self):
        """`transient`/`malformed` cannot prove the 403 was program-local."""

        before = self.started_sweep(["p1", "p2", "p3", "p4"])

        for confirming in (cycle._collector.AUTH_CANDIDATE_UNAVAILABLE,):
            catalog, collector = self.install(
                CatalogStub([]),
                CollectorStub(outcomes={"p3": "SOURCE_FAILED"},
                              reason_codes={"p3": "forbidden"}),
            )
            probes = self.sequenced_probe([cycle._collector.AUTH_OK, confirming])
            report = self.run_cycle(batch_size=2)

            with self.subTest(confirming=confirming):
                # One preflight candidate, then every candidate exhausted.
                self.assertEqual(len(probes), 1 + cycle.MAX_AUTH_ORACLE_CANDIDATES)
                self.assertEqual(report["reason_code"], "batch_auth_failed")
                self.assertEqual(report["auth_reason_code"],
                                 "auth_oracle_unavailable")
                self.assertEqual(report["attempted_count"], 1)
                self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_an_ordinary_failure_is_never_confirmed(self):
        """The probe fires on 403 only, not after every failure."""

        self.started_sweep(["p1", "p2", "p3", "p4"])

        catalog, collector = self.install(
            CatalogStub([]),
            CollectorStub(outcomes={"p3": "SOURCE_FAILED"},
                          reason_codes={"p3": "transport_error"}),
        )
        probes = self.sequenced_probe([cycle._collector.AUTH_OK])
        report = self.run_cycle(batch_size=2)

        self.assertEqual(len(probes), 1, "preflight only, no confirmation")
        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertEqual(report["source_failed_count"], 1)

    def test_an_unreadable_profile_needs_no_confirmation(self):
        """The probe would need the very file that could not be read."""

        before = self.started_sweep(["p1", "p2", "p3", "p4"])

        catalog, collector = self.install(
            CatalogStub([]),
            CollectorStub(outcomes={"p3": "SOURCE_FAILED"},
                          reason_codes={"p3": "auth_profile_unavailable"}),
        )
        probes = self.sequenced_probe([cycle._collector.AUTH_OK])
        report = self.run_cycle(batch_size=2)

        self.assertEqual(len(probes), 1, "preflight only, no confirmation")
        self.assertEqual(report["reason_code"], "batch_auth_failed")
        self.assertEqual(report["auth_reason_code"], "auth_profile_unavailable")
        self.assertEqual(report["attempted_count"], 1)
        self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_every_auth_like_verdict_is_confirmed_before_it_is_believed(self):
        """A per-program 401/403/3xx cannot settle the session on its own."""

        for reason in ("auth_required", "forbidden", "redirect_not_followed"):
            self.setUp()
            self.started_sweep(["p1", "p2", "p3", "p4"])

            catalog, collector = self.install(
                CatalogStub([]),
                CollectorStub(outcomes={"p3": "SOURCE_FAILED"},
                              reason_codes={"p3": reason}),
            )
            probes = self.sequenced_probe(
                [cycle._collector.AUTH_OK, cycle._collector.AUTH_OK]
            )
            report = self.run_cycle(batch_size=2)

            with self.subTest(reason=reason, probe="PASS"):
                self.assertEqual(len(probes), 2)
                self.assertEqual(report["status"], "CYCLE_COMPLETE")
                self.assertEqual(report["attempted_count"], 2)
                self.assertEqual(report["observed_count"], 1)
                self.assertEqual(report["source_failed_count"], 1)
                self.assertEqual(collector.seen, ["p3", "p4"])
                state = self.rotation_state()
                self.assertEqual(state["programs"]["p3"]["last_outcome"],
                                 "SOURCE_FAILED")
                self.assertIsNotNone(
                    state["programs"]["p3"]["last_attempt_at"],
                    "a program-local auth failure must retire, not block",
                )
                self.assertEqual(state["programs"]["p4"]["last_outcome"],
                                 "OBSERVED")

    def test_a_confirmed_auth_like_verdict_aborts_whatever_its_code(self):
        for reason in ("auth_required", "redirect_not_followed", "forbidden"):
            self.setUp()
            before = self.started_sweep(["p1", "p2", "p3", "p4", "p5", "p6"])

            catalog, collector = self.install(
                CatalogStub([]),
                CollectorStub(outcomes={"p4": "SOURCE_FAILED"},
                              reason_codes={"p4": reason}),
            )
            probes = self.sequenced_probe(
                [cycle._collector.AUTH_OK, cycle._collector.AUTH_REQUIRED]
            )
            report = self.run_cycle(batch_size=3)

            with self.subTest(reason=reason):
                self.assertEqual(len(probes), 2)
                self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
                self.assertEqual(report["reason_code"], "batch_auth_failed")
                self.assertEqual(report["auth_reason_code"], "auth_required")
                # p5 was never contacted, and p3's success is not applied.
                self.assertEqual(collector.seen, ["p3", "p4"])
                self.assertEqual(self.paths()["rotation"].read_bytes(), before)

    def test_the_report_never_carries_endpoint_or_identity_detail(self):
        self.started_sweep(["alpha", "bravo", "charlie", "delta"])
        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        self.probe("auth_required")

        rendered = json.dumps(self.run_cycle(batch_size=2))

        for value in ("bugcrowd.com", "http", "cookie", "alpha", "bravo",
                      "engagements", "401", "403"):
            self.assertNotIn(value, rendered)


class OracleCandidateTests(CycleTestCase):
    """Which engagements get asked, and what their answers are worth."""

    def recording_probe(self, verdicts):
        """Record which raw slug each candidate call was given."""

        seen = []
        original = cycle._collector.probe_entry_auth

        def stub(entry, **_kwargs):
            verdict = (verdicts[len(seen)] if len(seen) < len(verdicts)
                       else verdicts[-1])
            seen.append(entry["slug"])
            return verdict

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )
        return seen

    def test_the_first_candidate_answering_true_ends_the_search(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["Charlie", "alpha", "Bravo"])]),
            CollectorStub(),
        )
        seen = self.recording_probe([cycle._collector.AUTH_OK])

        report = self.run_cycle(batch_size=1)

        self.assertEqual(len(seen), 1)
        # Canonical order, but the raw spelling is what addresses the provider.
        self.assertEqual(seen, ["alpha"])
        self.assertEqual(report["auth_preflight"], "PASS")

    def test_an_explicit_false_stops_without_asking_anyone_else(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(),
        )
        seen = self.recording_probe([cycle._collector.AUTH_REQUIRED])

        report = self.run_cycle(batch_size=1)

        self.assertEqual(len(seen), 1, "an explicit false is definitive")
        self.assertEqual(report["reason_code"], "auth_preflight_failed")
        self.assertEqual(report["auth_reason_code"], "auth_required")
        self.assertEqual(collector.seen, [])

    def test_one_broken_engagement_cannot_deadlock_every_cycle(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(),
        )
        seen = self.recording_probe(
            [cycle._collector.AUTH_CANDIDATE_UNAVAILABLE,
             cycle._collector.AUTH_OK]
        )

        report = self.run_cycle(batch_size=1)

        self.assertEqual(seen, ["alpha", "bravo"], "candidate three untouched")
        self.assertEqual(report["auth_preflight"], "PASS")
        self.assertEqual(report["attempted_count"], 1)

    def test_candidates_are_bounded_and_exhaustion_fails_closed(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(
                ["a1", "a2", "a3", "a4", "a5", "a6"])]),
            CollectorStub(),
        )
        seen = self.recording_probe(
            [cycle._collector.AUTH_CANDIDATE_UNAVAILABLE]
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(len(seen), cycle.MAX_AUTH_ORACLE_CANDIDATES)
        self.assertEqual(report["reason_code"], "auth_preflight_failed")
        self.assertEqual(report["auth_reason_code"], "auth_oracle_unavailable")
        self.assertEqual(collector.seen, [])

    def test_an_empty_catalog_proves_nothing(self):
        """No engagement to ask means no evidence, not a working session."""

        catalog, collector = self.install(
            CatalogStub([catalog_document([])]), CollectorStub()
        )
        calls = self.probe_counter()

        report = self.run_cycle(batch_size=2)

        self.assertEqual(calls["n"], 0)
        self.assertEqual(report["reason_code"], "auth_preflight_failed")
        self.assertEqual(report["auth_reason_code"], "auth_oracle_unavailable")
        self.assertFalse(self.paths()["catalog"].exists())
        self.assertFalse(self.paths()["rotation"].exists())

    def probe_counter(self):
        calls = {"n": 0}
        original = cycle._collector.probe_entry_auth

        def stub(entry, **_kwargs):
            calls["n"] += 1
            return cycle._collector.AUTH_OK

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )
        return calls


class CatalogPersistenceOrderTests(CycleTestCase):
    """A public catalog must never replace the account-visible one."""

    def failing_probe(self, verdict):
        original = cycle._collector.probe_entry_auth
        cycle._collector.probe_entry_auth = lambda entry, **_k: verdict
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )

    def test_an_unauthenticated_fresh_catalog_is_never_persisted(self):
        """The secondary risk from the probe-discrimination control."""

        # A complete first sweep with the real inventory.
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=2)
        catalog_before = self.paths()["catalog"].read_bytes()
        rotation_before = self.paths()["rotation"].read_bytes()

        # The session dies. The next cycle fetches a *complete* catalog that
        # is really the public view, and the oracle says so.
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha"], observed_at=EPOCH_TWO)]),
            CollectorStub(),
        )
        self.failing_probe(cycle._collector.AUTH_REQUIRED)
        report = self.run_cycle(batch_size=2,
                                observed_at="2026-08-13T10:00:00.000Z")

        self.assertEqual(report["reason_code"], "auth_preflight_failed")
        self.assertEqual(report["auth_reason_code"], "auth_required")
        self.assertEqual(catalog.calls, 1, "it was fetched...")
        self.assertEqual(self.paths()["catalog"].read_bytes(), catalog_before,
                         "...but never allowed to replace the real one")
        self.assertEqual(self.paths()["rotation"].read_bytes(), rotation_before)
        self.assertEqual(collector.seen, [])

    def test_a_first_boot_with_an_invalid_session_writes_nothing(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        self.failing_probe(cycle._collector.AUTH_REQUIRED)

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["reason_code"], "auth_preflight_failed")
        self.assertFalse(self.paths()["catalog"].exists())
        self.assertFalse(self.paths()["rotation"].exists())
        self.assertEqual(collector.seen, [])

    def test_the_oracle_runs_before_the_catalog_artifact_exists(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"])]),
            CollectorStub(),
        )
        observed = {}
        original = cycle._collector.probe_entry_auth

        def stub(entry, **_kwargs):
            observed["catalog_existed"] = self.paths()["catalog"].exists()
            return cycle._collector.AUTH_OK

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )

        report = self.run_cycle(batch_size=2)

        self.assertIs(observed["catalog_existed"], False,
                      "auth is proved before anything becomes durable")
        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertTrue(self.paths()["catalog"].exists())

    def test_a_reused_sweep_still_fetches_no_catalog(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie", "delta"])]),
            CollectorStub(),
        )
        first = self.run_cycle(batch_size=2)

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        second = self.run_cycle(batch_size=2)

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(second["catalog_action"], "REUSED")
        self.assertEqual(second["catalog_request_count"], 0)
        self.assertEqual(second["sweep_epoch"], first["sweep_epoch"])
        self.assertEqual(second["catalog_slug_digest"],
                         first["catalog_slug_digest"])

    def test_a_reused_sweep_with_a_dead_session_spends_nothing(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie", "delta"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=2)
        catalog_before = self.paths()["catalog"].read_bytes()
        rotation_before = self.paths()["rotation"].read_bytes()

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        self.failing_probe(cycle._collector.AUTH_REQUIRED)
        report = self.run_cycle(batch_size=2)

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(collector.seen, [])
        self.assertEqual(report["attempted_count"], 0)
        self.assertEqual(report["auth_reason_code"], "auth_required")
        self.assertEqual(self.paths()["catalog"].read_bytes(), catalog_before)
        self.assertEqual(self.paths()["rotation"].read_bytes(), rotation_before)


class TelemetryTests(CycleTestCase):
    """Every counter must mean what its name says, or lose the name."""

    def test_attempted_count_equals_the_collector_invocations(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo", "charlie"])]),
            CollectorStub(outcomes={"bravo": "SOURCE_FAILED"}),
        )

        report = self.run_cycle(batch_size=3)

        self.assertEqual(report["attempted_count"], len(collector.seen))
        self.assertEqual(
            report["observed_count"] + report["source_failed_count"],
            report["attempted_count"],
        )
        # There is no field promising HTTP requests, because one attempt is
        # one or two of them and the collector does not say which.
        self.assertNotIn("collector_request_count", report)

    def test_batch_requested_is_the_bound_not_the_selection(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha"])]), CollectorStub()
        )

        report = self.run_cycle(batch_size=5)

        self.assertEqual(report["batch_requested"], 5)
        self.assertEqual(report["attempted_count"], 1)
        self.assertEqual(len(collector.seen), 1)

    def test_catalog_request_count_is_pages_fetched(self):
        document = catalog_document(["alpha", "bravo"])
        document["page_count"] = 11
        catalog, collector = self.install(
            CatalogStub([document]), CollectorStub()
        )

        first = self.run_cycle(batch_size=1)
        self.assertEqual(first["catalog_request_count"], 11)

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        second = self.run_cycle(batch_size=1)
        self.assertEqual(second["catalog_action"], "REUSED")
        self.assertEqual(second["catalog_request_count"], 0)


class FailureTelemetryTests(CycleTestCase):
    """An unattended run that reports failures must say what kind."""

    def test_each_failure_reason_is_counted(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED", "p3": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected",
                              "p3": "transport_timeout"},
            ),
        )

        report = self.run_cycle(batch_size=3)

        self.assertEqual(report["attempted_count"], 3)
        self.assertEqual(report["observed_count"], 1)
        self.assertEqual(report["source_failed_count"], 2)
        self.assertEqual(
            report["source_failed_reason_counts"],
            {"normalizer_rejected": 1, "transport_timeout": 1},
        )
        self.assertEqual(
            sum(report["source_failed_reason_counts"].values()),
            report["source_failed_count"],
        )

    def test_one_reason_twice_is_counted_twice(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED", "p2": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected",
                              "p2": "normalizer_rejected"},
            ),
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["source_failed_count"], 2)
        self.assertEqual(report["source_failed_reason_counts"],
                         {"normalizer_rejected": 2})
        rendered = json.dumps(report)
        for value in ("p1", "p2", "source_id", "bugcrowd"):
            self.assertNotIn(value, rendered)

    def test_a_clean_batch_reports_an_empty_histogram(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]), CollectorStub()
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["source_failed_count"], 0)
        self.assertEqual(report["source_failed_reason_counts"], {})

    def test_every_reported_reason_comes_from_the_collector_enum(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(outcomes={"p1": "SOURCE_FAILED"},
                          reason_codes={"p1": "normalizer_rejected"}),
        )

        report = self.run_cycle(batch_size=2)

        for reason in report["source_failed_reason_counts"]:
            self.assertIn(reason, cycle._collector.REASON_CODES)

    def test_an_unreviewed_reason_is_refused_rather_than_reported(self):
        """A provider contract change must not reach a bounded report."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(outcomes={"p1": "SOURCE_FAILED"},
                          reason_codes={"p1": "something_new_upstream"}),
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertNotIn("something_new_upstream", json.dumps(report))
        # Nothing applied, so the batch simply repeats.
        state = self.rotation_state()
        self.assertEqual(
            cycle._rotation.summary(state)["pending_count"], 2
        )

    def test_an_auth_abort_does_not_report_the_program_as_a_source_failure(self):
        before = self.paths()
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3"])]),
            CollectorStub(outcomes={"p2": "SOURCE_FAILED"},
                          reason_codes={"p2": "forbidden"}),
        )
        original = cycle._collector.probe_entry_auth
        seen = []

        def stub(entry, **_kwargs):
            verdict = (cycle._collector.AUTH_OK if not seen
                       else cycle._collector.AUTH_REQUIRED)
            seen.append(verdict)
            return verdict

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )

        report = self.run_cycle(batch_size=3)

        self.assertEqual(report["reason_code"], "batch_auth_failed")
        # p2 was not a program failure; it was the session. The histogram
        # only ever describes ordinary per-program outcomes.
        self.assertEqual(report["source_failed_count"], 0)
        self.assertEqual(report["source_failed_reason_counts"], {})
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 3
        )

    def test_a_failure_before_an_auth_abort_still_describes_work_done(self):
        """Counters describe work performed; rotation stays unapplied."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3", "p4"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED", "p3": "SOURCE_FAILED"},
                reason_codes={"p1": "transport_timeout", "p3": "forbidden"},
            ),
        )
        original = cycle._collector.probe_entry_auth
        seen = []

        def stub(entry, **_kwargs):
            verdict = (cycle._collector.AUTH_OK if not seen
                       else cycle._collector.AUTH_REQUIRED)
            seen.append(verdict)
            return verdict

        cycle._collector.probe_entry_auth = stub
        self.addCleanup(
            lambda: setattr(cycle._collector, "probe_entry_auth", original)
        )

        report = self.run_cycle(batch_size=4)

        self.assertEqual(report["reason_code"], "batch_auth_failed")
        self.assertEqual(report["attempted_count"], 3)
        # p1's ordinary failure happened and is described; p3's was the
        # session and is not.
        self.assertEqual(report["source_failed_count"], 1)
        self.assertEqual(report["source_failed_reason_counts"],
                         {"transport_timeout": 1})
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 4
        )


class CompletionTimestampTests(CycleTestCase):
    """When a batch is recorded as finishing, and why it matters."""

    def test_a_fresh_sweep_records_completion_after_its_own_epoch(self):
        """The live failure: cycle start predates the catalog it fetches.

        T0 is when the cycle began, T1 the epoch of a catalog fetched during
        it, T2 when the batch finished. Stamping the batch T0 made it arrive
        before its own sweep started, and rotation refused it.
        """

        T0 = "2026-08-13T07:38:22.000Z"
        T1 = "2026-08-13T07:38:24.081Z"
        T2 = "2026-08-13T07:39:10.000Z"

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3"], observed_at=T1)]),
            CollectorStub(),
        )

        report = self.run_cycle(batch_size=2, observed_at=T0, completed_at=T2)

        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertEqual(report["sweep_epoch"], T1)
        self.assertEqual(report["attempted_count"], 2)
        self.assertEqual(report["pending_after"], 1)

        stamps = {
            entry["last_attempt_at"]
            for entry in self.rotation_state()["programs"].values()
            if entry["last_attempt_at"]
        }
        self.assertEqual(stamps, {T2})
        self.assertNotIn(T0, stamps, "the start of the cycle is not a result")
        for stamp in stamps:
            self.assertGreaterEqual(stamp, T1)

    def test_a_reused_sweep_still_applies_normally(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3", "p4"])]),
            CollectorStub(),
        )
        self.run_cycle(batch_size=2)

        catalog, collector = self.install(CatalogStub([]), CollectorStub())
        report = self.run_cycle(
            batch_size=2,
            observed_at="2026-08-12T11:00:00.000Z",
            completed_at="2026-08-12T11:05:00.000Z",
        )

        self.assertEqual(catalog.calls, 0)
        self.assertEqual(report["catalog_action"], "REUSED")
        self.assertEqual(report["status"], "CYCLE_COMPLETE")
        self.assertEqual(report["attempted_count"], 2)
        stamps = {
            entry["last_attempt_at"]
            for entry in self.rotation_state()["programs"].values()
            if entry["last_attempt_at"]
        }
        self.assertIn("2026-08-12T11:05:00.000Z", stamps)

    def test_a_clock_that_ran_backwards_fails_closed(self):
        """No clamping, no fabricated time: rotation stays authoritative."""

        T0 = "2026-08-13T07:38:22.000Z"
        T1 = "2026-08-13T07:38:24.081Z"

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"], observed_at=T1)]),
            CollectorStub(),
        )

        report = self.run_cycle(batch_size=2, observed_at=T0, completed_at=T0)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "rotation_apply_failed")
        self.assertEqual(report["attempted_count"], 2)
        # The batch ran but nothing was recorded, so it simply repeats.
        state = self.rotation_state()
        self.assertEqual(
            cycle._rotation.summary(state)["pending_count"], 2
        )
        self.assertNotIn("Rotation", json.dumps(report))

    def test_a_rotation_apply_failure_is_bounded_and_non_success(self):
        T0 = "2026-08-13T07:38:22.000Z"
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1"],
                                          observed_at="2026-08-13T07:38:24.081Z")]),
            CollectorStub(),
        )

        report = self.run_cycle(batch_size=1, observed_at=T0, completed_at=T0)

        self.assertIn(report["reason_code"], cycle.REASON_CODES)
        self.assertNotEqual(report["status"], "CYCLE_COMPLETE")
        rendered = json.dumps(report)
        for value in ("p1", "Traceback", "RotationError", "completed_at_invalid"):
            self.assertNotIn(value, rendered)


class PrivacyTests(CycleTestCase):
    def test_the_account_root_is_owner_only_and_derived(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha"])]), CollectorStub()
        )
        self.run_cycle(batch_size=1)

        paths = self.paths()
        self.assertEqual(paths["root"], self.shadow / ALIAS)
        self.assertEqual(stat.S_IMODE(paths["root"].lstat().st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE(paths["rotation"].lstat().st_mode), 0o600
        )
        self.assertEqual(stat.S_IMODE(paths["catalog"].lstat().st_mode), 0o600)

    def test_a_traversing_alias_cannot_escape_the_shadow_root(self):
        for alias in ("../escape", "a/b", "", "UPPER", "-lead"):
            with self.assertRaises(cycle.CycleError):
                cycle.account_paths(self.shadow, alias)

    def test_the_module_builds_no_url_and_runs_no_transport(self):
        source = (ROOT / "provider_auth_cycle.py").read_text()

        self.assertEqual(source.count("http://"), 0)
        self.assertEqual(source.count("https://"), 0)
        for marker in ("curl", "urllib", "socket", "requests.get",
                       "run_bounded_process", "/var/lib/"):
            self.assertNotIn(marker, source)

    def test_every_reported_field_is_on_the_allowed_list(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["alpha", "bravo"], non_native=1)]),
            CollectorStub(),
        )

        report = self.run_cycle(batch_size=1)

        self.assertEqual(
            set(report),
            {
                "account_alias", "attempted_count", "auth_preflight",
                "auth_reason_code", "batch_requested",
                "catalog_action", "catalog_request_count",
                "catalog_slug_digest",
                "cycle_schema_version", "native_program_count",
                "non_native_count", "observed_count", "pending_after",
                "pending_before", "provenance_state_counts",
                "raw_total_count", "reason_code",
                "normalizer_rejection_reason_counts",
                "source_failed_count", "source_failed_reason_counts",
                "status", "sweep_complete",
                "sweep_epoch",
            },
        )


class CollectorBoundaryTests(unittest.TestCase):
    """The runner depends on the collector's per-entry contract; pin it."""

    def test_collect_entry_reads_only_the_alias_and_the_raw_slug(self):
        source = (ROOT / "provider_auth_scope_collect.py").read_text()
        keys = set(
            source[match.start():match.end()]
            for match in __import__("re").finditer(r'entry\["[a-z_]+"\]', source)
        )

        self.assertEqual(
            keys,
            {'entry["account_alias"]', 'entry["enabled"]', 'entry["slug"]'},
        )
        # `enabled` belongs to the v1 config loop in `collect`, never to the
        # per-entry boundary this runner calls.
        body = source[source.index("def collect_entry"):source.index("def collect(")]
        self.assertNotIn('entry["enabled"]', body)
        self.assertNotIn('entry["uuid"]', source)

    def test_the_collector_outcome_vocabulary_matches_rotation(self):
        self.assertEqual(
            {cycle._collector.STATUS_OBSERVED,
             cycle._collector.STATUS_SOURCE_FAILED},
            set(cycle._rotation.OUTCOMES),
        )


class NormalizerRejectionHistogramTests(CycleTestCase):
    """Why the normalizer refused, aggregated and stripped of identity."""

    def test_the_batch_reports_both_histograms_side_by_side(self):
        """The §10 batch: two of one refusal, one of another, one unrelated."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["a", "b", "c", "d", "e"])]),
            CollectorStub(
                outcomes={
                    "a": "SOURCE_FAILED",
                    "c": "SOURCE_FAILED",
                    "d": "SOURCE_FAILED",
                    "e": "SOURCE_FAILED",
                },
                reason_codes={
                    "a": "normalizer_rejected",
                    "c": "normalizer_rejected",
                    "d": "normalizer_rejected",
                    "e": "transport_timeout",
                },
                rejections={
                    "a": ("provider_target_canonicalization_rejected", "invalid_url_host"),
                    "c": ("provider_target_canonicalization_rejected", "invalid_url_host"),
                    "d": ("provider_metadata_rejected", "metadata_too_long"),
                },
            ),
        )

        report = self.run_cycle(batch_size=5)

        self.assertEqual(report["attempted_count"], 5)
        self.assertEqual(report["observed_count"], 1)
        self.assertEqual(report["source_failed_count"], 4)
        self.assertEqual(
            report["source_failed_reason_counts"],
            {"normalizer_rejected": 3, "transport_timeout": 1},
        )
        self.assertEqual(
            report["normalizer_rejection_reason_counts"],
            {
                "provider_target_canonicalization_rejected;invalid_url_host": 2,
                "provider_metadata_rejected;metadata_too_long": 1,
            },
        )
        rendered = json.dumps(report)
        for value in ("a", "c", "d", "e", "source_id", "slug"):
            self.assertNotIn(f'"{value}"', rendered)

    def test_the_two_histograms_agree_when_every_reason_was_readable(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED", "p2": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected",
                              "p2": "normalizer_rejected"},
                rejections={
                    "p1": ("format_drift", None),
                    "p2": ("provider_contract_rejected", None),
                },
            ),
        )

        report = self.run_cycle(batch_size=3)

        self.assertEqual(
            sum(report["normalizer_rejection_reason_counts"].values()),
            report["source_failed_reason_counts"]["normalizer_rejected"],
        )

    def test_a_reason_without_a_subreason_keys_on_the_reason_alone(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected"},
                rejections={"p1": ("format_drift", None)},
            ),
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(
            report["normalizer_rejection_reason_counts"], {"format_drift": 1}
        )

    def test_an_unreadable_refusal_counts_only_in_the_outer_histogram(self):
        """`sum(inner) <= outer` -- the invariant when a reason was refused."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED", "p2": "SOURCE_FAILED"},
                reason_codes={
                    "p1": "normalizer_reject_evidence_invalid",
                    "p2": "normalizer_rejected",
                },
                rejections={"p2": ("format_drift", None)},
            ),
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(
            report["source_failed_reason_counts"],
            {"normalizer_reject_evidence_invalid": 1, "normalizer_rejected": 1},
        )
        self.assertEqual(
            report["normalizer_rejection_reason_counts"], {"format_drift": 1}
        )
        self.assertLessEqual(
            sum(report["normalizer_rejection_reason_counts"].values()),
            report["source_failed_count"],
        )

    def test_a_clean_batch_reports_an_empty_rejection_histogram(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]), CollectorStub()
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["normalizer_rejection_reason_counts"], {})

    def test_an_unreviewed_rejection_reason_is_refused(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected"},
                rejections={"p1": ("provider_brand_new_reason", None)},
            ),
        )

        report = self.run_cycle(batch_size=2)

        # Refused inside the batch, which is a bounded cycle failure: nothing
        # is applied and no unreviewed code reaches the report.
        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertNotIn("provider_brand_new_reason", json.dumps(report))
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 2
        )

    def test_an_unreviewed_rejection_subreason_is_refused(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected"},
                rejections={"p1": ("provider_metadata_rejected", "invented")},
            ),
        )

        report = self.run_cycle(batch_size=2)

        # Refused inside the batch, which is a bounded cycle failure: nothing
        # is applied and no unreviewed code reaches the report.
        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertNotIn("invented", json.dumps(report))
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 2
        )

    def test_a_subreason_without_a_reason_is_refused(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected"},
                rejections={"p1": (None, "invalid_url_host")},
            ),
        )

        report = self.run_cycle(batch_size=2)

        # Refused inside the batch, which is a bounded cycle failure: nothing
        # is applied and no unreviewed code reaches the report.
        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertNotIn("invalid_url_host", json.dumps(report))
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 2
        )

    def test_every_reported_key_comes_from_the_collector_table(self):
        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected"},
                rejections={"p1": ("provider_target_canonicalization_rejected", "url_scheme_missing")},
            ),
        )

        report = self.run_cycle(batch_size=2)
        table = cycle._collector.NORMALIZER_REJECTION_SUBREASONS

        for key in report["normalizer_rejection_reason_counts"]:
            reason, _, subreason = key.partition(";")
            self.assertIn(reason, table)
            if subreason:
                self.assertIn(subreason, table[reason])

    def test_the_stage_taxonomy_reaches_the_histogram_intact(self):
        """Four stages and one stage subreason, keyed the same way as the rest.

        The point of the taxonomy is that a distribution can now be read
        off one cycle report: which stage refused, and how often. A key
        that collapsed two stages into one would defeat that silently.
        """

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3", "p4", "p5"])]),
            CollectorStub(
                outcomes={
                    "p1": "SOURCE_FAILED",
                    "p2": "SOURCE_FAILED",
                    "p3": "SOURCE_FAILED",
                    "p4": "SOURCE_FAILED",
                    "p5": "SOURCE_FAILED",
                },
                reason_codes={
                    name: "normalizer_rejected"
                    for name in ("p1", "p2", "p3", "p4", "p5")
                },
                rejections={
                    "p1": ("provider_snapshot_contract_rejected",
                           "duplicate_scope_membership"),
                    "p2": ("provider_snapshot_contract_rejected",
                           "duplicate_scope_membership"),
                    "p3": ("provider_snapshot_contract_rejected", None),
                    "p4": ("provider_document_contract_rejected", None),
                    "p5": ("provider_adapter_binding_rejected", None),
                },
            ),
        )

        report = self.run_cycle(batch_size=5)

        self.assertEqual(
            report["source_failed_reason_counts"],
            {"normalizer_rejected": 5},
        )
        self.assertEqual(
            report["normalizer_rejection_reason_counts"],
            {
                "provider_snapshot_contract_rejected;"
                "duplicate_scope_membership": 2,
                "provider_snapshot_contract_rejected": 1,
                "provider_document_contract_rejected": 1,
                "provider_adapter_binding_rejected": 1,
            },
        )
        self.assertEqual(
            sum(report["normalizer_rejection_reason_counts"].values()),
            report["source_failed_reason_counts"]["normalizer_rejected"],
        )

    def test_a_stage_subreason_on_the_wrong_stage_is_refused(self):
        """The pairing is checked, not just the two codes separately."""

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected"},
                rejections={
                    "p1": ("provider_document_contract_rejected",
                           "duplicate_scope_membership"),
                },
            ),
        )

        report = self.run_cycle(batch_size=2)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertNotIn("duplicate_scope_membership", json.dumps(report))
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 2
        )

    def test_work_already_done_is_still_counted_when_the_batch_aborts(self):
        """Two refusals, then an auth abort: the counts describe the work.

        Rotation applies nothing, so the same programs are attempted again
        next time. What the report says is what this run actually did.
        """

        catalog, collector = self.install(
            CatalogStub([catalog_document(["p1", "p2", "p3"])]),
            CollectorStub(
                outcomes={"p1": "SOURCE_FAILED", "p2": "SOURCE_FAILED"},
                reason_codes={"p1": "normalizer_rejected",
                              "p2": "normalizer_rejected"},
                rejections={
                    "p1": ("format_drift", None),
                    "p2": ("format_drift", None),
                },
                auth_failure_on="p3",
            ),
        )
        # Preflight passes; the confirming probe then finds the session gone.
        self.sequenced_probe([cycle._collector.AUTH_OK, "auth_required"])

        report = self.run_cycle(batch_size=3)

        self.assertEqual(report["status"], "CYCLE_INCOMPLETE")
        self.assertEqual(report["attempted_count"], 3)
        self.assertEqual(
            report["normalizer_rejection_reason_counts"], {"format_drift": 2}
        )
        self.assertEqual(
            cycle._rotation.summary(self.rotation_state())["pending_count"], 3
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
