#!/usr/bin/env python3

"""Proofs for HackenProof acceptance against the existing store contract.

Every scenario here is about one question: can a programme lose its accepted
scope for a reason that is not the provider changing it?  A fetch that failed,
a scope contract we refused, a discovery row we never read -- none of them are
allowed to look like a removal.

These need the pinned toolkit, because the canonical values must be the
toolkit's own rather than a second implementation of them.  Where the pin is
not resolvable the store cannot be built at all, so the store-backed cases skip
rather than pretend.
"""

import collections
import contextlib
import copy
import io
import json
import os
import pathlib
import shutil
import tempfile
import time
import unittest
import unittest.mock

import provider_hackenproof_accept as acc
import provider_hackenproof_first_party as adapter
import provider_hackenproof_shadow as shadow
import provider_program_holds as holds

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "hackenproof"


def load(slug):
    with open(FIXTURES / f"{slug}.json", "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def summarize(slug, outcome, *, program=None, hold_reason=None,
              failure_reason=None):
    return shadow._summarize(
        slug, outcome, program=program, hold_reason=hold_reason,
        failure_reason=failure_reason,
    )


def candidate(document):
    outcome = adapter.normalize_program(document)
    return summarize(
        document["program"], shadow.OUTCOME_CANDIDATE, program=outcome["program"]
    )


def sweep_of(*summaries, unresolved=17):
    discovery = {
        "exact": sorted(row["provider_program_key"] for row in summaries),
        "inputs": sorted(row["provider_program_key"] for row in summaries),
        "provider_proven": [],
        "unresolved": unresolved,
    }
    return shadow.build_sweep(discovery, list(summaries))


def toolkit_available():
    """Only true when the store itself accepts the toolkit pin.

    Importing the toolkit is not enough: the store verifies the pinned head,
    the branch and the absence of remotes, and a checkout that fails any of
    those cannot back these scenarios at all.
    """

    try:
        store_module = acc._load_store()
        acc.toolkit_api(store_module)
        with tempfile.TemporaryDirectory(
            prefix="hp-pin-", dir=os.path.expanduser("~")
        ) as probe:
            os.chmod(probe, 0o700)
            store_module.FilesystemObservationStore(probe)
    except Exception:
        return False
    return True


class Vocabulary(unittest.TestCase):
    """The contract's closed vocabularies, checked rather than assumed."""

    def test_platform_matches_the_public_lane(self):
        # The reviewed platform enum has no HackenProof member, and the public
        # ProjectDiscovery lane already resolves hackenproof.com to "unknown".
        # Using anything else would put the authenticated rows in a different
        # identity space from the public rows they must reconcile with.
        self.assertEqual(acc.PLATFORM, "unknown")

    def test_program_keys_are_namespaced_and_validated(self):
        self.assertEqual(acc.program_key_for("coin98"), "hackenproof:coin98")
        for bad in ("Coin98", "", None, "../x", "a" * 200):
            with self.assertRaises(acc.HackenProofAcceptError):
                acc.program_key_for(bad)

    def test_unavailable_programmes_are_named_not_invented(self):
        sweep = sweep_of(
            candidate(load("coin98")),
            summarize("okcoin", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="tool_error"),
            summarize("difx", shadow.OUTCOME_HELD,
                      hold_reason="scope_out_of_scope_missing"),
        )
        self.assertEqual(
            acc.unavailable_programme_keys(sweep),
            ["hackenproof:difx", "hackenproof:okcoin"],
        )


@unittest.skipUnless(toolkit_available(), "pinned toolkit is not resolvable")
class Canonicalization(unittest.TestCase):
    """Canonical values come from the toolkit, or the record is refused."""

    @classmethod
    def setUpClass(cls):
        cls.store_module = acc._load_store()
        cls.canonical, _r, cls.base, _s = acc.toolkit_api(cls.store_module)

    def _inputs(self, sweep):
        programs, records, reclassified, rejected, _quarantine = acc.build_inputs(
            sweep, canonical=self.canonical, base=self.base
        )
        return programs, records, reclassified, rejected

    def test_mobile_app_uses_the_toolkit_form(self):
        _p, records, _r, rejected = self._inputs(sweep_of(candidate(load("coin98"))))
        self.assertEqual(rejected, {})
        mobile = [
            entry["record"] for entry in records
            if entry["record"]["asset_type"] == "mobile_app"
        ]
        self.assertEqual(len(mobile), 2)
        self.assertEqual(
            sorted(row["canonical_value"] for row in mobile),
            ["android:coin98.crypto.finance.media", "ios:1561969966"],
        )
        for row in mobile:
            # The raw locator is kept beside the canonical form, never replaced.
            self.assertTrue(row["raw_value"].startswith("https://"))
            self.assertEqual(
                row["provider_provenance"]["derived_store_identifier"],
                row["canonical_value"],
            )

    def test_unknown_targets_are_accepted_and_recon_ineligible(self):
        _p, records, _r, rejected = self._inputs(
            sweep_of(candidate(load("myetherwallet")))
        )
        self.assertEqual(rejected, {})
        unknown = [
            entry["record"] for entry in records
            if entry["record"]["asset_type"] == "unknown"
        ]
        self.assertTrue(unknown)
        for row in unknown:
            self.assertNotIn(
                row["asset_type"], self.canonical.RECON_ELIGIBLE_ASSET_TYPES
            )
            # Raw text survives canonicalization untouched.
            self.assertEqual(row["canonical_value"], row["raw_value"].strip())

    def test_a_redacted_unknown_value_is_refused_not_merged(self):
        # The store's free-text path scrubs opaque runs, which is exactly what a
        # contract address looks like.  Two different contracts must never end
        # up as one accepted record.
        document = load("impermax-finance-smart-contracts")
        for index, address in enumerate(
            (
                "https://bscscan.com/address/"
                "0xCa20a50ea454Bd9F37a895182ff3309F251Fd7cE",
                "https://bscscan.com/address/"
                "0xA5776459837651ed4DE8Ed922e123D5898EfE5a2",
            )
        ):
            document["scopes"].append(
                {
                    "criticality": "Critical",
                    "out_of_scope": False,
                    "target": address,
                    "target_description": f"contract {index}",
                    "title": "Smart Contract",
                }
            )
        _p, records, _r, rejected = self._inputs(sweep_of(candidate(document)))
        self.assertEqual(list(rejected), ["unknown_value_redacted"])
        self.assertEqual(len(rejected["unknown_value_redacted"]), 2)
        values = {entry["record"]["canonical_value"] for entry in records}
        for value in values:
            self.assertNotIn("REDACTED", value)

    def test_scheme_less_and_fragment_targets_stay_unknown(self):
        _p, records, _r, _rejected = self._inputs(
            sweep_of(candidate(load("myetherwallet")))
        )
        by_raw = {entry["record"]["raw_value"]: entry["record"] for entry in records}
        row = by_raw["www.myetherwallet.com/wallet/access"]
        self.assertEqual(row["asset_type"], "unknown")
        self.assertEqual(row["canonical_value"], "www.myetherwallet.com/wallet/access")
        # No scheme was invented on the way into the store.
        self.assertFalse(row["canonical_value"].startswith("http"))

    def test_a_repeated_canonical_membership_is_deduped(self):
        document = load("coin98")
        document["scopes"].append(
            {
                "criticality": "Critical",
                "out_of_scope": True,
                "target": "*.coin98.com",
                "target_description": "a second way of writing the same thing",
                "title": "Web",
            }
        )
        _p, records, _r, _rejected = self._inputs(sweep_of(candidate(document)))
        memberships = [
            (
                entry["record"]["provider_program_key"],
                entry["record"]["asset_type"],
                entry["record"]["canonical_value"],
            )
            for entry in records
        ]
        self.assertEqual(len(memberships), len(set(memberships)))

    def test_provenance_reconstructs_the_source_without_secrets(self):
        _p, records, _r, _rejected = self._inputs(sweep_of(candidate(load("coin98"))))
        provenance = records[0]["record"]["provider_provenance"]
        self.assertEqual(
            provenance["scope_authority"],
            "hackenproof-first-party-mcp-get-program-info",
        )
        self.assertEqual(
            provenance["discovery_source"], "projectdiscovery:hackenproof-partition"
        )
        self.assertEqual(provenance["provider_program_slug"], "coin98")
        self.assertIn("provider_target_title", provenance)
        self.assertIn("sweep_semantic_sha256", provenance)
        serialized = json.dumps(records, sort_keys=True).lower()
        for marker in ("x-api-key", "mcp-session", "authorization", "bearer ",
                       "mcp.hackenproof.com"):
            self.assertNotIn(marker, serialized, marker)


@unittest.skipUnless(toolkit_available(), "pinned toolkit is not resolvable")
class AcceptanceScenarios(unittest.TestCase):
    """What may and may not change an accepted view."""

    @classmethod
    def setUpClass(cls):
        cls.store_module = acc._load_store()
        acc.toolkit_api(cls.store_module)

    def setUp(self):
        base = tempfile.mkdtemp(prefix="hp-accept-", dir=os.path.expanduser("~"))
        os.chmod(base, 0o700)
        self.addCleanup(shutil.rmtree, base, True)
        self.root = os.path.join(base, "store")
        self.holds = os.path.join(base, "holds")
        for path in (self.root, self.holds):
            os.mkdir(path, 0o700)

    def _accept_with_existing_bundle(self, sweep, run_id):
        """Acceptance driven straight from a bundle already on disk.

        accept_sweep writes its own bundle, which is right for a provider and
        wrong for pinning what acceptance does with a bundle it did not write.
        """

        import provider_observation_accept as accept
        import provider_shadow_store_observation as putter

        observation = acc.build_observation(
            sweep, fetched_at="2026-08-21T10:00:00Z",
            store_module=self.store_module,
        )
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as directory:
            path = os.path.join(directory, "observation.json")
            handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "wb") as stream:
                stream.write(shadow._canonical_bytes(observation))
            code = putter.main([
                "put", "--store-root", self.root, "--run-id", run_id,
                "--toolkit-head", putter.TOOLKIT_HEAD,
                "--raw-byte-count", str(len(shadow._canonical_bytes(sweep))),
                "--expected-object-kind", acc.OBJECT_KIND,
                "--expected-provider", acc.PROVIDER,
                "--expected-source-id", acc.SOURCE_ID,
                "--expected-partition", acc.PARTITION,
                path,
            ])
        self.assertEqual(code, 0)
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        return accept.accept_receipt(
            self.root,
            source_identity={
                "partition": acc.PARTITION, "provider": acc.PROVIDER,
                "source_id": acc.SOURCE_ID,
            },
            receipt_id=self.store_module._receipt_id(source_key, run_id),
            program_holds_root=self.holds,
        )

    def _accept(self, sweep, run_id):
        return acc.accept_sweep(
            self.root, sweep, fetched_at="2026-08-21T10:00:00Z", run_id=run_id,
            program_holds_root=self.holds, store_module=self.store_module,
        )

    def _view(self):
        accept = __import__("provider_observation_accept")
        store = self.store_module.FilesystemObservationStore(self.root)
        keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        roots = accept.read_accepted_roots(store)
        current = accept.current_accepted_root(roots, source_key)
        if current is None:
            return None
        return accept.read_accepted_view(store, current["view"])

    def _records(self, key):
        view = self._view()
        for entry in view["programs"]:
            if entry["provider_program_key"] == key:
                return [row["record"] for row in entry["records"]]
        return None

    def test_first_baseline_accepts_and_says_so_once(self):
        sweep = sweep_of(candidate(load("coin98")), candidate(load("myetherwallet")))
        ack = self._accept(sweep, "run-1")
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(ack["generation"], 1)
        self.assertEqual(ack["accepted_program_count"], 2)
        self.assertEqual(len(self._records("hackenproof:coin98")), 7)

    def test_exact_replay_is_unchanged_not_a_new_generation(self):
        sweep = sweep_of(candidate(load("coin98")))
        first = self._accept(sweep, "run-1")
        second = self._accept(copy.deepcopy(sweep), "run-2")
        self.assertEqual(second["status"], "UNCHANGED")
        self.assertEqual(second["generation"], first["generation"])
        self.assertEqual(
            second["accepted_root_id"], first["accepted_root_id"]
        )

    def test_a_scope_flip_is_a_real_change(self):
        self._accept(sweep_of(candidate(load("coin98"))), "run-1")
        before = {
            row["canonical_value"]: row["scope_status"]
            for row in self._records("hackenproof:coin98")
        }
        self.assertEqual(before["*.coin98.com"], "out_of_scope")
        flipped = load("coin98")
        flipped["scopes"][2]["out_of_scope"] = False
        ack = self._accept(sweep_of(candidate(flipped)), "run-2")
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(ack["generation"], 2)
        after = {
            row["canonical_value"]: row["scope_status"]
            for row in self._records("hackenproof:coin98")
        }
        self.assertEqual(after["*.coin98.com"], "in_scope")
        self.assertEqual(len(before), len(after))

    def test_a_criticality_change_is_not_a_remove_and_add(self):
        self._accept(sweep_of(candidate(load("coin98"))), "run-1")
        before = self._records("hackenproof:coin98")
        retiered = load("coin98")
        retiered["scopes"][2]["criticality"] = "Medium"
        ack = self._accept(sweep_of(candidate(retiered)), "run-2")
        after = self._records("hackenproof:coin98")
        self.assertEqual(
            sorted(row["record_id"] for row in before),
            sorted(row["record_id"] for row in after),
        )
        self.assertEqual(len(before), len(after))
        tiers = {
            row["provider_provenance"]["provider_target_criticality"]
            for row in after
        }
        self.assertIn("Medium", tiers)
        # The change is visible, and it moved no asset in or out of scope.
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(
            sorted((row["canonical_value"], row["scope_status"]) for row in before),
            sorted((row["canonical_value"], row["scope_status"]) for row in after),
        )

    def test_a_first_ever_unavailable_programme_removes_nothing(self):
        sweep = sweep_of(
            candidate(load("coin98")),
            summarize("okcoin", shadow.OUTCOME_FETCH_FAILED,
                      failure_reason="tool_error"),
        )
        ack = self._accept(sweep, "run-1")
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(ack["accepted_program_count"], 1)
        self.assertIsNone(self._records("hackenproof:okcoin"))
        self.assertEqual(len(self._records("hackenproof:coin98")), 7)

    def test_an_unresolved_discovery_row_removes_nothing(self):
        sweep = sweep_of(candidate(load("coin98")), unresolved=17)
        ack = self._accept(sweep, "run-1")
        self.assertEqual(ack["accepted_program_count"], 1)
        self.assertEqual(sweep["unresolved_discovery"], 17)
        # Coverage gap only: nothing was read, so nothing can have been removed.
        self.assertEqual(self._view()["program_count"], 1)

    def test_a_later_fetch_failure_carries_the_programme_forward(self):
        first = self._accept(
            sweep_of(candidate(load("coin98")), candidate(load("myetherwallet"))),
            "run-1",
        )
        before = self._records("hackenproof:myetherwallet")
        ack = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
            ),
            "run-2",
        )
        # Nothing about the accepted state moved, so no generation was minted.
        self.assertEqual(ack["status"], "UNCHANGED")
        self.assertEqual(ack["generation"], first["generation"])
        self.assertEqual(self._records("hackenproof:myetherwallet"), before)
        self.assertEqual(len(self._records("hackenproof:coin98")), 7)

    def test_a_later_hold_carries_the_programme_forward(self):
        first = self._accept(
            sweep_of(candidate(load("coin98")), candidate(load("myetherwallet"))),
            "run-1",
        )
        before = self._records("hackenproof:myetherwallet")
        ack = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_HELD,
                          hold_reason="scope_out_of_scope_not_boolean"),
            ),
            "run-2",
        )
        self.assertEqual(ack["status"], "UNCHANGED")
        self.assertEqual(ack["generation"], first["generation"])
        self.assertEqual(self._records("hackenproof:myetherwallet"), before)

    def test_the_two_hold_reasons_are_distinct_in_the_bundle(self):
        self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("okcoin", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
                summarize("difx", shadow.OUTCOME_HELD,
                          hold_reason="scope_status_conflict"),
            ),
            "run-1",
        )
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        bundle = holds.read_bundle(self.holds, source_key, "run-1")
        self.assertEqual(len(bundle["current_program_keys"]), 3)
        self.assertEqual(
            {row["provider_program_key"]: (row["reason_code"], row["subreason"])
             for row in bundle["holds"]},
            {
                "hackenproof:okcoin":
                    ("program_unavailable", "provider_declined"),
                "hackenproof:difx":
                    ("program_contract_unsafe", "scope_status_conflict"),
            },
        )
        # Different reasons, identical effect on the accepted view.
        self.assertIsNone(self._records("hackenproof:okcoin"))
        self.assertIsNone(self._records("hackenproof:difx"))

    def test_a_hold_for_an_unproven_key_is_refused(self):
        sweep = sweep_of(candidate(load("coin98")))
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        forged = holds.build_bundle(
            source_key=source_key, run_id="run-1",
            current_program_keys=["hackenproof:coin98"],
            holds=[{"provider_program_key": "hackenproof:never-seen",
                    "reason_code": "program_unavailable",
                    "subreason": "provider_declined"}],
        )
        holds.write_bundle(self.holds, forged)
        with self.assertRaises(Exception) as caught:
            self._accept_with_existing_bundle(sweep, "run-1")
        self.assertIn("held program is not in the source", str(caught.exception))
        self.assertIsNone(self._view())

    def test_an_observation_outside_the_declared_run_is_refused(self):
        sweep = sweep_of(candidate(load("coin98")), candidate(load("myetherwallet")))
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        narrow = holds.build_bundle(
            source_key=source_key, run_id="run-1",
            current_program_keys=["hackenproof:coin98"], holds=[],
        )
        holds.write_bundle(self.holds, narrow)
        with self.assertRaises(Exception) as caught:
            self._accept_with_existing_bundle(sweep, "run-1")
        self.assertIn("outside the declared run", str(caught.exception))
        self.assertIsNone(self._view())

    def test_a_missing_bundle_leaves_the_old_behaviour_untouched(self):
        # No bundle at all: eligibility, view and root are whatever the
        # quarantine/conflict path alone produced, exactly as before.
        sweep = sweep_of(candidate(load("coin98")))
        observation = acc.build_observation(
            sweep, fetched_at="2026-08-21T10:00:00Z",
            store_module=self.store_module,
        )
        accept = __import__("provider_observation_accept")
        with_bundle = accept.program_eligibility_for(observation, bundle=None)
        self.assertEqual(with_bundle["held_program_count"], 0)
        self.assertEqual(with_bundle["eligible_program_count"], 1)
        self.assertEqual(
            with_bundle, accept.program_eligibility_for(observation)
        )

    def test_recovery_with_the_same_content_adds_nothing(self):
        sweep = sweep_of(candidate(load("coin98")), candidate(load("myetherwallet")))
        first = self._accept(sweep, "run-1")
        held = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
            ),
            "run-2",
        )
        self.assertEqual(held["status"], "UNCHANGED")
        recovered = self._accept(copy.deepcopy(sweep), "run-3")
        self.assertEqual(recovered["status"], "UNCHANGED")
        self.assertEqual(recovered["generation"], first["generation"])
        self.assertEqual(len(self._records("hackenproof:myetherwallet")), 6)

    def test_recovery_with_changed_scope_is_compared_to_the_last_accepted(self):
        self._accept(
            sweep_of(candidate(load("coin98")), candidate(load("myetherwallet"))),
            "run-1",
        )
        self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
            ),
            "run-2",
        )
        changed = load("myetherwallet")
        changed["scopes"][5]["out_of_scope"] = False
        ack = self._accept(
            sweep_of(candidate(load("coin98")), candidate(changed)), "run-3"
        )
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(ack["generation"], 2)
        after = {
            row["canonical_value"]: row["scope_status"]
            for row in self._records("hackenproof:myetherwallet")
        }
        self.assertEqual(after["www.mewwallet.com"], "in_scope")
        self.assertEqual(len(self._records("hackenproof:coin98")), 7)

    def test_a_source_wide_hold_still_wins(self):
        # An unattributable problem holds the whole source, and a programme
        # bundle must not be able to talk it back down to programme level.
        import provider_observation_accept as accept

        sweep = sweep_of(candidate(load("coin98")))
        observation = acc.build_observation(
            sweep, fetched_at="2026-08-21T10:00:00Z",
            store_module=self.store_module,
        )
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        bundle = holds.build_bundle(
            source_key=source_key, run_id="run-1",
            current_program_keys=["hackenproof:coin98", "hackenproof:okcoin"],
            holds=[{"provider_program_key": "hackenproof:okcoin",
                    "reason_code": "program_unavailable",
                    "subreason": "provider_declined"}],
        )
        merged = accept.program_eligibility_for(observation, bundle=bundle)
        self.assertEqual(merged["held_program_count"], 1)
        self.assertFalse(merged["source_hold_required"])
        held = dict(merged)
        held["source_hold_required"] = True
        with unittest.mock.patch.object(
            accept, "program_eligibility_for", return_value=held
        ):
            ack = self._accept(sweep, "run-1")
        self.assertEqual(ack["status"], "SOURCE_HELD")
        self.assertIsNone(ack["generation"])

    def test_first_seen_unavailable_needs_no_previous_view(self):
        ack = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("okcoin", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
                summarize("difx", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="http_status_error"),
            ),
            "run-1",
        )
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(ack["accepted_program_count"], 1)
        for key in ("hackenproof:okcoin", "hackenproof:difx"):
            self.assertIsNone(self._records(key))
        self.assertEqual(self._view()["program_count"], 1)

    def test_no_credential_reaches_the_accepted_view(self):
        self._accept(sweep_of(candidate(load("coin98"))), "run-1")
        serialized = json.dumps(self._view(), sort_keys=True).lower()
        for marker in ("x-api-key", "mcp-session", "authorization", "bearer ",
                       "mcp.hackenproof.com"):
            self.assertNotIn(marker, serialized, marker)


SWEEP = pathlib.Path(
    "/home/mich45/.local/state/bb-monitor/hackenproof-shadow/v1/sweep.json"
)


@unittest.skipUnless(
    toolkit_available() and SWEEP.exists(), "sweep artifact or toolkit pin absent"
)
class RealSweep(unittest.TestCase):
    """The persisted 78-programme sweep, accepted end to end."""

    @classmethod
    def setUpClass(cls):
        cls.store_module = acc._load_store()
        cls.sweep = json.loads(SWEEP.read_text(encoding="utf-8"))

    def setUp(self):
        base = tempfile.mkdtemp(prefix="hp-real-", dir=os.path.expanduser("~"))
        os.chmod(base, 0o700)
        self.addCleanup(shutil.rmtree, base, True)
        self.root = os.path.join(base, "store")
        self.holds = os.path.join(base, "holds")
        for path in (self.root, self.holds):
            os.mkdir(path, 0o700)

    def _accept(self, sweep, run_id):
        return acc.accept_sweep(
            self.root, sweep, fetched_at="2026-08-21T10:00:00Z", run_id=run_id,
            program_holds_root=self.holds, store_module=self.store_module,
        )

    def _view(self):
        import provider_observation_accept as accept

        store = self.store_module.FilesystemObservationStore(self.root)
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        current = accept.current_accepted_root(
            accept.read_accepted_roots(store), source_key
        )
        return accept.read_accepted_view(store, current["view"]), current

    def test_the_whole_sweep_accepts_without_a_single_removal(self):
        ack = self._accept(self.sweep, "hp-1")
        self.assertEqual(ack["status"], "ACCEPTED")
        self.assertEqual(ack["accepted_program_count"], 58)
        view, root = self._view()
        self.assertEqual(root["held_program_count"], 20)
        records = [row["record"] for entry in view["programs"]
                   for row in entry["records"]]
        self.assertEqual(len(records), 292)
        self.assertEqual(
            collections.Counter(row["scope_status"] for row in records),
            {"in_scope": 219, "out_of_scope": 73},
        )
        self.assertEqual(
            dict(collections.Counter(row["asset_type"] for row in records)),
            {"host": 71, "url": 100, "mobile_app": 37, "wildcard": 26,
             "repository": 17, "unknown": 41},
        )

    def test_sixteen_unavailable_programmes_are_held_with_zero_records(self):
        self._accept(self.sweep, "hp-1")
        view, _root = self._view()
        accepted = {entry["provider_program_key"] for entry in view["programs"]}
        unavailable = {
            acc.program_key_for(row["provider_program_key"])
            for row in self.sweep["programs"] if row["outcome"] != "CANDIDATE"
        }
        self.assertEqual(len(unavailable), 16)
        self.assertEqual(unavailable & accepted, set())
        _keys, source_key = acc.previously_accepted_keys(
            self.root, store_module=self.store_module
        )
        bundle = holds.read_bundle(self.holds, source_key, "hp-1")
        self.assertEqual(len(bundle["current_program_keys"]), 78)
        self.assertEqual(holds.held_keys_of(bundle), unavailable)

    def test_the_four_blockchain_programmes_are_held_by_quarantine(self):
        self._accept(self.sweep, "hp-1")
        view, _root = self._view()
        accepted = {entry["provider_program_key"] for entry in view["programs"]}
        blocked = {
            "hackenproof:kinza-smart-contracts",
            "hackenproof:metamask-validator-staking-smart-contracts",
            "hackenproof:smardex-smart-contracts",
            "hackenproof:tetu-smart-contracts",
        }
        self.assertEqual(blocked & accepted, set())
        # Holding them withholds every record they own, not only the addresses.
        withheld = sum(
            len(row["program"]["records"]) for row in self.sweep["programs"]
            if row["program"]
            and acc.program_key_for(row["provider_program_key"]) in blocked
        )
        self.assertEqual(withheld, 56)

    def test_a_second_identical_acceptance_changes_nothing(self):
        first = self._accept(self.sweep, "hp-1")
        second = self._accept(copy.deepcopy(self.sweep), "hp-2")
        self.assertEqual(second["status"], "UNCHANGED")
        self.assertEqual(second["generation"], first["generation"])
        self.assertEqual(second["accepted_root_id"], first["accepted_root_id"])

    def test_no_credential_or_provider_prose_reaches_the_accepted_view(self):
        self._accept(self.sweep, "hp-1")
        view, _root = self._view()
        serialized = json.dumps(view, sort_keys=True).lower()
        for marker in ("x-api-key", "mcp-session", "authorization", "bearer ",
                       "mcp.hackenproof.com", "404, message", "not found"):
            self.assertNotIn(marker, serialized, marker)


def _summaries(stream):
    """The command's own lines.

    ``accept_sweep`` runs the reviewed store putter, which prints its own
    persistence ack, so stdout carries more than this command wrote.
    """

    rows = [json.loads(line) for line in stream.getvalue().splitlines()]
    return [row for row in rows if "status" in row]


class ProductionCommand(unittest.TestCase):
    """The acceptance CLI, on the parts that need no store."""

    def test_the_stage_vocabulary_is_closed(self):
        self.assertEqual(
            acc.STAGES,
            (
                "acceptance_failed",
                "arguments_invalid",
                "sweep_provenance_mismatch",
                "source_key_mismatch",
                "sweep_unreadable",
            ),
        )
        with self.assertRaises(acc.HackenProofAcceptError):
            acc.StageError("something_else")

    def test_bad_arguments_never_reach_a_store(self):
        for argv in ([], ["accept"], ["observe"], ["fly"], ["accept", "--sweep", "x"]):
            with self.assertRaises(acc.StageError, msg=argv) as caught:
                acc.build_parser().parse_args(argv)
            self.assertEqual(caught.exception.stage, "arguments_invalid")

    def test_the_run_id_is_the_projects_own(self):
        """Not a HackenProof convention: the shadow cycle's, unchanged."""

        import provider_shadow_cycle as cycle

        self.assertEqual(
            cycle.new_run_id(clock=lambda: 1_755_000_000), "2025-08-12T12-00-00Z"
        )
        run_id = acc.production_run_id()
        self.assertTrue(holds.RUN_ID_RE.match(run_id))
        # Parsing under the shared format is what makes it the shared identity.
        time.strptime(run_id, cycle.RUN_ID_FORMAT)

    def test_fetched_at_comes_from_the_artifact_not_the_clock(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as directory:
            path = os.path.join(directory, "sweep.json")
            with open(path, "wb") as handle:
                handle.write(b"{}")
            os.utime(path, (1_755_000_000, 1_755_000_000))
            first = acc.fetched_at_for(path)
            self.assertEqual(first, "2025-08-12T12:00:00Z")
            self.assertEqual(acc.fetched_at_for(path), first)
        with self.assertRaises(acc.StageError) as caught:
            acc.fetched_at_for(os.path.join(directory, "gone.json"))
        self.assertEqual(caught.exception.stage, "sweep_unreadable")

    def test_an_unreadable_sweep_stops_at_its_own_stage(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as directory:
            path = os.path.join(directory, "sweep.json")
            with open(path, "wb") as handle:
                handle.write(b"not json")
            with self.assertRaises(acc.StageError) as caught:
                acc._read_sweep(path)
            self.assertEqual(caught.exception.stage, "sweep_unreadable")


@unittest.skipUnless(toolkit_available(), "pinned toolkit is not resolvable")
class SourceBinding(unittest.TestCase):
    """Acceptance is bound to one reviewed source key and refuses the rest."""

    @classmethod
    def setUpClass(cls):
        cls.store_module = acc._load_store()
        cls.source_key = cls.store_module._source_key({
            "partition": acc.PARTITION,
            "provider": acc.PROVIDER,
            "source_id": acc.SOURCE_ID,
        })

    def test_the_reviewed_identity_still_hashes_to_the_deployed_key(self):
        self.assertEqual(
            self.source_key,
            "6dab2c9bcbfec23c28c2b4ca8a3d5ad387c8a46b20b86faf9c9e7fc274f8d7fd",
        )
        self.assertEqual(
            acc.verify_source(
                sweep_of(), self.source_key, store_module=self.store_module
            ),
            self.source_key,
        )

    def test_a_sweep_from_another_source_is_refused(self):
        for mutation in ({"provider": "intigriti"}, {"source": "elsewhere"}):
            sweep = dict(sweep_of(), **mutation)
            with self.assertRaises(acc.StageError, msg=mutation) as caught:
                acc.verify_source(
                    sweep, self.source_key, store_module=self.store_module
                )
            self.assertEqual(caught.exception.stage, "sweep_provenance_mismatch")

    def test_a_key_the_service_was_not_bound_to_is_refused(self):
        for expected in (None, "", "f" * 64, self.source_key[:-1] + "0"):
            with self.assertRaises(acc.StageError, msg=expected) as caught:
                acc.verify_source(
                    sweep_of(), expected, store_module=self.store_module
                )
            self.assertEqual(caught.exception.stage, "source_key_mismatch")


@unittest.skipUnless(toolkit_available(), "pinned toolkit is not resolvable")
class ProductionAcceptance(unittest.TestCase):
    """One sweep through the real command, twice."""

    @classmethod
    def setUpClass(cls):
        cls.store_module = acc._load_store()
        acc.toolkit_api(cls.store_module)
        cls.source_key = cls.store_module._source_key({
            "partition": acc.PARTITION,
            "provider": acc.PROVIDER,
            "source_id": acc.SOURCE_ID,
        })

    def setUp(self):
        base = tempfile.mkdtemp(prefix="hp-cli-", dir=os.path.expanduser("~"))
        os.chmod(base, 0o700)
        self.addCleanup(shutil.rmtree, base, True)
        self.root = os.path.join(base, "store")
        self.holds = os.path.join(base, "holds")
        for path in (self.root, self.holds):
            os.mkdir(path, 0o700)
        self.sweep = os.path.join(base, "sweep.json")
        handle = os.open(self.sweep, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(handle, "wb") as stream:
            stream.write(shadow._canonical_bytes(
                sweep_of(candidate(load("myetherwallet")))
            ))

    def _argv(self, run_id):
        return [
            "accept", "--sweep", self.sweep, "--store-root", self.root,
            "--program-holds-root", self.holds,
            "--expect-source-key", self.source_key, "--run-id", run_id,
        ]

    def test_a_first_acceptance_advances_and_a_replay_does_not(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(acc.main(self._argv("run-one")), 0)
            self.assertEqual(acc.main(self._argv("run-two")), 0)
        first, second = _summaries(stream)
        self.assertEqual(first["status"], "ACCEPTED")
        self.assertEqual(first["generation"], 1)
        self.assertEqual(second["status"], "UNCHANGED")
        self.assertEqual(second["generation"], 1)
        self.assertEqual(first["source_key"], self.source_key)
        bundle = holds.read_bundle(self.holds, self.source_key, "run-one")
        self.assertEqual(bundle["run_id"], "run-one")
        self.assertEqual(bundle["current_program_keys"], ["hackenproof:myetherwallet"])

    def test_a_sweep_bound_to_another_key_writes_nothing(self):
        argv = self._argv("run-one")
        argv[argv.index("--expect-source-key") + 1] = "a" * 64
        stream, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(errors):
            self.assertEqual(acc.main(argv), 3)
        self.assertEqual(stream.getvalue(), "")
        self.assertIn("source_key_mismatch", errors.getvalue())
        self.assertEqual(os.listdir(self.holds), [])
        self.assertEqual(os.listdir(self.root), [])

    def test_the_run_id_defaults_to_the_shared_convention(self):
        argv = self._argv("unused")
        del argv[argv.index("--run-id"):]
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(acc.main(argv), 0)
        summary, = _summaries(stream)
        self.assertTrue(holds.RUN_ID_RE.match(summary["run_id"]))
        self.assertIsNotNone(
            holds.read_bundle(self.holds, self.source_key, summary["run_id"])
        )

    def test_the_observe_command_still_builds_an_observation(self):
        with tempfile.TemporaryDirectory(dir=os.path.expanduser("~")) as directory:
            out = os.path.join(directory, "observation.json")
            with contextlib.redirect_stdout(io.StringIO()):
                code = acc.main([
                    "observe", "--sweep", self.sweep,
                    "--fetched-at", "2026-08-21T10:00:00Z", "--out", out,
                ])
            self.assertEqual(code, 0)
            document = json.loads(open(out, "rb").read().decode("utf-8"))
            self.assertEqual(document["result_kind"], "provider_normalization_result")


if __name__ == "__main__":
    unittest.main()
