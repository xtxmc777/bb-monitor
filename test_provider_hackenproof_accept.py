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

import copy
import json
import os
import pathlib
import shutil
import tempfile
import unittest

import provider_hackenproof_accept as acc
import provider_hackenproof_first_party as adapter
import provider_hackenproof_shadow as shadow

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
        return acc.build_inputs(
            sweep, canonical=self.canonical, base=self.base
        )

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
        self.root = tempfile.mkdtemp(prefix="hp-accept-", dir=os.path.expanduser("~"))
        os.chmod(self.root, 0o700)
        self.addCleanup(shutil.rmtree, self.root, True)

    def _accept(self, sweep, run_id):
        return acc.accept_sweep(
            self.root, sweep, fetched_at="2026-08-21T10:00:00Z", run_id=run_id,
            store_module=self.store_module,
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

    def test_a_later_fetch_failure_refuses_rather_than_removing(self):
        self._accept(
            sweep_of(candidate(load("coin98")), candidate(load("myetherwallet"))),
            "run-1",
        )
        before = self._view()
        ack = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
            ),
            "run-2",
        )
        self.assertEqual(ack["status"], acc.ACCEPT_REFUSED_CARRY_FORWARD)
        self.assertEqual(ack["blocked_program_keys"], ["hackenproof:myetherwallet"])
        # Nothing moved: the previous accepted view is exactly where it was.
        self.assertEqual(self._view(), before)
        self.assertEqual(len(self._records("hackenproof:myetherwallet")), 6)

    def test_a_later_hold_refuses_rather_than_removing(self):
        self._accept(
            sweep_of(candidate(load("coin98")), candidate(load("myetherwallet"))),
            "run-1",
        )
        before = self._view()
        ack = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_HELD,
                          hold_reason="scope_out_of_scope_not_boolean"),
            ),
            "run-2",
        )
        self.assertEqual(ack["status"], acc.ACCEPT_REFUSED_CARRY_FORWARD)
        self.assertEqual(self._view(), before)
        self.assertEqual(len(self._records("hackenproof:myetherwallet")), 6)

    def test_recovery_with_the_same_content_adds_nothing(self):
        sweep = sweep_of(candidate(load("coin98")), candidate(load("myetherwallet")))
        first = self._accept(sweep, "run-1")
        blocked = self._accept(
            sweep_of(
                candidate(load("coin98")),
                summarize("myetherwallet", shadow.OUTCOME_FETCH_FAILED,
                          failure_reason="tool_error"),
            ),
            "run-2",
        )
        self.assertEqual(blocked["status"], acc.ACCEPT_REFUSED_CARRY_FORWARD)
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

    def test_no_credential_reaches_the_accepted_view(self):
        self._accept(sweep_of(candidate(load("coin98"))), "run-1")
        serialized = json.dumps(self._view(), sort_keys=True).lower()
        for marker in ("x-api-key", "mcp-session", "authorization", "bearer ",
                       "mcp.hackenproof.com"):
            self.assertNotIn(marker, serialized, marker)


if __name__ == "__main__":
    unittest.main()
