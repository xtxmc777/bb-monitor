#!/usr/bin/env python3

"""Live-path cutover safety for the provider-neutral gate.  Zero network.

The question these answer is not "does the generic core compute the same
hashes" -- that was settled offline -- but "can the live Bugcrowd delivery
lifecycle run on it, and can the old code still read what it wrote".
"""

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_bugcrowd_reconcile as reconcile  # noqa: E402
import provider_bugcrowd_reconcile_delivery as delivery  # noqa: E402
import provider_delivery_gate as gate  # noqa: E402

KEY = "bugcrowd:https://bugcrowd.com/engagements/acme"
SLUG = "acme"


def witness(value, fact_type, *, old=None, new=None, source="public",
            event="e1"):
    return delivery.witness(
        canonical_program_key=KEY, asset_type="url",
        canonical_asset_value=value, fact_type=fact_type,
        old_scope_status=old, new_scope_status=new, source=source,
        account_alias=None, source_event_id=event,
        program_name="Acme", program_slug=SLUG,
        program_url="https://bugcrowd.com/engagements/acme")


class GateFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-cutover.")
        self.root = Path(self._temporary.name) / "gate"
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def submit(self, item):
        return delivery.submit(self.root, item)

    def deliveries(self):
        return [json.loads(p.read_text())
                for p in sorted(self.root.rglob("deliveries/*/*.json"))]


class LifecycleTests(GateFixture):
    """admit, locking, sequence allocation and persistence are untouched."""

    def test_add_remove_add_is_still_three_occurrences(self):
        for fact_type, old, new, event in (
            (reconcile.FACT_SCOPE_ADDED, None, "in_scope", "e1"),
            (reconcile.FACT_SCOPE_REMOVED, "in_scope", None, "e2"),
            (reconcile.FACT_SCOPE_ADDED, None, "in_scope", "e3"),
        ):
            self.submit(witness("https://a.example", fact_type, old=old,
                                new=new, event=event))
        records = self.deliveries()
        self.assertEqual(len(records), 3)
        self.assertEqual(sorted(r["occurrence_seq"] for r in records), [1, 2, 3])
        self.assertEqual(len({r["semantic_subject_id"] for r in records}), 1)
        self.assertEqual(len({r["occurrence_id"] for r in records}), 3)

    def test_a_repeated_witness_opens_no_second_occurrence(self):
        item = witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                       new="in_scope")
        first = self.submit(item)
        second = self.submit(item)
        self.assertTrue(first["delivery_created"])
        self.assertFalse(second["delivery_created"])
        self.assertEqual(len(self.deliveries()), 1)

    def test_two_sources_witnessing_one_happening_agree(self):
        self.submit(witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                            new="in_scope", source="public", event="e1"))
        auth = delivery.witness(
            canonical_program_key=KEY, asset_type="url",
            canonical_asset_value="https://a.example",
            fact_type=reconcile.FACT_SCOPE_ADDED, old_scope_status=None,
            new_scope_status="in_scope", source="auth",
            account_alias="shadow-a", source_event_id="e2",
            program_name="Acme", program_slug=SLUG,
            program_url="https://bugcrowd.com/engagements/acme")
        self.submit(auth)
        self.assertEqual(len(self.deliveries()), 1)

    def test_a_new_occurrence_lands_pending(self):
        self.submit(witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                            new="in_scope"))
        self.assertEqual(self.deliveries()[0]["status"],
                         delivery.STATUS_PENDING)

    def test_a_non_deliverable_submission_creates_no_pending_record(self):
        decision = delivery.submit(
            self.root, witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                               new="in_scope"), deliverable=False)
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(self.deliveries(), [])

    def test_the_generic_core_writes_no_second_ledger(self):
        self.submit(witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                            new="in_scope"))
        directories = sorted(p.name for p in self.root.rglob("*")
                             if p.is_dir() and p.parent.name == "v1")
        self.assertEqual(directories, ["deliveries", "subjects"])
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ["v1"])

    def test_identity_matches_the_generic_core_exactly(self):
        self.submit(witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                            new="in_scope"))
        record = self.deliveries()[0]
        built = gate.fact(provider=gate.PROVIDER_BUGCROWD,
                          canonical_program_key=record["canonical_program_key"],
                          asset_type=record["asset_type"],
                          canonical_value=record["canonical_asset_value"],
                          fact_type=record["fact_type"],
                          old_state=record["old_scope_status"],
                          new_state=record["new_scope_status"])
        subject = gate.semantic_subject_id(built)
        signature = gate.transition_signature(built)
        self.assertEqual(record["semantic_subject_id"], subject)
        self.assertEqual(record["transition_signature"], signature)
        self.assertEqual(record["occurrence_id"],
                         gate.occurrence_id(subject, record["occurrence_seq"],
                                            signature))


class DualComputeTests(unittest.TestCase):
    """Divergence must fail closed, not silently prefer a side."""

    def item(self):
        return reconcile.fact(
            canonical_key=KEY, asset_type="url",
            canonical_value="https://a.example",
            fact_type=reconcile.FACT_SCOPE_ADDED, new_status="in_scope",
            source="public")

    def test_the_legacy_algorithm_is_still_computed(self):
        item = self.item()
        self.assertEqual(reconcile._legacy_semantic_subject_id(item),
                         reconcile.semantic_subject_id(item))

    def test_a_subject_divergence_fails_closed(self):
        item = self.item()
        original = gate.semantic_subject_id
        gate.semantic_subject_id = lambda _fact: "0" * 64
        try:
            with self.assertRaises(reconcile.ReconcileError):
                reconcile.semantic_subject_id(item)
        finally:
            gate.semantic_subject_id = original

    def test_an_occurrence_divergence_fails_closed(self):
        original = gate.occurrence_id
        gate.occurrence_id = lambda *_args: "0" * 64
        try:
            with self.assertRaises(reconcile.ReconcileError):
                reconcile.occurrence_id("subject", 1, "signature")
        finally:
            gate.occurrence_id = original

    def test_a_divergence_creates_no_occurrence(self):
        with tempfile.TemporaryDirectory(prefix="bb-diverge.") as temporary:
            root = Path(temporary) / "gate"
            root.mkdir(mode=0o700)
            original = gate.semantic_subject_id
            gate.semantic_subject_id = lambda _fact: "0" * 64
            try:
                # The delivery module loads its own private copy of the
                # reconcile module, so its exception class is a distinct
                # object; both derive from ValueError.
                with self.assertRaises(ValueError):
                    delivery.submit(root, witness("https://a.example",
                                                  reconcile.FACT_SCOPE_ADDED,
                                                  new="in_scope"))
            finally:
                gate.semantic_subject_id = original
            self.assertEqual(list(root.rglob("deliveries/*/*.json")), [])


class RollbackTests(GateFixture):
    """The pre-cutover code must still read what the cutover code wrote."""

    def previous_module(self):
        """Load the pre-cutover reconcile module beside the current one."""

        source = (Path(reconcile.__file__).read_text(encoding="utf-8")
                  .replace("import provider_delivery_gate as _gate\n", ""))
        # Restore the pre-cutover bodies: no delegation, no comparison.
        source = source.replace(
            "    legacy = _legacy_semantic_subject_id(item)\n"
            "    generic = _gate.semantic_subject_id(item)\n"
            "    if legacy != generic:\n"
            "        raise ReconcileError(\"subject identity diverged from the generic core\")\n"
            "    return generic",
            "    return _legacy_semantic_subject_id(item)")
        source = source.replace(
            "    legacy = hashlib.sha256(_canonical_bytes(key)).hexdigest()\n"
            "    generic = _gate.transition_signature(item)\n"
            "    if legacy != generic:\n"
            "        raise ReconcileError(\"transition signature diverged from the generic core\")\n"
            "    return generic",
            "    return hashlib.sha256(_canonical_bytes(key)).hexdigest()")
        source = source.replace(
            "    generic = _gate.occurrence_id(subject_id, occurrence_seq, signature)\n"
            "    if legacy != generic:\n"
            "        raise ReconcileError(\"occurrence identity diverged from the generic core\")\n"
            "    return generic",
            "    return legacy")
        path = Path(self._temporary.name) / "previous_reconcile.py"
        path.write_text(source, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("previous_reconcile", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_the_previous_code_reproduces_cutover_written_identities(self):
        for fact_type, old, new, event in (
            (reconcile.FACT_SCOPE_ADDED, None, "in_scope", "e1"),
            (reconcile.FACT_SCOPE_REMOVED, "in_scope", None, "e2"),
            (reconcile.FACT_SCOPE_ADDED, None, "in_scope", "e3"),
        ):
            self.submit(witness("https://a.example", fact_type, old=old,
                                new=new, event=event))
        previous = self.previous_module()
        records = self.deliveries()
        self.assertEqual(len(records), 3)
        for record in records:
            item = previous.fact(
                canonical_key=record["canonical_program_key"],
                asset_type=record["asset_type"],
                canonical_value=record["canonical_asset_value"],
                fact_type=record["fact_type"],
                old_status=record["old_scope_status"],
                new_status=record["new_scope_status"],
                source=record["first_source"])
            subject = previous.semantic_subject_id(item)
            signature = previous.transition_signature(item)
            self.assertEqual(record["semantic_subject_id"], subject)
            self.assertEqual(record["transition_signature"], signature)
            self.assertEqual(
                record["occurrence_id"],
                previous.occurrence_id(subject, record["occurrence_seq"],
                                       signature))

    def test_the_previous_code_continues_the_sequence(self):
        """Rollback mid-history must not restart or duplicate a sequence."""

        self.submit(witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                            new="in_scope"))
        record = self.deliveries()[0]
        previous = self.previous_module()
        item = previous.fact(
            canonical_key=record["canonical_program_key"], asset_type="url",
            canonical_value=record["canonical_asset_value"],
            fact_type=previous.FACT_SCOPE_REMOVED, old_status="in_scope",
            source="public")
        subject = previous.semantic_subject_id(item)
        self.assertEqual(subject, record["semantic_subject_id"])
        following = previous.occurrence_id(
            subject, record["occurrence_seq"] + 1,
            previous.transition_signature(item))
        self.assertNotEqual(following, record["occurrence_id"])

    def test_the_delivery_record_schema_is_unchanged(self):
        self.submit(witness("https://a.example", reconcile.FACT_SCOPE_ADDED,
                            new="in_scope"))
        self.assertEqual(set(self.deliveries()[0]),
                         set(delivery.DELIVERY_FIELDS))


class IntigritiIsolationTests(unittest.TestCase):
    def test_no_intigriti_occurrence_can_reach_the_bugcrowd_gate(self):
        with self.assertRaises(reconcile.ReconcileError):
            reconcile.fact(canonical_key="intigriti:x", asset_type="Url",
                           canonical_value="https://a.example",
                           fact_type=reconcile.FACT_SCOPE_ADDED,
                           new_status="in_scope", source="account")

    def test_the_bugcrowd_source_vocabulary_is_unchanged(self):
        self.assertEqual(reconcile.SOURCES, ("auth", "public"))

    def test_the_delivery_module_never_imports_intigriti(self):
        text = Path(delivery.__file__).read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines()
                         if not line.lstrip().startswith("#"))
        self.assertNotIn("intigriti", code.lower())


if __name__ == "__main__":
    unittest.main()
