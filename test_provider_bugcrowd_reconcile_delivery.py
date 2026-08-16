#!/usr/bin/env python3

"""Offline tests for the shared occurrence delivery gate (2A-2d.2a).

No network, no Telegram, no live stream: the transport is injected and every
crash is simulated by simply not performing the next step.
"""

import json
import multiprocessing
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_bugcrowd_reconcile as rec  # noqa: E402
import provider_bugcrowd_reconcile_delivery as gate  # noqa: E402


ACCOUNT = "bugcrowd-a"
OTHER_ACCOUNT = "bugcrowd-b"
SLUG = "Acme-MBB-OG"
KEY = f"bugcrowd:{SLUG.lower()}"
PROVIDER_KEY = f"bugcrowd:https://bugcrowd.com/engagements/{SLUG}"
ASSET = "https://a.example.com"


def auth_witness(fact_type=rec.FACT_SCOPE_ADDED, value=ASSET, account=ACCOUNT,
                 asset_type="url", program=PROVIDER_KEY, event_id="a" * 64):
    return gate.witness(
        canonical_program_key=rec.canonical_program_key(program),
        asset_type=asset_type, canonical_asset_value=value,
        fact_type=fact_type, source=rec.SOURCE_AUTH,
        old_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_REMOVED else None,
        new_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_ADDED else None,
        source_event_id=event_id, source_generation="s" * 64,
        account_alias=account, program_name="Acme Corp", program_slug="acme-mbb-og",
        program_url=f"https://bugcrowd.com/engagements/{SLUG}",
    )


def public_witness(fact_type=rec.FACT_SCOPE_ADDED, value=ASSET,
                   asset_type="url", program=PROVIDER_KEY, event_id="p" * 64):
    return gate.witness(
        canonical_program_key=rec.canonical_program_key(program),
        asset_type=asset_type, canonical_asset_value=value,
        fact_type=fact_type, source=rec.SOURCE_PUBLIC,
        old_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_REMOVED else None,
        new_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_ADDED else None,
        source_event_id=event_id, source_generation=4,
        program_name="Acme Corporation", program_slug="acme-mbb-og",
        program_url=f"https://bugcrowd.com/engagements/{SLUG}",
    )


class Sender:
    def __init__(self, raises=None):
        self.raises = raises
        self.calls = []

    def __call__(self, record):
        self.calls.append(record)
        if self.raises is not None:
            raise self.raises


def _submit_in_child(root, payload):
    gate.submit(root, json.loads(payload))


def _crash_after_recovery(root, payload):
    """Dies while writing the subject state that recovery just reconstructed."""

    def die(*_args, **_kwargs):
        os._exit(0)

    gate.write_subject = die
    gate.submit(root, json.loads(payload))
    os._exit(17)


def _crash_after_pending(root, payload):
    """A real process that dies exactly between the two durable writes."""

    def die(*_args, **_kwargs):
        os._exit(0)

    gate.write_subject = die
    gate.submit(root, json.loads(payload))
    os._exit(17)   # never reached; a non-zero code would betray the fixture


class GateFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "reconcile-delivery"

    def subject_state(self, item=None):
        item = item or auth_witness()
        subject_id = rec.semantic_subject_id(gate.as_fact(item))
        return gate.read_subject(self.root, subject_id)

    def deliveries(self):
        directory = self.root / gate.STATE_NAMESPACE / gate.DELIVERY_DIRECTORY
        if not directory.is_dir():
            return []
        return [json.loads(p.read_text()) for p in sorted(directory.glob("*/*.json"))]

    def assert_unique_sequences(self):
        """(subject, occurrence_seq) identifies at most one durable occurrence."""

        directory = self.root / gate.STATE_NAMESPACE / gate.DELIVERY_DIRECTORY
        seen = set()
        for path in sorted(directory.glob("*/*.json")) if directory.is_dir() else []:
            record = json.loads(path.read_text())
            pair = (record["semantic_subject_id"], record["occurrence_seq"])
            self.assertNotIn(pair, seen)
            seen.add(pair)
            # The filesystem name and the record must agree, or the pair could
            # be forged by writing under a different name.
            self.assertEqual(path.parent.name, record["semantic_subject_id"])
            self.assertEqual(int(path.stem), record["occurrence_seq"])
            self.assertEqual(
                record["occurrence_id"],
                rec.occurrence_id(
                    record["semantic_subject_id"], record["occurrence_seq"],
                    record["transition_signature"],
                ),
            )
        return seen


class AdapterTestCase(GateFixture):
    def test_a_public_scope_change_yields_one_witness_per_asset(self):
        event = {
            "assets_added": [
                {"asset_type": "url", "canonical_value": ASSET,
                 "scope_status": "in_scope", "record_id": "r1"},
                {"asset_type": "wildcard", "canonical_value": "*.b.example.com",
                 "scope_status": "in_scope", "record_id": "r2"},
            ],
            "assets_removed": [
                {"asset_type": "url", "canonical_value": "https://c.example.com",
                 "scope_status": "out_of_scope", "record_id": "r3"},
            ],
            "event_type": "PROGRAM_CHANGED",
            "program_name": "Acme Corp",
            "program_slug": "acme-mbb-og",
            "program_url": f"https://bugcrowd.com/engagements/{SLUG}",
            "provider_program_key": PROVIDER_KEY,
        }
        witnesses = gate.witnesses_from_public_event(event, source_event_id="e1")
        self.assertEqual(len(witnesses), 3)
        self.assertEqual({w["canonical_program_key"] for w in witnesses}, {KEY})
        added = [w for w in witnesses if w["fact_type"] == rec.FACT_SCOPE_ADDED]
        removed = [w for w in witnesses if w["fact_type"] == rec.FACT_SCOPE_REMOVED]
        self.assertEqual(len(added), 2)
        self.assertEqual(removed[0]["old_scope_status"], "out_of_scope")
        self.assertIsNone(removed[0]["new_scope_status"])
        self.assertIsNone(added[0]["account_alias"])

    def test_public_program_events_are_not_eligible(self):
        for event_type in ("PROGRAM_ADDED", "PROGRAM_REMOVED"):
            event = {
                "assets_added": [], "assets_removed": [],
                "event_type": event_type, "provider_program_key": PROVIDER_KEY,
            }
            self.assertEqual(gate.witnesses_from_public_event(event), [])

    def test_a_non_bugcrowd_program_key_is_never_bridged(self):
        event = {
            "assets_added": [
                {"asset_type": "url", "canonical_value": ASSET,
                 "scope_status": "in_scope"}
            ],
            "assets_removed": [], "event_type": "PROGRAM_CHANGED",
            "provider_program_key": "hackerone:acme",
        }
        self.assertEqual(gate.witnesses_from_public_event(event), [])

    def test_an_uncanonicalized_asset_row_is_skipped_not_guessed(self):
        event = {
            "assets_added": [
                {"asset_type": "url", "canonical_value": None, "record_id": "r"},
                {"asset_type": "url", "canonical_value": ASSET,
                 "scope_status": "in_scope"},
            ],
            "assets_removed": [], "event_type": "PROGRAM_CHANGED",
            "provider_program_key": PROVIDER_KEY,
        }
        self.assertEqual(len(gate.witnesses_from_public_event(event)), 1)

    def test_an_auth_scope_event_yields_exactly_one_witness(self):
        event = {
            "account_alias": ACCOUNT,
            "asset_canonical_value": ASSET,
            "asset_type": "url",
            "event_type": "AUTH_SCOPE_ADDED",
            "new_scope_status": "in_scope",
            "old_scope_status": None,
            "program_name": "Acme Corp",
            "program_slug": "acme-mbb-og",
            "program_url": "https://bugcrowd.com/x",
            "provider_program_key": PROVIDER_KEY,
            "to_semantic_sha256": "s" * 64,
        }
        witnesses = gate.witnesses_from_auth_event(event, source_event_id="e2")
        self.assertEqual(len(witnesses), 1)
        self.assertEqual(witnesses[0]["account_alias"], ACCOUNT)
        self.assertEqual(witnesses[0]["canonical_program_key"], KEY)

    def test_j_an_auth_status_change_yields_no_witness_at_all(self):
        event = {
            "account_alias": ACCOUNT, "asset_canonical_value": ASSET,
            "asset_type": "url", "event_type": "AUTH_SCOPE_STATUS_CHANGED",
            "new_scope_status": "out_of_scope", "old_scope_status": "in_scope",
            "provider_program_key": PROVIDER_KEY,
        }
        self.assertEqual(gate.witnesses_from_auth_event(event), [])

    def test_a_status_change_witness_bypasses_the_gate_defensively(self):
        item = gate.witness(
            canonical_program_key=KEY, asset_type="url",
            canonical_asset_value=ASSET,
            fact_type=rec.FACT_SCOPE_STATUS_CHANGED,
            old_scope_status="in_scope", new_scope_status="out_of_scope",
            source=rec.SOURCE_AUTH, account_alias=ACCOUNT,
        )
        decision = gate.submit(self.root, item)
        self.assertEqual(decision["outcome"], gate.OUTCOME_BYPASSED)
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(self.deliveries(), [])

    def test_two_spellings_of_one_program_reach_one_subject(self):
        left = auth_witness(program=PROVIDER_KEY)
        right = public_witness(
            program="bugcrowd:https://bugcrowd.com/engagements/acme-mbb-og"
        )
        self.assertEqual(
            rec.semantic_subject_id(gate.as_fact(left)),
            rec.semantic_subject_id(gate.as_fact(right)),
        )

    def test_a_witness_never_carries_text_or_credentials(self):
        text = (ROOT / "provider_bugcrowd_reconcile_delivery.py").read_text(
            encoding="utf-8"
        )
        for forbidden in ("cookie", "Authorization", "session", "TELEGRAM",
                          "TG_ASSETS", "TG_PROGRAMS", "api.telegram.org",
                          "urllib", "message_text"):
            self.assertNotIn(forbidden, text)

    def test_an_auth_witness_needs_an_account_and_a_public_one_refuses_it(self):
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.witness(canonical_program_key=KEY, asset_type="url",
                         canonical_asset_value=ASSET,
                         fact_type=rec.FACT_SCOPE_ADDED,
                         source=rec.SOURCE_AUTH, new_scope_status="in_scope")
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.witness(canonical_program_key=KEY, asset_type="url",
                         canonical_asset_value=ASSET,
                         fact_type=rec.FACT_SCOPE_ADDED,
                         source=rec.SOURCE_PUBLIC, account_alias=ACCOUNT,
                         new_scope_status="in_scope")


class CrossSourceTestCase(GateFixture):
    def test_a_auth_first_public_second_is_one_occurrence_one_delivery(self):
        first = gate.submit(self.root, auth_witness())
        second = gate.submit(self.root, public_witness())
        self.assertEqual(first["outcome"], gate.OUTCOME_DELIVERABLE)
        self.assertTrue(first["delivery_created"])
        self.assertEqual(second["outcome"], gate.OUTCOME_WITNESSED)
        self.assertFalse(second["delivery_created"])
        self.assertEqual(first["occurrence_id"], second["occurrence_id"])
        self.assertEqual(len(self.deliveries()), 1)
        state = self.subject_state()
        self.assertEqual(state["witnessed_sources"], ["auth", "public"])
        self.assertEqual(state["occurrence_seq"], 1)

    def test_b_public_first_auth_second_behaves_the_same(self):
        first = gate.submit(self.root, public_witness())
        second = gate.submit(self.root, auth_witness())
        self.assertTrue(first["delivery_created"])
        self.assertFalse(second["delivery_created"])
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.subject_state()["witnessed_sources"],
                         ["auth", "public"])

    def test_the_first_witness_owns_the_display_text(self):
        gate.submit(self.root, auth_witness())
        gate.submit(self.root, public_witness())
        record = self.deliveries()[0]
        self.assertEqual(record["program_name"], "Acme Corp")
        self.assertEqual(record["first_source"], rec.SOURCE_AUTH)
        self.assertEqual(record["first_source_event_id"], "a" * 64)

    def test_g_add_remove_add_produces_three_deliveries(self):
        sequence = [
            auth_witness(rec.FACT_SCOPE_ADDED),
            public_witness(rec.FACT_SCOPE_ADDED),
            auth_witness(rec.FACT_SCOPE_REMOVED),
            public_witness(rec.FACT_SCOPE_REMOVED),
            auth_witness(rec.FACT_SCOPE_ADDED),
            public_witness(rec.FACT_SCOPE_ADDED),
        ]
        decisions = [gate.submit(self.root, item) for item in sequence]
        created = [d for d in decisions if d["delivery_created"]]
        self.assertEqual(len(created), 3)
        self.assertEqual(len(self.deliveries()), 3)
        self.assertEqual(self.subject_state()["occurrence_seq"], 3)
        self.assertEqual(
            sorted(r["occurrence_seq"] for r in self.deliveries()), [1, 2, 3]
        )

    def test_a_late_matching_signature_after_the_opposite_opens_a_new_one(self):
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_ADDED))
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_REMOVED))
        late = gate.submit(self.root, public_witness(rec.FACT_SCOPE_ADDED))
        self.assertTrue(late["delivery_created"])
        self.assertEqual(self.subject_state()["occurrence_seq"], 3)

    def test_two_accounts_share_the_occurrence(self):
        gate.submit(self.root, auth_witness(account=ACCOUNT))
        second = gate.submit(self.root, auth_witness(account=OTHER_ACCOUNT))
        self.assertFalse(second["delivery_created"])
        self.assertEqual(
            self.subject_state()["witnessed_accounts"], [ACCOUNT, OTHER_ACCOUNT]
        )

    def test_different_assets_and_programs_stay_independent(self):
        gate.submit(self.root, auth_witness(value=ASSET))
        gate.submit(self.root, auth_witness(value="https://b.example.com"))
        gate.submit(
            self.root,
            auth_witness(program="bugcrowd:https://bugcrowd.com/engagements/other"),
        )
        self.assertEqual(len(self.deliveries()), 3)
        subjects = self.root / gate.STATE_NAMESPACE / gate.SUBJECT_DIRECTORY
        self.assertEqual(len(list(subjects.glob("*.json"))), 3)


class ConcurrencyTestCase(GateFixture):
    def test_c_concurrent_admission_increments_the_sequence_exactly_once(self):
        """Eight processes, one occurrence.  The lock is the whole answer."""

        gate._secure_directory(self.root)
        payload = json.dumps(auth_witness())
        context = multiprocessing.get_context("fork")
        workers = [
            context.Process(target=_submit_in_child, args=(self.root, payload))
            for _ in range(8)
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual([w.exitcode for w in workers], [0] * 8)
        self.assertEqual(self.subject_state()["occurrence_seq"], 1)
        self.assertEqual(len(self.deliveries()), 1)

    def test_c_concurrent_admission_from_both_sources_delivers_once(self):
        gate._secure_directory(self.root)
        context = multiprocessing.get_context("fork")
        payloads = [json.dumps(auth_witness()), json.dumps(public_witness())] * 4
        workers = [
            context.Process(target=_submit_in_child, args=(self.root, p))
            for p in payloads
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual([w.exitcode for w in workers], [0] * 8)
        self.assertEqual(self.subject_state()["occurrence_seq"], 1)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(
            self.subject_state()["witnessed_sources"], ["auth", "public"]
        )

    def test_the_lock_is_a_file_lock_not_a_process_local_mutex(self):
        text = (ROOT / "provider_bugcrowd_reconcile_delivery.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("fcntl.flock", text)
        self.assertNotIn("threading.Lock", text)


class CrashSafetyTestCase(GateFixture):
    def test_d_a_crash_after_pending_before_send_is_retried(self):
        gate.submit(self.root, auth_witness())
        # The process died here: PENDING exists, nothing was sent.
        self.assertEqual(len(gate.pending_deliveries(self.root)), 1)
        sender = Sender()
        summary, failures = gate.drain(self.root, sender)
        self.assertEqual(summary, {"failed": 0, "pending": 0, "sent": 1})
        self.assertEqual(failures, [])
        self.assertEqual(len(sender.calls), 1)
        self.assertEqual(gate.pending_deliveries(self.root), [])

    def test_d_a_retry_needs_no_new_provider_change(self):
        gate.submit(self.root, auth_witness())
        broken = Sender(raises=OSError("refused"))
        summary, failures = gate.drain(self.root, broken)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(len(failures), 1)
        # No further witness, no further observation: just drain again.
        working = Sender()
        summary, _ = gate.drain(self.root, working)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(working.calls), 1)

    def test_e_an_ack_then_crash_costs_exactly_one_duplicate(self):
        """At-least-once, stated rather than pretended away."""

        gate.submit(self.root, auth_witness())
        outstanding = gate.pending_deliveries(self.root)
        sender = Sender()
        sender(outstanding[0])          # Telegram acknowledged...
        # ...and the process died before mark_sent. Nothing was persisted.
        self.assertEqual(len(gate.pending_deliveries(self.root)), 1)
        summary, _ = gate.drain(self.root, sender)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(sender.calls), 2)   # the documented duplicate

    def test_f_a_restart_after_sent_never_resends(self):
        gate.submit(self.root, auth_witness())
        gate.drain(self.root, Sender())
        again = Sender()
        summary, _ = gate.drain(self.root, again)
        self.assertEqual(summary, {"failed": 0, "pending": 0, "sent": 0})
        self.assertEqual(again.calls, [])

    def test_a_second_witness_after_sent_does_not_reopen_delivery(self):
        gate.submit(self.root, auth_witness())
        gate.drain(self.root, Sender())
        decision = gate.submit(self.root, public_witness())
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(gate.pending_deliveries(self.root), [])
        self.assertEqual(self.deliveries()[0]["status"], gate.STATUS_SENT)
        self.assertEqual(
            self.subject_state()["witnessed_sources"], ["auth", "public"]
        )

    def test_sent_is_never_written_before_the_send(self):
        gate.submit(self.root, auth_witness())
        seen = []

        def observer(record):
            seen.append(
                gate.read_delivery(
                    self.root, record["semantic_subject_id"],
                    record["occurrence_seq"],
                )["status"]
            )

        gate.drain(self.root, observer)
        self.assertEqual(seen, [gate.STATUS_PENDING])

    def test_the_gate_holds_no_transport_of_its_own(self):
        self.assertFalse(hasattr(gate, "send_message"))
        with self.assertRaises(TypeError):
            gate.drain(self.root)


class SourceFailureTestCase(GateFixture):
    def test_h_i_a_source_failure_produces_no_witness_and_no_change(self):
        gate.submit(self.root, auth_witness())
        before = (self.subject_state(), self.deliveries())
        # A failed public cycle and a failed auth collection both mean exactly
        # one thing here: no witness was submitted.
        self.assertEqual(gate.witnesses_from_public_event({"event_type": "X"}), [])
        self.assertEqual(gate.witnesses_from_auth_event({"event_type": "X"}), [])
        self.assertEqual((self.subject_state(), self.deliveries()), before)

    def test_a_failure_never_closes_an_occurrence_or_flips_the_state(self):
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_ADDED))
        state = self.subject_state()
        self.assertEqual(state["state"], rec.SUBJECT_PRESENT)
        gate.drain(self.root, Sender(raises=OSError("down")))
        after = self.subject_state()
        self.assertEqual(after["state"], rec.SUBJECT_PRESENT)
        self.assertEqual(after["occurrence_seq"], 1)
        self.assertEqual(len(gate.pending_deliveries(self.root)), 1)


class BootstrapTestCase(GateFixture):
    def history(self):
        return [
            auth_witness(rec.FACT_SCOPE_ADDED),
            public_witness(rec.FACT_SCOPE_ADDED),
            auth_witness(rec.FACT_SCOPE_ADDED, value="https://b.example.com",
                         event_id="b" * 64),
        ]

    def test_bootstrap_without_evidence_claims_nothing_was_delivered(self):
        summary = gate.bootstrap(self.root, self.history())
        self.assertEqual(summary["sends"], 0)
        self.assertEqual(summary["occurrences"], 2)
        self.assertEqual(summary["subjects"], 2)
        self.assertEqual(summary["witnessed_both"], 1)
        self.assertEqual(summary["proven_sent"], 0)
        self.assertEqual(summary["baselined_without_delivery"], 2)
        self.assertEqual(summary["pending"], 0)
        self.assertEqual(gate.pending_deliveries(self.root), [])
        self.assertEqual(
            {r["status"] for r in self.deliveries()}, {gate.STATUS_BASELINED}
        )

    def test_bootstrap_marks_sent_only_what_a_source_ledger_proves(self):
        proven = {"a" * 64}

        def delivered(item):
            return item["source_event_id"] in proven

        summary = gate.bootstrap(self.root, self.history(), delivered=delivered)
        self.assertEqual(summary["proven_sent"], 1)
        self.assertEqual(summary["baselined_without_delivery"], 1)
        self.assertEqual(summary["sends"], 0)
        self.assertEqual(
            sorted(r["status"] for r in self.deliveries()),
            [gate.STATUS_BASELINED, gate.STATUS_SENT],
        )

    def test_a_late_witness_of_a_baselined_occurrence_sends_nothing(self):
        gate.bootstrap(self.root, [auth_witness(rec.FACT_SCOPE_ADDED)])
        decision = gate.submit(self.root, public_witness(rec.FACT_SCOPE_ADDED))
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(gate.pending_deliveries(self.root), [])
        record = self.deliveries()[0]
        self.assertEqual(record["status"], gate.STATUS_BASELINED)
        self.assertEqual(
            self.subject_state()["witnessed_sources"], ["auth", "public"]
        )

    def test_baselined_is_distinguishable_from_actually_delivered(self):
        self.assertNotEqual(gate.STATUS_BASELINED, gate.STATUS_SENT)
        self.assertIn(gate.STATUS_BASELINED, gate.DELIVERY_STATUSES)
        text = (ROOT / "provider_bugcrowd_reconcile_delivery.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("It is not SENT", text)

    def test_a_historical_recurrence_keeps_every_occurrence(self):
        history = [
            auth_witness(rec.FACT_SCOPE_ADDED),
            auth_witness(rec.FACT_SCOPE_REMOVED),
            auth_witness(rec.FACT_SCOPE_ADDED),
        ]
        summary = gate.bootstrap(self.root, history)
        self.assertEqual(summary["occurrences"], 3)
        self.assertEqual(self.subject_state()["occurrence_seq"], 3)
        self.assertEqual(
            sorted(r["occurrence_seq"] for r in self.deliveries()), [1, 2, 3]
        )

    def test_after_bootstrap_a_duplicate_witness_sends_nothing(self):
        gate.bootstrap(self.root, self.history())
        decision = gate.submit(self.root, public_witness(rec.FACT_SCOPE_ADDED))
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(gate.pending_deliveries(self.root), [])

    def test_a_new_transition_after_baselining_is_never_suppressed(self):
        gate.bootstrap(self.root, [auth_witness(rec.FACT_SCOPE_ADDED)])
        decision = gate.submit(self.root, auth_witness(rec.FACT_SCOPE_REMOVED))
        self.assertTrue(decision["delivery_created"])
        self.assertEqual(self.subject_state()["occurrence_seq"], 2)
        outstanding = gate.pending_deliveries(self.root)
        self.assertEqual(len(outstanding), 1)
        self.assertEqual(outstanding[0]["occurrence_seq"], 2)

    def test_drain_never_touches_sent_or_baselined_records(self):
        gate.bootstrap(self.root, self.history())
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_REMOVED))
        sender = Sender()
        gate.drain(self.root, sender)
        gate.drain(self.root, sender)
        self.assertEqual(len(sender.calls), 1)
        self.assertEqual(
            sender.calls[0]["fact_type"], rec.FACT_SCOPE_REMOVED
        )
        statuses = sorted(r["status"] for r in self.deliveries())
        self.assertEqual(
            statuses,
            [gate.STATUS_BASELINED, gate.STATUS_BASELINED, gate.STATUS_SENT],
        )

    def test_after_bootstrap_a_genuinely_new_transition_sends_once(self):
        gate.bootstrap(self.root, self.history())
        decision = gate.submit(self.root, auth_witness(rec.FACT_SCOPE_REMOVED))
        self.assertTrue(decision["delivery_created"])
        outstanding = gate.pending_deliveries(self.root)
        self.assertEqual(len(outstanding), 1)
        sender = Sender()
        gate.drain(self.root, sender)
        self.assertEqual(len(sender.calls), 1)

    def test_bootstrap_skips_ineligible_facts(self):
        item = gate.witness(
            canonical_program_key=KEY, asset_type="url",
            canonical_asset_value=ASSET,
            fact_type=rec.FACT_SCOPE_STATUS_CHANGED,
            old_scope_status="in_scope", new_scope_status="out_of_scope",
            source=rec.SOURCE_AUTH, account_alias=ACCOUNT,
        )
        summary = gate.bootstrap(self.root, [item])
        self.assertEqual(summary["occurrences"], 0)
        self.assertEqual(summary["witnesses"], 1)
        self.assertEqual(self.deliveries(), [])


class StateTestCase(GateFixture):
    def test_state_is_private_atomic_and_exactly_schemad(self):
        gate.submit(self.root, auth_witness())
        for kind in (gate.SUBJECT_DIRECTORY, gate.DELIVERY_DIRECTORY):
            directory = self.root / gate.STATE_NAMESPACE / kind
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            for path in directory.glob("**/*.json"):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        record = self.deliveries()[0]
        self.assertEqual(sorted(record), sorted(gate.DELIVERY_FIELDS))
        state = self.subject_state()
        self.assertEqual(sorted(state), sorted(rec.SUBJECT_STATE_FIELDS))
        subjects = self.root / gate.STATE_NAMESPACE / gate.SUBJECT_DIRECTORY
        self.assertEqual(
            [p.name for p in subjects.glob(".*")], []
        )

    def test_a_malformed_record_is_refused_not_ignored(self):
        gate.submit(self.root, auth_witness())
        record = self.deliveries()[0]
        path = (
            self.root / gate.STATE_NAMESPACE / gate.DELIVERY_DIRECTORY
            / record["semantic_subject_id"] / f"{record['occurrence_seq']}.json"
        )
        path.write_text("{}", encoding="utf-8")
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.read_delivery(
                self.root, record["semantic_subject_id"], record["occurrence_seq"]
            )

    def test_a_relative_state_root_is_refused(self):
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.submit(Path("relative/path"), auth_witness())

    def test_the_delivery_record_carries_no_message_text(self):
        gate.submit(self.root, auth_witness())
        blob = json.dumps(self.deliveries()[0])
        for forbidden in ("SCOPE ADDED", "Visibility:", "chat_id", "\\n"):
            self.assertNotIn(forbidden, blob)


class OrphanPendingTestCase(GateFixture):
    """A crash between the delivery write and the subject write is a real state."""

    def orphan(self, item=None):
        """Create the orphan in a real process that really dies."""

        item = item or auth_witness()
        gate._secure_directory(self.root)
        context = multiprocessing.get_context("fork")
        worker = context.Process(
            target=_crash_after_pending, args=(self.root, json.dumps(item))
        )
        worker.start()
        worker.join(30)
        self.assertEqual(worker.exitcode, 0)
        return item

    def test_the_fixture_really_produces_an_orphan_pending(self):
        self.orphan()
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.deliveries()[0]["status"], gate.STATUS_PENDING)
        self.assertEqual(self.deliveries()[0]["occurrence_seq"], 1)
        subjects = self.root / gate.STATE_NAMESPACE / gate.SUBJECT_DIRECTORY
        # The subject never advanced: only its lock file exists.
        self.assertEqual(list(subjects.glob("*.json")), [])
        self.assertEqual(self.subject_state()["occurrence_seq"], 0)
        self.assertEqual(self.subject_state()["state"], rec.SUBJECT_UNKNOWN)

    def test_a_resubmit_adopts_the_orphan_instead_of_opening_a_second(self):
        item = self.orphan()
        orphan_id = self.deliveries()[0]["occurrence_id"]
        decision = gate.submit(self.root, item)
        self.assertTrue(decision["recovered_orphan"])
        self.assertEqual(decision["outcome"], gate.OUTCOME_REPEATED)
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(decision["occurrence_id"], orphan_id)
        state = self.subject_state()
        self.assertEqual(state["occurrence_seq"], 1)
        self.assertEqual(state["occurrence_id"], orphan_id)
        self.assertEqual(state["state"], rec.SUBJECT_PRESENT)
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.deliveries()[0]["status"], gate.STATUS_PENDING)

    def test_the_worker_can_drain_an_orphan_before_anyone_resubmits(self):
        item = self.orphan()
        sender = Sender()
        summary, _ = gate.drain(self.root, sender)
        self.assertEqual(summary["sent"], 1)
        # ...and only then does a second process arrive with the same witness.
        decision = gate.submit(self.root, item)
        self.assertTrue(decision["recovered_orphan"])
        self.assertEqual(decision["outcome"], gate.OUTCOME_REPEATED)
        state = self.subject_state()
        self.assertEqual(state["occurrence_seq"], 1)
        self.assertEqual(state["state"], rec.SUBJECT_PRESENT)
        self.assertEqual(len(self.deliveries()), 1)
        # The critical invariant: SENT must not regress to PENDING.
        self.assertEqual(self.deliveries()[0]["status"], gate.STATUS_SENT)
        again = Sender()
        gate.drain(self.root, again)
        self.assertEqual(again.calls, [])

    def test_a_second_source_in_the_crash_window_keeps_both_provenances(self):
        self.orphan(auth_witness())
        decision = gate.submit(self.root, public_witness())
        self.assertTrue(decision["recovered_orphan"])
        self.assertEqual(decision["outcome"], gate.OUTCOME_WITNESSED)
        state = self.subject_state()
        self.assertEqual(state["occurrence_seq"], 1)
        self.assertEqual(state["witnessed_sources"], ["auth", "public"])
        self.assertEqual(state["witnessed_accounts"], [ACCOUNT])
        self.assertEqual(len(self.deliveries()), 1)

    def test_the_symmetric_crash_window_also_keeps_both_provenances(self):
        self.orphan(public_witness())
        gate.submit(self.root, auth_witness())
        state = self.subject_state()
        self.assertEqual(state["witnessed_sources"], ["auth", "public"])
        self.assertEqual(state["witnessed_accounts"], [ACCOUNT])
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.deliveries()[0]["first_source"], rec.SOURCE_PUBLIC)

    def test_sent_can_never_regress_to_pending(self):
        gate.submit(self.root, auth_witness())
        gate.drain(self.root, Sender())
        record = self.deliveries()[0]
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.write_delivery(
                self.root, dict(record, status=gate.STATUS_PENDING)
            )
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.write_delivery(
                self.root, dict(record, status=gate.STATUS_BASELINED)
            )
        self.assertEqual(self.deliveries()[0]["status"], gate.STATUS_SENT)

    def test_an_incompatible_orphan_fails_closed(self):
        item = self.orphan()
        record = self.deliveries()[0]
        path = (
            self.root / gate.STATE_NAMESPACE / gate.DELIVERY_DIRECTORY
            / record["semantic_subject_id"] / f"{record['occurrence_seq']}.json"
        )
        path.write_text(
            json.dumps(dict(record, transition_signature="f" * 64)),
            encoding="utf-8",
        )
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.submit(self.root, item)
        # Refused, not overwritten and not ignored.
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(
            json.loads(path.read_text())["transition_signature"], "f" * 64
        )

    def test_an_orphan_is_never_silently_deleted(self):
        self.orphan()
        gate.submit(self.root, auth_witness())
        self.assertEqual(len(self.deliveries()), 1)
        gate.submit(self.root, public_witness())
        self.assertEqual(len(self.deliveries()), 1)


class CrashMatrixTestCase(GateFixture):
    """Every boundary in the submit/drain sequence, named and pinned."""

    def test_a_a_crash_before_the_pending_write_persists_nothing(self):
        gate._secure_directory(self.root)
        self.assertEqual(self.deliveries(), [])
        self.assertEqual(self.subject_state()["occurrence_seq"], 0)

    def test_b_after_pending_before_subject_is_a_recoverable_orphan(self):
        gate._secure_directory(self.root)
        context = multiprocessing.get_context("fork")
        worker = context.Process(
            target=_crash_after_pending,
            args=(self.root, json.dumps(auth_witness())),
        )
        worker.start()
        worker.join(30)
        self.assertEqual(len(gate.pending_deliveries(self.root)), 1)
        decision = gate.submit(self.root, auth_witness())
        self.assertEqual(decision["outcome"], gate.OUTCOME_REPEATED)

    def test_c_after_the_subject_write_the_occurrence_is_durable(self):
        gate.submit(self.root, auth_witness())
        self.assertEqual(self.subject_state()["occurrence_seq"], 1)
        self.assertEqual(len(gate.pending_deliveries(self.root)), 1)

    def test_d_after_unlock_before_send_is_an_ordinary_retry(self):
        gate.submit(self.root, auth_witness())
        sender = Sender()
        gate.drain(self.root, sender)
        self.assertEqual(len(sender.calls), 1)

    def test_e_ack_before_sent_remains_at_least_once(self):
        gate.submit(self.root, auth_witness())
        outstanding = gate.pending_deliveries(self.root)
        sender = Sender()
        sender(outstanding[0])
        gate.drain(self.root, sender)
        self.assertEqual(len(sender.calls), 2)

    def test_f_after_sent_a_restart_resends_nothing(self):
        gate.submit(self.root, auth_witness())
        gate.drain(self.root, Sender())
        again = Sender()
        gate.drain(self.root, again)
        self.assertEqual(again.calls, [])


class OrphanSequenceTestCase(GateFixture):
    """(subject, seq) must identify one occurrence even across a crash."""

    def crash(self, item, target=_crash_after_pending):
        gate._secure_directory(self.root)
        context = multiprocessing.get_context("fork")
        worker = context.Process(target=target, args=(self.root, json.dumps(item)))
        worker.start()
        worker.join(30)
        self.assertEqual(worker.exitcode, 0)
        return item

    def test_a_orphan_add_then_incoming_remove_is_seq_one_and_two(self):
        """The bug: a stale subject would have numbered the REMOVE 1 as well."""

        self.crash(auth_witness(rec.FACT_SCOPE_ADDED))
        decision = gate.submit(self.root, public_witness(rec.FACT_SCOPE_REMOVED))
        self.assertTrue(decision["recovered_orphan"])
        self.assertTrue(decision["delivery_created"])
        records = sorted(self.deliveries(), key=lambda r: r["occurrence_seq"])
        self.assertEqual([r["occurrence_seq"] for r in records], [1, 2])
        self.assertEqual(
            [r["fact_type"] for r in records],
            [rec.FACT_SCOPE_ADDED, rec.FACT_SCOPE_REMOVED],
        )
        state = self.subject_state()
        self.assertEqual(state["occurrence_seq"], 2)
        self.assertEqual(state["state"], rec.SUBJECT_ABSENT)
        self.assertEqual(len(self.assert_unique_sequences()), 2)

    def test_b_orphan_remove_then_incoming_add_is_seq_one_and_two(self):
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_ADDED))
        gate.drain(self.root, Sender())
        self.crash(auth_witness(rec.FACT_SCOPE_REMOVED))
        decision = gate.submit(self.root, public_witness(rec.FACT_SCOPE_ADDED))
        self.assertTrue(decision["recovered_orphan"])
        records = sorted(self.deliveries(), key=lambda r: r["occurrence_seq"])
        self.assertEqual([r["occurrence_seq"] for r in records], [1, 2, 3])
        self.assertEqual(
            [r["fact_type"] for r in records],
            [rec.FACT_SCOPE_ADDED, rec.FACT_SCOPE_REMOVED, rec.FACT_SCOPE_ADDED],
        )
        self.assertEqual(self.subject_state()["state"], rec.SUBJECT_PRESENT)
        self.assertEqual(len(self.assert_unique_sequences()), 3)

    def test_c_orphan_add_then_incoming_add_stays_one_occurrence(self):
        self.crash(auth_witness(rec.FACT_SCOPE_ADDED))
        decision = gate.submit(self.root, auth_witness(rec.FACT_SCOPE_ADDED))
        self.assertTrue(decision["recovered_orphan"])
        self.assertFalse(decision["delivery_created"])
        self.assertEqual(len(self.deliveries()), 1)
        self.assertEqual(self.subject_state()["occurrence_seq"], 1)
        self.assertEqual(len(self.assert_unique_sequences()), 1)

    def test_d_a_sent_orphan_is_preserved_and_the_opposite_opens_seq_two(self):
        self.crash(auth_witness(rec.FACT_SCOPE_ADDED))
        sender = Sender()
        gate.drain(self.root, sender)
        self.assertEqual(len(sender.calls), 1)
        decision = gate.submit(self.root, public_witness(rec.FACT_SCOPE_REMOVED))
        self.assertTrue(decision["delivery_created"])
        records = sorted(self.deliveries(), key=lambda r: r["occurrence_seq"])
        self.assertEqual(
            [(r["occurrence_seq"], r["status"]) for r in records],
            [(1, gate.STATUS_SENT), (2, gate.STATUS_PENDING)],
        )
        self.assertEqual(len(self.assert_unique_sequences()), 2)

    def test_e_a_crash_during_recovery_is_idempotent_on_retry(self):
        self.crash(auth_witness(rec.FACT_SCOPE_ADDED))
        # Second process recovers seq1, opens seq2, and dies before the subject
        # write: now there are two orphans and still no subject file.
        self.crash(auth_witness(rec.FACT_SCOPE_REMOVED), target=_crash_after_recovery)
        subjects = self.root / gate.STATE_NAMESPACE / gate.SUBJECT_DIRECTORY
        self.assertEqual(list(subjects.glob("*.json")), [])
        self.assertEqual(len(self.deliveries()), 2)
        for _ in range(3):
            decision = gate.submit(self.root, auth_witness(rec.FACT_SCOPE_REMOVED))
            self.assertFalse(decision["delivery_created"])
        state = self.subject_state()
        self.assertEqual(state["occurrence_seq"], 2)
        self.assertEqual(state["state"], rec.SUBJECT_ABSENT)
        self.assertEqual(len(self.deliveries()), 2)
        self.assertEqual(len(self.assert_unique_sequences()), 2)

    def test_e_pure_recovery_never_increments_twice(self):
        self.crash(auth_witness(rec.FACT_SCOPE_ADDED))
        subject_id = rec.semantic_subject_id(gate.as_fact(auth_witness()))
        durable = gate.read_subject(self.root, subject_id)
        once = gate.recover_subject(self.root, subject_id, durable)
        twice = gate.recover_subject(self.root, subject_id, durable)
        self.assertEqual(once, twice)
        self.assertEqual(once["occurrence_seq"], 1)
        self.assertEqual(
            gate.recover_subject(self.root, subject_id, once), once
        )

    def test_f_a_multiprocess_opposite_transition_keeps_the_invariant(self):
        self.crash(auth_witness(rec.FACT_SCOPE_ADDED))
        context = multiprocessing.get_context("fork")
        payloads = (
            [json.dumps(public_witness(rec.FACT_SCOPE_REMOVED))] * 4
            + [json.dumps(auth_witness(rec.FACT_SCOPE_REMOVED))] * 4
        )
        workers = [
            context.Process(target=_submit_in_child, args=(self.root, p))
            for p in payloads
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual([w.exitcode for w in workers], [0] * 8)
        self.assertEqual(self.subject_state()["occurrence_seq"], 2)
        self.assertEqual(len(self.assert_unique_sequences()), 2)

    def test_f_symmetric_public_crash_then_auth_opposite(self):
        self.crash(public_witness(rec.FACT_SCOPE_ADDED))
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_REMOVED))
        records = sorted(self.deliveries(), key=lambda r: r["occurrence_seq"])
        self.assertEqual([r["occurrence_seq"] for r in records], [1, 2])
        self.assertEqual(records[0]["first_source"], rec.SOURCE_PUBLIC)
        self.assertEqual(records[1]["first_source"], rec.SOURCE_AUTH)
        self.assertEqual(len(self.assert_unique_sequences()), 2)

    def test_two_occurrences_can_never_share_one_sequence(self):
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_ADDED))
        record = self.deliveries()[0]
        forged = dict(
            record,
            fact_type=rec.FACT_SCOPE_REMOVED,
            occurrence_id="0" * 64,
            transition_signature="9" * 64,
        )
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.write_delivery(self.root, forged)
        self.assertEqual(len(self.assert_unique_sequences()), 1)

    def test_an_out_of_sequence_orphan_fails_closed(self):
        gate.submit(self.root, auth_witness(rec.FACT_SCOPE_ADDED))
        record = self.deliveries()[0]
        state = self.subject_state()
        with self.assertRaises(gate.ReconcileDeliveryError):
            gate.reconstruct_subject(state, record)


if __name__ == "__main__":
    unittest.main()
