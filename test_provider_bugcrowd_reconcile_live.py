#!/usr/bin/env python3

"""Offline tests for live reconciliation routing (slice 2A-2d.2b).

Zero provider network and zero Telegram: both transports are injected, and the
shared state root is a temporary directory.
"""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_auth_alert as bridge  # noqa: E402
import provider_bugcrowd_reconcile as rec  # noqa: E402
import provider_bugcrowd_reconcile_delivery as gate  # noqa: E402
import provider_bugcrowd_reconcile_worker as worker  # noqa: E402
import provider_shadow_cycle as cycle  # noqa: E402


FAKE_TOKEN = "1234567890:FAKE-TOKEN-VALUE-FOR-TESTS-ONLY-AAAA"
FAKE_CHAT = "-1001234567890"
ACCOUNT = "bugcrowd-a"
SLUG = "Acme-MBB-OG"
PROVIDER_KEY = f"bugcrowd:https://bugcrowd.com/engagements/{SLUG}"
ASSET = "https://a.example.com"
ROOT_A, ROOT_B = "a" * 64, "b" * 64


class Telegram:
    def __init__(self, raises=None):
        self.raises = raises
        self.calls = []

    def __call__(self, url, payload, *, timeout):
        self.calls.append(payload)
        if self.raises is not None:
            raise self.raises
        return 200, json.dumps({"ok": True}).encode("utf-8")

    @property
    def messages(self):
        return [call["text"] for call in self.calls]


def asset_row(value=ASSET, asset_type="url", status="in_scope"):
    return {
        "asset_type": asset_type,
        "canonical_value": value,
        "record_id": "r" * 32,
        "scope_status": status,
    }


def public_event(event_type="PROGRAM_CHANGED", added=None, removed=None,
                 program_key=PROVIDER_KEY, added_count=None, removed_count=None):
    added = [] if added is None else added
    removed = [] if removed is None else removed
    return {
        "assets_added": added,
        "assets_added_count": len(added) if added_count is None else added_count,
        "assets_removed": removed,
        "assets_removed_count": (
            len(removed) if removed_count is None else removed_count
        ),
        "event_schema_version": 1,
        "event_type": event_type,
        "platform": "bugcrowd",
        "program_name": "Acme Corp",
        "program_slug": "acme-mbb-og",
        "program_url": f"https://bugcrowd.com/engagements/{SLUG}",
        "provider_program_key": program_key,
        "source_key": "s" * 64,
    }


def auth_event(event_type=bridge.EVENT_SCOPE_ADDED, value=ASSET):
    return {
        "account_alias": ACCOUNT,
        "asset_canonical_value": value,
        "asset_record_id": "d" * 32,
        "asset_type": "url",
        "event_schema_version": 1,
        "event_type": event_type,
        "from_semantic_sha256": ROOT_A,
        "new_scope_status": (
            "out_of_scope"
            if event_type == bridge.EVENT_SCOPE_STATUS_CHANGED
            else ("in_scope" if event_type == bridge.EVENT_SCOPE_ADDED else None)
        ),
        "old_scope_status": (
            "in_scope"
            if event_type in (bridge.EVENT_SCOPE_REMOVED,
                              bridge.EVENT_SCOPE_STATUS_CHANGED)
            else None
        ),
        "platform": "bugcrowd",
        "program_name": "Acme Corp",
        "program_slug": "acme-mbb-og",
        "program_url": f"https://bugcrowd.com/engagements/{SLUG}",
        "provider": "bugcrowd",
        "provider_program_key": PROVIDER_KEY,
        "source": "bugcrowd-auth",
        "source_id": f"bugcrowd:auth-scope:{ACCOUNT}:acme-mbb-og",
        "to_semantic_sha256": ROOT_B,
    }


class LiveFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name)
        self.reconcile_root = base / "reconcile"
        self.delivery_root = base / "delivery"
        self.state_root = base / "auth-alert"
        self.env_file = base / "telegram.env"
        self.env_file.write_text(
            f"TELEGRAM_TOKEN={FAKE_TOKEN}\nTG_ASSETS={FAKE_CHAT}\n", encoding="utf-8"
        )
        os.chmod(self.env_file, 0o600)

    def shared(self):
        directory = (
            self.reconcile_root / gate.STATE_NAMESPACE / gate.DELIVERY_DIRECTORY
        )
        if not directory.is_dir():
            return []
        return [json.loads(p.read_text()) for p in sorted(directory.glob("*/*.json"))]


class PublicRoutingTestCase(LiveFixture):
    def deliver(self, event, *, telegram=None, reconcile=True):
        telegram = telegram if telegram is not None else Telegram()
        summary, failures = cycle.deliver_events(
            [event],
            delivery_root=self.delivery_root,
            env_file=self.env_file,
            from_root=ROOT_A, to_root=ROOT_B,
            transport=telegram,
            reconcile_root=self.reconcile_root if reconcile else None,
        )
        return summary, failures, telegram

    def test_a_a_fully_covered_event_goes_to_reconciliation_only(self):
        summary, failures, telegram = self.deliver(
            public_event(added=[asset_row()], removed=[asset_row("https://b.example.com")])
        )
        self.assertEqual(summary["reconciled"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(failures, [])
        self.assertEqual(telegram.messages, [])
        self.assertEqual(len(self.shared()), 2)
        # The source-specific ledger stayed out of it entirely.
        self.assertEqual(cycle.pending_records(self.delivery_root), [])

    def test_b_a_submit_failure_falls_back_to_the_public_path(self):
        broken = self.reconcile_root / "not-a-directory"
        broken.parent.mkdir(parents=True, exist_ok=True)
        broken.write_text("blocked", encoding="utf-8")
        telegram = Telegram()
        summary, failures = cycle.deliver_events(
            [public_event(added=[asset_row()])],
            delivery_root=self.delivery_root, env_file=self.env_file,
            from_root=ROOT_A, to_root=ROOT_B, transport=telegram,
            reconcile_root=broken,
        )
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)
        self.assertEqual(failures, [])

    def test_c_a_partial_submit_failure_still_delivers_the_event(self):
        """Better a duplicate than a scope change nobody hears about."""

        # The cycle loads its own private copy of the gate, so the seam has to
        # be placed on the module the cycle actually calls.
        loaded = cycle.reconcile_gate()
        calls = {"n": 0}
        real = loaded.submit

        def flaky(root, item, **kwargs):
            calls["n"] += 1
            if calls["n"] == 2:
                raise loaded.ReconcileDeliveryError("second witness refused")
            return real(root, item, **kwargs)

        loaded.submit = flaky
        self.addCleanup(setattr, loaded, "submit", real)
        summary, failures, telegram = self.deliver(
            public_event(
                added=[asset_row(), asset_row("https://b.example.com")]
            )
        )
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)
        # The first witness is durable; the fallback message is the duplicate
        # this project deliberately prefers.
        directory = (
            self.reconcile_root / gate.STATE_NAMESPACE / gate.DELIVERY_DIRECTORY
        )
        self.assertEqual(len(list(directory.glob("*/*.json"))), 1)

    def test_d_a_non_bugcrowd_event_uses_the_existing_path(self):
        summary, _, telegram = self.deliver(
            public_event(added=[asset_row()], program_key="intigriti:acme")
        )
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)
        self.assertEqual(self.shared(), [])

    def test_e_program_added_and_removed_use_the_existing_path(self):
        for event_type in ("PROGRAM_ADDED", "PROGRAM_REMOVED"):
            with self.subTest(event_type=event_type):
                self.setUp()
                summary, _, telegram = self.deliver(public_event(event_type))
                self.assertEqual(summary["reconciled"], 0)
                self.assertEqual(summary["sent"], 1)
                self.assertEqual(self.shared(), [])

    def test_f_a_truncated_asset_list_is_not_fully_covered(self):
        """The message still has "and N more" to say; reconciliation does not."""

        event = public_event(added=[asset_row()], added_count=40)
        self.assertFalse(
            cycle.reconciliation_covers(
                event, gate.witnesses_from_public_event(event)
            )
        )
        summary, _, telegram = self.deliver(event)
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(self.shared(), [])

    def test_f_an_unrepresentable_asset_makes_the_event_uncovered(self):
        event = public_event(
            added=[asset_row(), {"asset_type": "url", "canonical_value": None,
                                 "record_id": "x" * 32}]
        )
        summary, _, telegram = self.deliver(event)
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(self.shared(), [])

    def test_coverage_is_not_inferred_from_a_nonzero_witness_count(self):
        event = public_event(added=[asset_row()], added_count=2)
        self.assertEqual(len(gate.witnesses_from_public_event(event)), 1)
        self.assertFalse(
            cycle.reconciliation_covers(
                event, gate.witnesses_from_public_event(event)
            )
        )

    def test_reconciliation_disabled_behaves_exactly_as_before(self):
        summary, _, telegram = self.deliver(
            public_event(added=[asset_row()]), reconcile=False
        )
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(self.shared(), [])


class AuthRoutingTestCase(LiveFixture):
    def deliver(self, events, *, telegram=None, reconcile=True):
        telegram = telegram if telegram is not None else Telegram()
        summary, failures = bridge.deliver_events(
            events,
            state_root=self.state_root, env_file=self.env_file,
            transport=telegram,
            reconcile_root=self.reconcile_root if reconcile else None,
        )
        return summary, failures, telegram

    def test_a_b_symmetric_events_are_handed_off_without_telegram(self):
        for event_type in (bridge.EVENT_SCOPE_ADDED, bridge.EVENT_SCOPE_REMOVED):
            with self.subTest(event_type=event_type):
                self.setUp()
                summary, failures, telegram = self.deliver([auth_event(event_type)])
                self.assertEqual(summary["reconciled"], 1)
                self.assertEqual(summary["sent"], 0)
                self.assertEqual(summary["failed"], 0)
                self.assertEqual(failures, [])
                self.assertEqual(telegram.messages, [])
                self.assertEqual(len(self.shared()), 1)

    def test_c_a_submit_failure_is_a_delivery_failure(self):
        broken = self.reconcile_root / "blocked"
        broken.parent.mkdir(parents=True, exist_ok=True)
        broken.write_text("x", encoding="utf-8")
        telegram = Telegram()
        summary, failures = bridge.deliver_events(
            [auth_event()], state_root=self.state_root, env_file=self.env_file,
            transport=telegram, reconcile_root=broken,
        )
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(len(failures), 1)
        self.assertEqual(telegram.messages, [])

    def test_d_a_status_change_still_uses_the_direct_path(self):
        summary, _, telegram = self.deliver(
            [auth_event(bridge.EVENT_SCOPE_STATUS_CHANGED)]
        )
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)
        self.assertIn("STATUS CHANGED", telegram.messages[0])
        self.assertEqual(self.shared(), [])

    def test_e_a_failed_status_delivery_leaves_the_transition_open(self):
        events = [auth_event(bridge.EVENT_SCOPE_ADDED),
                  auth_event(bridge.EVENT_SCOPE_STATUS_CHANGED)]
        summary, failures, _ = self.deliver(
            events, telegram=Telegram(raises=OSError("refused"))
        )
        self.assertEqual(summary["reconciled"], 1)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(len(self.shared()), 1)
        before = self.shared()
        # Retry: the already-submitted symmetric witness must not open a second
        # occurrence, and the status event goes out this time.
        retry, retry_failures, telegram = self.deliver(events)
        self.assertEqual(retry["failed"], 0)
        self.assertEqual(retry["sent"], 1)
        self.assertEqual(retry["reconciled"], 1)
        self.assertEqual(self.shared(), before)
        self.assertEqual(len(telegram.messages), 1)

    def test_f_shared_pending_survives_a_worker_that_never_runs(self):
        self.deliver([auth_event()])
        self.assertEqual(len(gate.pending_deliveries(self.reconcile_root)), 1)
        # No worker, many bridge passes: nothing duplicates, nothing is lost.
        for _ in range(3):
            self.deliver([auth_event()])
        self.assertEqual(len(gate.pending_deliveries(self.reconcile_root)), 1)
        self.assertEqual(len(self.shared()), 1)

    def test_reconciliation_disabled_behaves_exactly_as_before(self):
        summary, _, telegram = self.deliver([auth_event()], reconcile=False)
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(summary["reconciled"], 0)
        self.assertEqual(self.shared(), [])


class WorkerTestCase(LiveFixture):
    def submit(self, fact_type=rec.FACT_SCOPE_ADDED):
        item = gate.witness(
            canonical_program_key=rec.canonical_program_key(PROVIDER_KEY),
            asset_type="url", canonical_asset_value=ASSET, fact_type=fact_type,
            source=rec.SOURCE_AUTH, account_alias=ACCOUNT,
            new_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_ADDED else None,
            old_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_REMOVED else None,
            program_name="Acme Corp", program_slug="acme-mbb-og",
            program_url=f"https://bugcrowd.com/engagements/{SLUG}",
        )
        return gate.submit(self.reconcile_root, item)

    def run_worker(self, telegram=None):
        telegram = telegram if telegram is not None else Telegram()
        summary = worker.run(
            state_root=self.reconcile_root, env_file=self.env_file,
            transport=telegram,
        )
        return summary, telegram

    def test_pending_is_sent_and_marked(self):
        self.submit()
        summary, telegram = self.run_worker()
        self.assertEqual(summary["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)
        self.assertIn("BUGCROWD SCOPE ADDED", telegram.messages[0])
        self.assertEqual(self.shared()[0]["status"], gate.STATUS_SENT)

    def test_sent_and_baselined_are_never_touched(self):
        gate.bootstrap(self.reconcile_root, [gate.witness(
            canonical_program_key=rec.canonical_program_key(PROVIDER_KEY),
            asset_type="url", canonical_asset_value="https://old.example.com",
            fact_type=rec.FACT_SCOPE_ADDED, source=rec.SOURCE_PUBLIC,
            new_scope_status="in_scope",
        )])
        self.submit()
        summary, telegram = self.run_worker()
        self.assertEqual(summary["sent"], 1)
        again, quiet = self.run_worker()
        self.assertEqual(again, {"failed": 0, "pending": 0, "sent": 0})
        self.assertEqual(quiet.messages, [])
        statuses = sorted(r["status"] for r in self.shared())
        self.assertEqual(statuses, [gate.STATUS_BASELINED, gate.STATUS_SENT])

    def test_a_telegram_failure_leaves_it_pending_for_the_next_run(self):
        self.submit()
        summary, _ = self.run_worker(Telegram(raises=OSError("down")))
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertIn("delivery_failures", summary)
        self.assertEqual(len(gate.pending_deliveries(self.reconcile_root)), 1)
        retry, telegram = self.run_worker()
        self.assertEqual(retry["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)

    def test_the_message_is_source_neutral_and_leaks_nothing(self):
        self.submit()
        _, telegram = self.run_worker()
        message = telegram.messages[0]
        for forbidden in ("account-visible", "bugcrowd-a", "auth", "public",
                          "BOTH", "private", "invite", "/var/lib", FAKE_TOKEN,
                          FAKE_CHAT):
            self.assertNotIn(forbidden, message)
        self.assertIn("Acme Corp", message)
        self.assertIn(ASSET, message)

    def test_a_removal_renders_its_own_heading(self):
        self.submit(rec.FACT_SCOPE_REMOVED)
        _, telegram = self.run_worker()
        self.assertIn("BUGCROWD SCOPE REMOVED", telegram.messages[0])

    def test_the_worker_never_reaches_provider_or_collection_code(self):
        text = (ROOT / "provider_bugcrowd_reconcile_worker.py").read_text(
            encoding="utf-8"
        )
        for forbidden in ("provider_shadow", "provider_auth", "bugcrowd.com/api",
                          "curl", "subprocess", "observation-store"):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
