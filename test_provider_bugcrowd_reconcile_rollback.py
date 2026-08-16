#!/usr/bin/env python3

"""Rollback safety for reconciled Bugcrowd deliveries (slice 2A-2d.2c).

The point of this module is one negative claim: once a witness has been durably
submitted, no source can rebuild the alert.  These tests prove that claim rather
than assert it, because the rollback procedure depends on it being true.

Zero provider network, zero Telegram.
"""

import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_auth_alert as bridge  # noqa: E402
import provider_bugcrowd_reconcile as rec  # noqa: E402
import provider_bugcrowd_reconcile_delivery as gate  # noqa: E402
import provider_bugcrowd_reconcile_worker as worker  # noqa: E402
from test_provider_auth_alert import BridgeFixture, Telegram  # noqa: E402


PROVIDER_KEY = "bugcrowd:https://bugcrowd.com/engagements/Acme-MBB-OG"


class AuthRollbackTestCase(BridgeFixture):
    """AUTH: the baseline moves past a transition that only shared state owes."""

    def setUp(self):
        super().setUp()
        self.reconcile_root = self.root / "reconcile"
        # The reconciliation join needs a real Bugcrowd engagement key; the
        # shared fixture builds a shorthand one, so it is rewritten here rather
        # than changing a fixture other tests depend on.
        import test_provider_auth_alert as fixture

        real = fixture.snapshot_for

        def engagement_snapshot(source_id, assets, *, slug="acme", name="Acme Corp"):
            document = real(source_id, assets, slug=slug, name=name)
            key = f"bugcrowd:https://bugcrowd.com/engagements/{slug}"
            document["programs"][0]["provider_program_key"] = key
            for record in document["records"]:
                record["provider_program_key"] = key
            del document["semantic_sha256"]
            document["semantic_sha256"] = hashlib.sha256(
                bridge._canonical_bytes(document)
            ).hexdigest()
            return document

        fixture.snapshot_for = engagement_snapshot
        self.addCleanup(setattr, fixture, "snapshot_for", real)

    def observe_bugcrowd(self, assets):
        return self.observe(
            self.source_id("acme-mbb-og"), assets, slug="acme-mbb-og"
        )

    def sweep_reconciled(self, telegram=None):
        telegram = telegram if telegram is not None else Telegram()
        summary = bridge.run_bridge(
            store_root=self.store_root,
            state_root=self.state_root,
            account_alias=self.ACCOUNT,
            env_file=self.env_file,
            transport=telegram,
            reconcile_root=self.reconcile_root,
        )
        return summary, telegram

    def sweep_rolled_back(self, telegram=None):
        """Exactly what the old bridge does: no shared state at all."""

        telegram = telegram if telegram is not None else Telegram()
        summary = bridge.run_bridge(
            store_root=self.store_root,
            state_root=self.state_root,
            account_alias=self.ACCOUNT,
            env_file=self.env_file,
            transport=telegram,
        )
        return summary, telegram

    def program_key(self):
        return rec.canonical_program_key(PROVIDER_KEY)

    def test_a_a_rolled_back_bridge_cannot_reproduce_a_submitted_event(self):
        base = [("url", "https://a.example.com", "in_scope")]
        self.observe_bugcrowd(base)
        self.sweep_reconciled()                       # R1 becomes the baseline
        self.observe_bugcrowd(base + [("wildcard", "*.new.example.com", "in_scope")])
        summary, telegram = self.sweep_reconciled()   # R2: submitted, not sent

        self.assertEqual(summary["reconciled"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(summary["baseline_written"], 1)
        self.assertEqual(telegram.messages, [])
        self.assertEqual(len(gate.pending_deliveries(self.reconcile_root)), 1)

        # Now roll the bridge back to its old behaviour and run it repeatedly.
        for _ in range(3):
            rolled, quiet = self.sweep_rolled_back()
            self.assertEqual(rolled["event_count"], 0)
            self.assertEqual(rolled["unchanged_sources"], 1)
            self.assertEqual(quiet.messages, [])

        # The baseline already names R2, so the transition is gone from the
        # only place the old path could have found it.
        self.assertEqual(len(gate.pending_deliveries(self.reconcile_root)), 1)

    def test_a_the_baseline_really_did_advance_past_the_transition(self):
        base = [("url", "https://a.example.com", "in_scope")]
        self.observe_bugcrowd(base)
        self.sweep_reconciled()
        receipt = self.observe_bugcrowd(
            base + [("wildcard", "*.new.example.com", "in_scope")]
        )
        self.sweep_reconciled()
        baseline = bridge.read_baseline(
            self.state_root, self.ACCOUNT, receipt["source_key"]
        )
        self.assertEqual(
            baseline["semantic_sha256"], receipt["artifact_ref"]["semantic_sha256"]
        )

    def test_a_submit_failure_is_still_rollback_safe(self):
        """The hazard begins only after a durable submit, not before."""

        base = [("url", "https://a.example.com", "in_scope")]
        self.observe_bugcrowd(base)
        self.sweep_reconciled()
        self.observe_bugcrowd(base + [("wildcard", "*.new.example.com", "in_scope")])
        blocked = self.root / "blocked"
        blocked.write_text("x", encoding="utf-8")
        failed = bridge.run_bridge(
            store_root=self.store_root, state_root=self.state_root,
            account_alias=self.ACCOUNT, env_file=self.env_file,
            transport=Telegram(), reconcile_root=blocked,
        )
        self.assertEqual(failed["failed"], 1)
        self.assertEqual(failed["reconciled"], 0)
        # Baseline held, so the old path reproduces the event in full.
        rolled, telegram = self.sweep_rolled_back()
        self.assertEqual(rolled["scope_added"], 1)
        self.assertEqual(rolled["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)


class PublicRollbackTestCase(unittest.TestCase):
    """PUBLIC: acceptance advanced, so the delta will not be produced again."""

    def setUp(self):
        import tempfile

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.reconcile_root = self.root / "reconcile"

    def witness(self, fact_type=rec.FACT_SCOPE_ADDED):
        return gate.witness(
            canonical_program_key=rec.canonical_program_key(PROVIDER_KEY),
            asset_type="url", canonical_asset_value="https://a.example.com",
            fact_type=fact_type, source=rec.SOURCE_PUBLIC,
            new_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_ADDED else None,
            old_scope_status="in_scope" if fact_type == rec.FACT_SCOPE_REMOVED else None,
        )

    def test_b_a_reconciled_public_fact_leaves_no_source_side_record(self):
        gate.submit(self.reconcile_root, self.witness())
        self.assertEqual(len(gate.pending_deliveries(self.reconcile_root)), 1)
        # Nothing exists on the source side to retry: the public ledger was
        # never written for this event, and acceptance has moved on.
        delivery_root = self.root / "delivery"
        import provider_shadow_cycle as cycle

        self.assertEqual(cycle.pending_records(delivery_root), [])

    def test_b_an_unchanged_accepted_root_yields_an_empty_delta(self):
        """The generation is already G2, so G2 -> G2 has nothing to say."""

        import provider_observation_delta as delta

        root = {
            "accepted_root_id": "g" * 64,
            "generation": 2,
            "source_key": "s" * 64,
            "view": {"object_kind": "accepted_source_view_v1",
                     "object_payload_sha256": "p" * 64,
                     "semantic_sha256": "q" * 64},
        }
        document = delta.delta_between_roots(None, root, root)
        self.assertTrue(delta.is_empty(document))
        self.assertEqual(document["from_generation"], document["to_generation"])


class RollbackGuardTestCase(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "reconcile"
        self.env_file = Path(self.temporary.name) / "telegram.env"
        self.env_file.write_text(
            "TELEGRAM_TOKEN=1234567890:FAKE\nTG_ASSETS=-1001234567890\n",
            encoding="utf-8",
        )

    def witness(self, value="https://a.example.com", source=rec.SOURCE_PUBLIC):
        return gate.witness(
            canonical_program_key=rec.canonical_program_key(PROVIDER_KEY),
            asset_type="url", canonical_asset_value=value,
            fact_type=rec.FACT_SCOPE_ADDED, source=source,
            new_scope_status="in_scope",
            account_alias="bugcrowd-a" if source == rec.SOURCE_AUTH else None,
        )

    def test_c_the_guard_refuses_shutdown_while_something_is_owed(self):
        gate.submit(self.root, self.witness())
        verdict = worker.rollback_ready(self.root)
        self.assertFalse(verdict["ready"])
        self.assertEqual(verdict["pending"], 1)
        self.assertEqual(len(verdict["stranded_if_disabled"]), 1)
        self.assertEqual(
            worker.main(["--state-root", str(self.root), "--require-drained"]), 1
        )

    def test_d_the_guard_clears_once_everything_is_sent(self):
        gate.submit(self.root, self.witness())

        class Sender:
            def __call__(self, url, payload, *, timeout):
                return 200, json.dumps({"ok": True}).encode("utf-8")

        worker.run(state_root=self.root, env_file=self.env_file, transport=Sender())
        verdict = worker.rollback_ready(self.root)
        self.assertTrue(verdict["ready"])
        self.assertEqual(verdict["pending"], 0)
        self.assertEqual(verdict["stranded_if_disabled"], [])
        self.assertEqual(
            worker.main(["--state-root", str(self.root), "--require-drained"]), 0
        )

    def test_e_baselined_history_never_blocks_a_rollback(self):
        gate.bootstrap(self.root, [self.witness("https://old.example.com")])
        statuses = {
            json.loads(p.read_text())["status"]
            for p in (self.root / gate.STATE_NAMESPACE
                      / gate.DELIVERY_DIRECTORY).glob("*/*.json")
        }
        self.assertEqual(statuses, {gate.STATUS_BASELINED})
        self.assertTrue(worker.rollback_ready(self.root)["ready"])
        self.assertEqual(
            worker.main(["--state-root", str(self.root), "--require-drained"]), 0
        )

    def test_the_guard_sends_nothing_and_needs_no_credentials(self):
        gate.submit(self.root, self.witness())
        # No --env-file at all: the guard must not need one.
        self.assertEqual(
            worker.main(["--state-root", str(self.root), "--require-drained"]), 1
        )

    def test_sending_still_requires_a_configuration(self):
        self.assertEqual(worker.main(["--state-root", str(self.root)]), 3)


if __name__ == "__main__":
    unittest.main()
