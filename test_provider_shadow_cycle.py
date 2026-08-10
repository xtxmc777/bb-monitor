#!/usr/bin/env python3

"""Offline tests for the production cycle orchestrator (2A-2b.7o)."""

import json
import multiprocessing
import os
from pathlib import Path
import sys
import tempfile
import time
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
import provider_shadow_cycle as cycle  # noqa: E402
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
from test_provider_observation_telegram import Recorder  # noqa: E402


FAKE_TOKEN = "1234567890:FAKE-TOKEN-VALUE-FOR-TESTS-ONLY-AAAA"
FAKE_CHAT = "-1001234567890"


def hold_the_lock(delivery_root, started, release):
    with cycle.cycle_lock(delivery_root) as acquired:
        started.set()
        if acquired:
            release.wait(20)


class CycleTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-cycle.")
        base = Path(self.temporary.name)
        self.store_root = base / "store"
        self.evidence_root = base / "evidence"
        self.delivery_root = base / "delivery"
        self.env_file = base / "telegram.env"
        self.env_file.write_text(
            f"TELEGRAM_TOKEN={FAKE_TOKEN}\nTG_ASSETS={FAKE_CHAT}\n",
            encoding="utf-8",
        )
        self.env_file.chmod(0o600)
        self.store = FilesystemObservationStore(self.store_root)
        self.observed = []

    def tearDown(self):
        self.temporary.cleanup()

    def runner_for(self, slugs, *, quarantined=(), suffix="", fail=False):
        """A provider run that stores one observation, without any network."""

        def run(*, store_root, evidence_root, run_id):
            self.observed.append(run_id)
            if fail:
                return 2
            document = build_multi_program_result(
                slugs,
                quarantined=quarantined,
                value_suffix=suffix,
                fetched_at=f"2026-08-09T12:{len(self.observed):02d}:00Z",
            )
            self.store.put_observation(
                artifact_for(document),
                run_id=run_id,
                toolkit_head=TOOLKIT_HEAD,
                raw_byte_count=len(RAW_TEXT),
            )
            self.source = source_of(document)
            self.source_key = _source_key(self.source)
            return 0

        return run

    def cycle(self, runner, *, transport=None, run_id=None):
        # Distinct per invocation: a real scheduler is minutes apart, and the
        # orchestrator refuses to reuse a run id that already has receipts.
        self.cycle_count = getattr(self, "cycle_count", 0) + 1
        return cycle.run_cycle(
            store_root=self.store_root,
            evidence_root=self.evidence_root,
            delivery_root=self.delivery_root,
            env_file=self.env_file,
            run_id=run_id or f"cycle-{self.cycle_count:03d}",
            shadow_runner=runner,
            transport=transport if transport is not None else Recorder(),
        )

    def ledger(self):
        namespace = self.delivery_root / cycle.DELIVERY_NAMESPACE
        if not namespace.is_dir():
            return []
        return [
            json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(namespace.glob("*.json"))
        ]


class QuietCycleTests(CycleTestCase):
    def test_a_a_baseline_then_empty_delta_sends_nothing(self):
        recorder = Recorder()
        first = self.cycle(self.runner_for(["alpha", "beta"]), transport=recorder)
        self.assertEqual(first["status"], cycle.CYCLE_STATUS_COMPLETED)
        self.assertEqual(first["sources"][0]["delta"], "BASELINE")
        self.assertEqual(first["event_count"], 0)

        second = self.cycle(self.runner_for(["alpha", "beta"]), transport=recorder)
        self.assertEqual(second["event_count"], 0)
        self.assertEqual(second["delivery"]["sent"], 0)
        self.assertEqual(recorder.calls, [])
        self.assertEqual(self.ledger(), [])

    def test_j_a_metadata_only_change_creates_no_delivery_state(self):
        recorder = Recorder()
        self.cycle(self.runner_for(["alpha"]), transport=recorder)
        self.cycle(self.runner_for(["alpha"]), transport=recorder)
        self.assertEqual(self.ledger(), [])
        self.assertEqual(recorder.calls, [])


class DeliveryTests(CycleTestCase):
    def first_and_change(self, recorder):
        self.cycle(self.runner_for(["alpha"]), transport=recorder)
        return self.cycle(
            self.runner_for(["alpha"], suffix="-v2"), transport=recorder
        )

    def test_b_one_real_event_becomes_pending_then_sent(self):
        recorder = Recorder()
        summary = self.first_and_change(recorder)
        self.assertEqual(summary["event_count"], 1)
        self.assertEqual(summary["delivery"]["sent"], 1)
        self.assertEqual(len(recorder.calls), 1)
        records = self.ledger()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], cycle.STATUS_SENT)
        self.assertEqual(records[0]["provider_program_key"], program_key("alpha"))

    def test_c_a_sent_event_is_never_resent(self):
        recorder = Recorder()
        self.first_and_change(recorder)
        self.assertEqual(len(recorder.calls), 1)
        # Same accepted transition observed again: identical event id, no send.
        summary = self.cycle(
            self.runner_for(["alpha"], suffix="-v2"), transport=recorder
        )
        self.assertEqual(summary["delivery"]["sent"], 0)
        self.assertEqual(len(recorder.calls), 1)

    def test_k_a_telegram_failure_leaves_the_record_pending(self):
        failing = Recorder(status=500)
        summary = self.first_and_change(failing)
        self.assertEqual(summary["delivery"]["failed"], 1)
        self.assertEqual(summary["delivery"]["sent"], 0)
        records = self.ledger()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], cycle.STATUS_PENDING)

    def test_d_a_pending_event_may_be_retried_by_a_later_cycle(self):
        failing = Recorder(status=500)
        self.first_and_change(failing)
        self.assertEqual(self.ledger()[0]["status"], cycle.STATUS_PENDING)

        recovering = Recorder()
        summary = self.cycle(
            self.runner_for(["alpha"], suffix="-v2"), transport=recovering
        )
        self.assertEqual(summary["delivery"]["sent"], 1)
        self.assertEqual(len(recovering.calls), 1)
        self.assertEqual(self.ledger()[0]["status"], cycle.STATUS_SENT)

    def test_l_success_marks_sent_after_the_request(self):
        recorder = Recorder()
        self.first_and_change(recorder)
        record = self.ledger()[0]
        self.assertEqual(record["status"], cycle.STATUS_SENT)
        self.assertEqual(len(record["message_sha256"]), 64)

    def test_n_the_ledger_holds_no_secret_and_no_provider_payload(self):
        recorder = Recorder()
        self.first_and_change(recorder)
        blob = json.dumps(self.ledger(), sort_keys=True)
        for forbidden in (
            FAKE_TOKEN,
            FAKE_CHAT,
            "TELEGRAM_TOKEN",
            "api.telegram.org",
            "provider_provenance",
            "source_observations",
            "raw_value",
            "canonical_value",
        ):
            self.assertNotIn(forbidden, blob)
        self.assertEqual(set(self.ledger()[0]), set(cycle.DELIVERY_FIELDS))

    def test_m_the_event_id_is_deterministic_and_clock_free(self):
        recorder = Recorder()
        self.first_and_change(recorder)
        record = self.ledger()[0]
        rebuilt = cycle.event_id_for(
            {
                "assets_added": [],
                "assets_removed": [],
                "event_schema_version": 1,
                "event_type": record["event_type"],
                "provider_program_key": record["provider_program_key"],
                "source_key": record["source_key"],
            },
            from_root=record["from_accepted_root_id"],
            to_root=record["to_accepted_root_id"],
        )
        self.assertEqual(len(rebuilt), 64)
        identity = cycle.event_identity(
            {
                "assets_added": [{"record_id": "b" * 64}],
                "assets_removed": [],
                "event_schema_version": 1,
                "event_type": "PROGRAM_CHANGED",
                "provider_program_key": "k",
                "source_key": "s",
            },
            from_root="f",
            to_root="t",
        )
        for field in identity:
            self.assertNotIn("time", field)
            self.assertNotIn("clock", field)
        self.assertEqual(
            cycle.event_id_for(
                {
                    "assets_added": [{"record_id": "b" * 64}],
                    "assets_removed": [],
                    "event_schema_version": 1,
                    "event_type": "PROGRAM_CHANGED",
                    "provider_program_key": "k",
                    "source_key": "s",
                },
                from_root="f",
                to_root="t",
            ),
            cycle.event_id_for(
                {
                    "assets_added": [{"record_id": "b" * 64}],
                    "assets_removed": [],
                    "event_schema_version": 1,
                    "event_type": "PROGRAM_CHANGED",
                    "provider_program_key": "k",
                    "source_key": "s",
                },
                from_root="f",
                to_root="t",
            ),
        )


class RunGuardTests(CycleTestCase):
    def test_e_only_this_run_s_receipts_are_promoted(self):
        self.cycle(self.runner_for(["alpha"]), run_id="cycle-one")
        receipts = cycle._receipts_of_run(self.store_root, "cycle-one")
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["run_id"], "cycle-one")

    def test_f_a_historical_receipt_is_never_promotable(self):
        # An earlier run's receipt exists in the store...
        self.cycle(self.runner_for(["alpha"]), run_id="historical-run")
        self.assertEqual(len(cycle._receipts_of_run(self.store_root, "historical-run")), 1)
        # ...and a later cycle whose own run produced nothing must not see it.
        summary = self.cycle(
            self.runner_for(["alpha"], fail=True), run_id="empty-run"
        )
        self.assertEqual(summary["status"], cycle.CYCLE_STATUS_OBSERVATION_FAILED)
        self.assertEqual(summary["receipt_count"], 0)
        self.assertEqual(cycle._receipts_of_run(self.store_root, "empty-run"), [])

    def test_g_a_failed_observation_keeps_the_previous_accepted_root(self):
        recorder = Recorder()
        self.cycle(self.runner_for(["alpha", "beta"]), transport=recorder)
        roots_before = accept.read_accepted_roots(self.store)

        summary = self.cycle(self.runner_for(["alpha"], fail=True), transport=recorder)
        self.assertEqual(summary["status"], cycle.CYCLE_STATUS_OBSERVATION_FAILED)
        self.assertEqual(summary["event_count"], 0)
        self.assertEqual(accept.read_accepted_roots(self.store), roots_before)
        self.assertEqual(recorder.calls, [])

    def test_h_a_held_program_never_becomes_a_removal(self):
        recorder = Recorder()
        self.cycle(self.runner_for(["alpha", "beta"]), transport=recorder)
        summary = self.cycle(
            self.runner_for(["alpha", "beta"], quarantined=["beta"]),
            transport=recorder,
        )
        self.assertEqual(summary["event_count"], 0)
        self.assertEqual(recorder.calls, [])
        view = accept.read_accepted_view(
            self.store,
            accept.current_accepted_root(
                accept.read_accepted_roots(self.store), self.source_key
            )["view"],
        )
        self.assertIn(
            program_key("beta"),
            [entry["provider_program_key"] for entry in view["programs"]],
        )

    def test_o_a_deferred_source_never_participates(self):
        import provider_shadow as shadow

        deferred = [row for row in shadow.load_registry() if not row.enabled]
        self.assertEqual([row.partition for row in deferred], ["hackerone"])
        self.cycle(self.runner_for(["alpha"]))
        partitions = {
            entry["partition"] for entry in self.ledger()
        } if self.ledger() else set()
        self.assertNotIn("hackerone", partitions)


class CycleLockTests(CycleTestCase):
    def test_i_a_second_cycle_refuses_to_run(self):
        context = multiprocessing.get_context("fork")
        started = context.Event()
        release = context.Event()
        holder = context.Process(
            target=hold_the_lock, args=(str(self.delivery_root), started, release)
        )
        holder.start()
        try:
            self.assertTrue(started.wait(20))
            time.sleep(0.2)
            recorder = Recorder()
            observed_before = len(self.observed)
            summary = self.cycle(self.runner_for(["alpha"]), transport=recorder)
            self.assertEqual(summary["status"], cycle.CYCLE_STATUS_BUSY)
            # No fetch, no acceptance, no telegram.
            self.assertEqual(len(self.observed), observed_before)
            self.assertEqual(recorder.calls, [])
            self.assertEqual(accept.read_accepted_roots(self.store), [])
        finally:
            release.set()
            holder.join(20)

    def test_the_lock_is_released_for_the_next_cycle(self):
        self.cycle(self.runner_for(["alpha"]))
        summary = self.cycle(self.runner_for(["alpha"]))
        self.assertEqual(summary["status"], cycle.CYCLE_STATUS_COMPLETED)


class LedgerSafetyTests(CycleTestCase):
    def test_the_namespace_is_private_and_records_are_owner_only(self):
        recorder = Recorder()
        self.cycle(self.runner_for(["alpha"]), transport=recorder)
        self.cycle(self.runner_for(["alpha"], suffix="-v2"), transport=recorder)
        namespace = self.delivery_root / cycle.DELIVERY_NAMESPACE
        self.assertEqual(namespace.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.delivery_root.stat().st_mode & 0o777, 0o700)
        for path in namespace.glob("*.json"):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(path.is_symlink())

    def test_a_corrupted_ledger_record_fails_closed(self):
        recorder = Recorder()
        self.cycle(self.runner_for(["alpha"]), transport=recorder)
        self.cycle(self.runner_for(["alpha"], suffix="-v2"), transport=recorder)
        target = next(
            (self.delivery_root / cycle.DELIVERY_NAMESPACE).glob("*.json")
        )
        target.write_text('{"delivery_schema_version": 1}', encoding="utf-8")
        with self.assertRaises(cycle.ProviderCycleError):
            cycle.read_delivery(self.delivery_root, target.stem)

    def test_no_temporary_file_survives_publication(self):
        recorder = Recorder()
        self.cycle(self.runner_for(["alpha"]), transport=recorder)
        self.cycle(self.runner_for(["alpha"], suffix="-v2"), transport=recorder)
        leftovers = list(
            (self.delivery_root / cycle.DELIVERY_NAMESPACE).glob(".*")
        )
        self.assertEqual(
            [path for path in leftovers if path.name != cycle.CYCLE_LOCK_NAME], []
        )


if __name__ == "__main__":
    unittest.main()
