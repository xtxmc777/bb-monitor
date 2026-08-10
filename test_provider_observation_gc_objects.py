#!/usr/bin/env python3

"""Offline tests for the two-pass orphan object sweep (2A-2b.6c.5)."""

import ast
import multiprocessing
import os
from pathlib import Path
import socket
import sys
import unittest
from unittest import mock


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

import provider_observation_gc as gc  # noqa: E402
import provider_observation_gc_commit as commit  # noqa: E402
import provider_observation_gc_objects as sweeper  # noqa: E402
import provider_observation_pin as pin  # noqa: E402
from provider_observation_store import _canonical_bytes, _source_key  # noqa: E402
from test_provider_observation_gc import (  # noqa: E402
    CATALOG_SOURCE,
    FIRST_AT,
    PlannerTestCase,
    child_pin_gated,
    child_put_gated,
    moment_text,
    tree_state,
)
from test_provider_observation_store import (  # noqa: E402
    artifact_for,
    build_result,
    object_path,
    receipt_path,
    write_exact,
)


SWEEP_SOURCE_TEXT = (ROOT / "provider_observation_gc_objects.py").read_text(
    encoding="utf-8"
)
SWEEP_SOURCE_TREE = ast.parse(SWEEP_SOURCE_TEXT)

OTHER = "b.acme.example"


class SweepTestCase(PlannerTestCase):
    def sweep(self, **kwargs):
        kwargs.setdefault("toolkit", self.toolkit)
        return sweeper.sweep_objects(self.root, **kwargs)

    def state_path(self):
        return self.root / "v1" / "gc" / gc.ORPHAN_STATE_NAME

    def state_keys(self):
        if not self.state_path().is_file():
            return []
        document = self.toolkit.loads(self.state_path().read_text(encoding="utf-8"))
        return document["unreferenced_object_keys"]

    def object_paths(self):
        return sorted((self.root / "v1" / "objects").glob("**/*.json"))

    def orphaned_store(self):
        """One referenced object and one object whose only receipt is gone."""

        store = self.new_store()
        kept = self.put(store, build_result(fetched_at=FIRST_AT), "keep")
        document = build_result(value=OTHER, fetched_at=moment_text(1))
        dropped = self.put(store, document, "drop")
        receipt_path(self.root, dropped).unlink()
        return kept, dropped, document


class TwoPassTests(SweepTestCase):
    def test_referenced_objects_are_never_deleted(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        self.put(store, build_result(value=OTHER, fetched_at=moment_text(1)), "run-b")
        before = self.object_paths()
        for _ in range(3):
            summary = self.sweep()
            self.assertEqual(summary["unreferenced_object_count"], 0)
            self.assertEqual(summary["eligible_object_count"], 0)
            self.assertEqual(summary["object_deleted_count"], 0)
        self.assertEqual(self.object_paths(), before)

    def test_first_sweep_only_remembers_and_second_deletes(self):
        _kept, _dropped, document = self.orphaned_store()
        orphan = object_path(self.root, artifact_for(document))
        key = (
            f"{artifact_for(document)['object_kind']}/"
            f"{artifact_for(document)['semantic_sha256']}"
        )

        first = self.sweep()
        self.assertEqual(first["unreferenced_object_count"], 1)
        self.assertEqual(first["previously_seen_orphan_count"], 0)
        self.assertEqual(first["eligible_object_count"], 0)
        self.assertEqual(first["object_deleted_count"], 0)
        self.assertEqual(first["receipt_deleted_count"], 0)
        self.assertTrue(orphan.is_file())
        self.assertEqual(self.state_keys(), [key])
        self.assertEqual(len(self.object_paths()), 2)

        second = self.sweep()
        self.assertEqual(second["previously_seen_orphan_count"], 1)
        self.assertEqual(second["eligible_object_count"], 1)
        self.assertEqual(second["object_deleted_count"], 1)
        self.assertEqual(second["remaining_eligible_count"], 0)
        self.assertFalse(orphan.exists())
        self.assertEqual(self.state_keys(), [])
        self.assertEqual(len(self.object_paths()), 1)

        third = self.sweep()
        self.assertEqual(third["object_deleted_count"], 0)
        self.assertEqual(len(self.object_paths()), 1)

    def test_orphan_that_regains_a_receipt_is_not_deleted(self):
        _kept, dropped, document = self.orphaned_store()
        orphan = object_path(self.root, artifact_for(document))
        self.sweep()
        self.assertEqual(len(self.state_keys()), 1)

        self.synthesize(dropped, run_id="revived", fetched_at=moment_text(9))
        second = self.sweep()
        self.assertEqual(second["unreferenced_object_count"], 0)
        self.assertEqual(second["eligible_object_count"], 0)
        self.assertEqual(second["object_deleted_count"], 0)
        self.assertTrue(orphan.is_file())
        self.assertEqual(self.state_keys(), [])

    def test_object_orphaned_by_receipt_retention_survives_the_first_sweep(self):
        store = self.new_store()
        older = self.put(store, build_result(fetched_at=FIRST_AT), "run-old")
        self.put(store, build_result(value=OTHER, fetched_at=moment_text(10)), "run-new")
        orphan = object_path(self.root, artifact_for(build_result()))

        retention = commit.commit_retention(
            self.root, retention_target=1, toolkit=self.toolkit
        )
        self.assertEqual(retention["receipt_deleted_count"], 1)
        self.assertEqual(retention["object_deleted_count"], 0)
        self.assertTrue(orphan.is_file())
        self.assertNotIn(
            older["receipt_id"],
            {path.stem for path in receipt_path(self.root, older).parent.glob("*.json")},
        )

        first = self.sweep(retention_target=1)
        self.assertEqual(first["object_deleted_count"], 0)
        self.assertTrue(orphan.is_file())
        second = self.sweep(retention_target=1)
        self.assertEqual(second["object_deleted_count"], 1)
        self.assertFalse(orphan.exists())

    def test_cross_source_reference_keeps_an_object_out_of_the_sweep(self):
        store = self.new_store()
        receipt = self.put(store, build_result(), "run-a")
        self.synthesize(
            receipt, run_id="cross", fetched_at=FIRST_AT, source=CATALOG_SOURCE
        )
        receipt_path(self.root, receipt).unlink()
        target = object_path(self.root, artifact_for(build_result()))

        for _ in range(2):
            summary = self.sweep()
            self.assertEqual(summary["unreferenced_object_count"], 0)
            self.assertEqual(summary["object_deleted_count"], 0)
        self.assertTrue(target.is_file())
        plan = self.plan()
        self.assertEqual(plan["totals"]["source_count"], 2)
        self.assertEqual(plan["totals"]["referenced_object_count"], 1)

    def test_pinned_receipt_keeps_its_object(self):
        store = self.new_store()
        oldest = self.put(store, build_result(fetched_at=FIRST_AT), "run-old")
        self.put(store, build_result(value=OTHER, fetched_at=moment_text(10)), "run-new")
        pin.create_pin(
            self.root,
            source_key=oldest["source_key"],
            receipt_id=oldest["receipt_id"],
            owner="ops",
            reason="keep for triage",
        )
        commit.commit_retention(self.root, retention_target=1, toolkit=self.toolkit)
        before = self.object_paths()
        for _ in range(3):
            self.assertEqual(self.sweep(retention_target=1)["object_deleted_count"], 0)
        self.assertEqual(self.object_paths(), before)


class BatchLimitTests(SweepTestCase):
    def _orphans(self, count):
        store = self.new_store()
        self.put(store, build_result(fetched_at=FIRST_AT), "keep")
        for index in range(count):
            document = build_result(
                value=f"orphan-{index}.acme.example", fetched_at=moment_text(index + 1)
            )
            receipt = self.put(store, document, f"drop-{index}")
            receipt_path(self.root, receipt).unlink()

    def test_batch_limit_progresses_across_runs(self):
        self._orphans(5)
        first = self.sweep(max_deletions=2)
        self.assertEqual(first["unreferenced_object_count"], 5)
        self.assertEqual(first["object_deleted_count"], 0)
        self.assertEqual(first["sweep_batch_size"], 2)

        second = self.sweep(max_deletions=2)
        self.assertEqual(second["eligible_object_count"], 5)
        self.assertEqual(second["object_deleted_count"], 2)
        self.assertEqual(second["remaining_eligible_count"], 3)
        self.assertEqual(len(self.state_keys()), 3)

        third = self.sweep(max_deletions=2)
        self.assertEqual(third["object_deleted_count"], 2)
        fourth = self.sweep(max_deletions=2)
        self.assertEqual(fourth["object_deleted_count"], 1)
        self.assertEqual(fourth["remaining_eligible_count"], 0)
        self.assertEqual(len(self.object_paths()), 1)

    def test_production_batch_size_and_invalid_overrides(self):
        self.assertEqual(sweeper.MAX_OBJECT_DELETIONS_PER_RUN, 1000)
        self.new_store()
        for value in (0, -1, True, "2", sweeper.MAX_OBJECT_DELETIONS_PER_RUN + 1):
            with self.subTest(value=value), self.assertRaises(
                sweeper.ObservationGCObjectError
            ):
                self.sweep(max_deletions=value)
        self.assertEqual(self.sweep()["sweep_batch_size"], 1000)


class FailClosedTests(SweepTestCase):
    def test_malformed_state_aborts_without_deleting(self):
        _kept, _dropped, document = self.orphaned_store()
        self.sweep()
        orphan = object_path(self.root, artifact_for(document))
        write_exact(self.state_path(), b"not-json")
        before = tree_state(self.root)
        with self.assertRaises(sweeper.ObservationGCObjectError):
            self.sweep()
        self.assertTrue(orphan.is_file())
        self.assertEqual(tree_state(self.root), before)

    def test_unknown_gc_entry_aborts_without_deleting(self):
        _kept, _dropped, document = self.orphaned_store()
        self.sweep()
        intruder = self.state_path().parent / "notes.txt"
        write_exact(intruder, b"{}")
        before = tree_state(self.root)
        with self.assertRaises(sweeper.ObservationGCObjectError):
            self.sweep()
        self.assertEqual(tree_state(self.root), before)
        self.assertTrue(object_path(self.root, artifact_for(document)).is_file())

    def test_unsafe_object_node_is_refused_before_unlink(self):
        _kept, _dropped, document = self.orphaned_store()
        path = object_path(self.root, artifact_for(document))
        directory = path.parent
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(sweeper.ObservationGCObjectError):
                sweeper._assert_object_is_deletable(fd, "missing.json")
            link = directory / f"{'c' * 64}.json"
            link.symlink_to("/dev/null")
            with self.assertRaises(sweeper.ObservationGCObjectError):
                sweeper._assert_object_is_deletable(fd, link.name)
            link.unlink()
        finally:
            os.close(fd)

        self.sweep()
        path.chmod(0o640)
        before = tree_state(self.root)
        with self.assertRaises(sweeper.ObservationGCObjectError):
            self.sweep()
        self.assertEqual(tree_state(self.root), before)
        self.assertTrue(path.is_file())

    def test_unsupported_object_key_is_refused(self):
        for key in ("bad", "other_kind/" + "a" * 64, "provider_normalization_result_v1/zz"):
            with self.subTest(key=key), self.assertRaises(
                sweeper.ObservationGCObjectError
            ):
                sweeper._split_object_key(key)

    def test_failure_mid_batch_leaves_a_safe_store_and_retry_completes(self):
        self.new_store()
        store = self.new_store()
        for index in range(3):
            document = build_result(
                value=f"orphan-{index}.acme.example", fetched_at=moment_text(index + 1)
            )
            receipt = self.put(store, document, f"drop-{index}")
            receipt_path(self.root, receipt).unlink()
        self.sweep()
        self.assertEqual(len(self.state_keys()), 3)

        calls = {"count": 0}
        original = sweeper._assert_object_is_deletable

        def failing(parent_fd, name):
            calls["count"] += 1
            if calls["count"] > 1:
                raise sweeper.ObservationGCObjectError("injected mid-batch failure")
            return original(parent_fd, name)

        with mock.patch.object(sweeper, "_assert_object_is_deletable", failing):
            with self.assertRaises(sweeper.ObservationGCObjectError):
                self.sweep()
        self.assertEqual(len(self.object_paths()), 2)

        # The state still lists three keys; the plan is the source of truth, so
        # a key whose object is already gone is simply not unreferenced now.
        self.assertEqual(len(self.state_keys()), 3)
        self.assertEqual(self.sweep()["object_deleted_count"], 2)
        self.assertEqual(self.object_paths(), [])


class BusyTests(SweepTestCase):
    def _gated(self, target, args):
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        entered = context.Barrier(2)
        released = context.Barrier(2)
        process = context.Process(target=target, args=(*args, entered, released, queue))
        process.start()
        try:
            entered.wait(timeout=60)
            before = tree_state(self.root)
            with self.assertRaises(gc.ObservationGCBusyError):
                self.sweep()
            self.assertEqual(
                sweeper.main(["sweep", "--store-root", str(self.root), "--commit"]), 4
            )
            self.assertEqual(tree_state(self.root), before)
        finally:
            released.wait(timeout=60)
            process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")

    def test_active_put_makes_the_sweep_busy(self):
        _kept, _dropped, _document = self.orphaned_store()
        self.sweep()
        self._gated(
            child_put_gated,
            (
                str(self.root),
                build_result(value="gated.acme.example"),
                "run-gated",
            ),
        )

    def test_active_pin_makes_the_sweep_busy(self):
        kept, _dropped, _document = self.orphaned_store()
        self.sweep()
        self._gated(
            child_pin_gated, (str(self.root), kept["source_key"], kept["receipt_id"])
        )


class ContractTests(SweepTestCase):
    def test_cli_requires_the_commit_flag(self):
        _kept, _dropped, document = self.orphaned_store()
        before = tree_state(self.root)
        self.assertEqual(sweeper.main(["sweep", "--store-root", str(self.root)]), 3)
        self.assertEqual(tree_state(self.root), before)
        self.assertEqual(sweeper.main(["plan", "--store-root", str(self.root)]), 3)
        self.assertEqual(
            sweeper.main(["sweep", "--store-root", str(self.root), "--commit"]), 0
        )
        self.assertTrue(object_path(self.root, artifact_for(document)).is_file())
        self.assertEqual(
            sweeper.main(["sweep", "--store-root", str(self.root), "--commit"]), 0
        )
        self.assertFalse(object_path(self.root, artifact_for(document)).exists())

    def test_planner_and_receipt_executor_contracts_are_unchanged(self):
        _kept, _dropped, _document = self.orphaned_store()
        before = tree_state(self.root)
        plan = self.plan()
        self.assertIs(plan["authorizes_deletion"], False)
        self.assertIs(plan["deletion_supported"], False)
        self.assertEqual(plan["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE)
        self.assertEqual(gc.main(["plan", "--store-root", str(self.root)]), 0)
        self.assertEqual(tree_state(self.root), before)
        self.assertEqual(
            commit.commit_retention(self.root, toolkit=self.toolkit)[
                "object_deleted_count"
            ],
            0,
        )
        self.assertEqual(tree_state(self.root), before)

    def test_module_only_removes_objects_and_its_own_state(self):
        used = set()
        for node in ast.walk(SWEEP_SOURCE_TREE):
            if isinstance(node, ast.Attribute):
                used.add(node.attr)
            elif isinstance(node, ast.Name):
                used.add(node.id)
        for forbidden in ("rmdir", "removedirs", "rmtree", "remove", "rename"):
            self.assertNotIn(forbidden, used)
        # One unlink removes an object, one removes a failed state temporary.
        self.assertEqual(SWEEP_SOURCE_TEXT.count("os.unlink"), 2)
        self.assertEqual(SWEEP_SOURCE_TEXT.count("os.replace"), 1)
        for forbidden in ("receipts", "pins"):
            self.assertNotIn(forbidden, SWEEP_SOURCE_TEXT.split('"""')[2])

    def test_summary_is_bounded_and_path_free(self):
        _kept, _dropped, _document = self.orphaned_store()
        payload = sweeper.summary_bytes(self.sweep()).decode("utf-8")
        self.assertNotIn(str(self.root), payload)
        self.assertNotIn("/tmp", payload)
        self.assertNotIn("sha256", payload)
        self.assertLess(len(payload), 512)

    def test_state_file_is_private_and_no_clock_is_used(self):
        _kept, _dropped, _document = self.orphaned_store()
        self.sweep()
        path = self.state_path()
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(path.stat().st_uid, os.geteuid())
        used = set()
        for node in ast.walk(SWEEP_SOURCE_TREE):
            if isinstance(node, ast.Attribute):
                used.add(node.attr)
            elif isinstance(node, ast.Name):
                used.add(node.id)
        self.assertEqual(
            used & {"now", "utcnow", "today", "monotonic", "perf_counter", "time"},
            set(),
        )
        for forbidden in ("created_at", "expires_at", "timestamp"):
            self.assertNotIn(forbidden, SWEEP_SOURCE_TEXT)

    def test_no_network(self):
        _kept, _dropped, _document = self.orphaned_store()
        with mock.patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network forbidden")
        ):
            self.sweep()
        for forbidden in ("urllib", "requests", "socket", "http"):
            self.assertNotIn(forbidden, SWEEP_SOURCE_TEXT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
