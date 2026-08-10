#!/usr/bin/env python3

"""Offline tests for the bounded receipt retention executor (2A-2b.6c.4)."""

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
import provider_observation_pin as pin  # noqa: E402
from test_provider_observation_gc import (  # noqa: E402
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


COMMIT_SOURCE_TEXT = (ROOT / "provider_observation_gc_commit.py").read_text(
    encoding="utf-8"
)
COMMIT_SOURCE_TREE = ast.parse(COMMIT_SOURCE_TEXT)


class ExecutorTestCase(PlannerTestCase):
    def commit(self, **kwargs):
        kwargs.setdefault("toolkit", self.toolkit)
        return commit.commit_retention(self.root, **kwargs)

    def receipt_ids(self, source_key):
        directory = self.root / "v1" / "sources" / source_key / "receipts"
        return {path.stem for path in directory.glob("*.json")}

    def object_paths(self):
        return sorted((self.root / "v1" / "objects").glob("**/*.json"))

    def series(self, count):
        store = self.new_store()
        base = self.put(store, build_result(fetched_at=FIRST_AT), "run-base")
        receipts = [base]
        for index in range(1, count):
            receipts.append(
                self.synthesize(
                    base, run_id=f"run-{index:03d}", fetched_at=moment_text(index)
                )
            )
        return receipts


class ReceiptDeletionTests(ExecutorTestCase):
    def test_no_candidates_deletes_nothing(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        before = tree_state(self.root)
        summary = self.commit()
        self.assertEqual(summary["receipt_candidate_count"], 0)
        self.assertEqual(summary["receipt_deleted_count"], 0)
        self.assertEqual(summary["remaining_candidate_count"], 0)
        self.assertEqual(summary["affected_source_count"], 0)
        self.assertEqual(summary["object_deleted_count"], 0)
        self.assertEqual(tree_state(self.root), before)

    def test_only_planned_candidates_are_deleted(self):
        receipts = self.series(6)
        source_key = receipts[0]["source_key"]
        plan = self.plan(retention_target=2)
        entry = self.source_entry(plan, source_key)
        candidates = set(entry["candidate_receipt_ids"])
        survivors = {receipt["receipt_id"] for receipt in receipts} - candidates
        self.assertEqual(len(candidates), 4)

        summary = self.commit(retention_target=2)
        self.assertEqual(summary["receipt_deleted_count"], 4)
        self.assertEqual(summary["remaining_candidate_count"], 0)
        self.assertEqual(summary["affected_source_count"], 1)
        self.assertEqual(self.receipt_ids(source_key), survivors)

    def test_latest_receipt_survives(self):
        receipts = self.series(4)
        source_key = receipts[0]["source_key"]
        latest = self.source_entry(self.plan(retention_target=1), source_key)[
            "protected"
        ]["latest_set_receipt_ids"]
        self.commit(retention_target=1)
        self.assertEqual(self.receipt_ids(source_key), set(latest))

    def test_latest_hold_survives(self):
        store = self.new_store()
        hold = self.put(
            store, build_result(incomplete=True, fetched_at=FIRST_AT), "hold"
        )
        self.assertEqual(hold["status"]["decision_status"], "HOLD")
        middle = self.put(
            store, build_result(fetched_at=moment_text(10)), "complete-a"
        )
        newest = self.synthesize(
            middle, run_id="complete-b", fetched_at=moment_text(20)
        )
        summary = self.commit(retention_target=1)
        self.assertEqual(summary["receipt_deleted_count"], 1)
        self.assertEqual(
            self.receipt_ids(hold["source_key"]),
            {hold["receipt_id"], newest["receipt_id"]},
        )

    def test_pinned_old_receipt_survives(self):
        receipts = self.series(4)
        oldest = receipts[0]
        pin.create_pin(
            self.root,
            source_key=oldest["source_key"],
            receipt_id=oldest["receipt_id"],
            owner="ops",
            reason="keep for triage",
        )
        summary = self.commit(retention_target=1)
        surviving = self.receipt_ids(oldest["source_key"])
        self.assertIn(oldest["receipt_id"], surviving)
        self.assertEqual(len(surviving), 2)
        self.assertEqual(summary["receipt_deleted_count"], 2)

    def test_protected_and_deleted_never_intersect(self):
        store = self.new_store()
        hold = self.put(
            store, build_result(incomplete=True, fetched_at=FIRST_AT), "hold"
        )
        complete = self.put(
            store, build_result(fetched_at=moment_text(5)), "complete-a"
        )
        for index in range(6, 12):
            self.synthesize(
                complete, run_id=f"complete-{index}", fetched_at=moment_text(index)
            )
        pinned = self.synthesize(
            complete, run_id="pinned", fetched_at=moment_text(4)
        )
        pin.create_pin(
            self.root,
            source_key=pinned["source_key"],
            receipt_id=pinned["receipt_id"],
            owner="ops",
            reason="pinned",
        )
        for target in (1, 2, 3):
            with self.subTest(target=target):
                plan = self.plan(retention_target=target)
                entry = self.source_entry(plan, hold["source_key"])
                protected = commit._protected_receipt_ids(entry)
                before = self.receipt_ids(hold["source_key"])
                self.commit(retention_target=target)
                after = self.receipt_ids(hold["source_key"])
                self.assertEqual(protected & (before - after), set())
                self.assertLessEqual(protected, after)

    def test_objects_are_never_deleted_even_when_their_last_receipt_goes(self):
        store = self.new_store()
        older = self.put(store, build_result(fetched_at=FIRST_AT), "run-old")
        self.put(
            store,
            build_result(value="b.acme.example", fetched_at=moment_text(10)),
            "run-new",
        )
        objects_before = self.object_paths()
        self.assertEqual(len(objects_before), 2)

        summary = self.commit(retention_target=1)
        self.assertEqual(summary["receipt_deleted_count"], 1)
        self.assertEqual(summary["object_deleted_count"], 0)
        self.assertEqual(self.object_paths(), objects_before)
        self.assertTrue(object_path(self.root, artifact_for(build_result())).is_file())

        plan = self.plan(retention_target=1)
        self.assertEqual(plan["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE)
        self.assertEqual(plan["totals"]["receipt_count"], 1)
        self.assertEqual(plan["totals"]["object_count"], 2)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 1)
        self.assertEqual(plan["totals"]["receipt_candidate_count"], 0)
        self.assertNotIn(older["receipt_id"], self.receipt_ids(older["source_key"]))


class BatchLimitTests(ExecutorTestCase):
    def test_batch_limit_makes_progress_across_runs(self):
        receipts = self.series(6)
        source_key = receipts[0]["source_key"]
        first = self.commit(retention_target=1, max_deletions=3)
        self.assertEqual(first["receipt_candidate_count"], 5)
        self.assertEqual(first["receipt_deleted_count"], 3)
        self.assertEqual(first["remaining_candidate_count"], 2)
        self.assertEqual(first["deletion_batch_size"], 3)
        self.assertEqual(len(self.receipt_ids(source_key)), 3)

        second = self.commit(retention_target=1, max_deletions=3)
        self.assertEqual(second["receipt_deleted_count"], 2)
        self.assertEqual(second["remaining_candidate_count"], 0)
        self.assertEqual(len(self.receipt_ids(source_key)), 1)

        third = self.commit(retention_target=1, max_deletions=3)
        self.assertEqual(third["receipt_deleted_count"], 0)

    def test_production_batch_size_and_invalid_overrides(self):
        self.assertEqual(commit.MAX_RECEIPT_DELETIONS_PER_RUN, 2000)
        self.new_store()
        for value in (0, -1, True, "3", commit.MAX_RECEIPT_DELETIONS_PER_RUN + 1):
            with self.subTest(value=value), self.assertRaises(
                commit.ObservationGCCommitError
            ):
                self.commit(max_deletions=value)
        self.assertEqual(self.commit()["deletion_batch_size"], 2000)


class BusyTests(ExecutorTestCase):
    def context(self):
        return multiprocessing.get_context("fork")

    def _gated(self, target, args):
        context = self.context()
        queue = context.Queue()
        entered = context.Barrier(2)
        released = context.Barrier(2)
        process = context.Process(target=target, args=(*args, entered, released, queue))
        process.start()
        try:
            entered.wait(timeout=60)
            before = tree_state(self.root)
            with self.assertRaises(gc.ObservationGCBusyError):
                self.commit(retention_target=1)
            self.assertEqual(
                commit.main(["commit", "--store-root", str(self.root), "--commit"]), 4
            )
            self.assertEqual(tree_state(self.root), before)
        finally:
            released.wait(timeout=60)
            process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")

    def test_active_put_makes_the_executor_busy(self):
        self.series(4)
        self._gated(
            child_put_gated,
            (str(self.root), build_result(value="b.acme.example"), "run-gated"),
        )

    def test_active_pin_makes_the_executor_busy(self):
        receipts = self.series(4)
        self._gated(
            child_pin_gated,
            (str(self.root), receipts[0]["source_key"], receipts[0]["receipt_id"]),
        )


class FailClosedTests(ExecutorTestCase):
    def test_malformed_store_stops_before_any_deletion(self):
        receipts = self.series(6)
        cases = {
            "unknown-namespace": lambda: (self.root / "v1" / "accepted").mkdir(
                mode=0o700
            ),
            "malformed-receipt": lambda: write_exact(
                receipt_path(self.root, receipts[0]), b"not-json"
            ),
            "unknown-filename": lambda: write_exact(
                receipt_path(self.root, receipts[0]).parent / "notes.txt", b"{}"
            ),
        }
        for label, break_store in cases.items():
            with self.subTest(case=label), self.temporary_break(break_store):
                before = tree_state(self.root)
                with self.assertRaises(commit.ObservationGCCommitError):
                    self.commit(retention_target=1)
                self.assertEqual(tree_state(self.root), before)

    def temporary_break(self, break_store):
        class Context:
            def __enter__(context):
                context.state = tree_state(self.root)
                break_store()
                return context

            def __exit__(context, *_exception):
                for path in sorted(Path(self.root).rglob("*"), reverse=True):
                    if str(path.relative_to(self.root)) in context.state:
                        continue
                    if path.is_dir():
                        path.rmdir()
                    else:
                        path.unlink()
                return False

        return Context()

    def test_unsafe_receipt_node_is_refused_before_unlink(self):
        receipts = self.series(2)
        directory = receipt_path(self.root, receipts[0]).parent
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(commit.ObservationGCCommitError):
                commit._assert_receipt_is_deletable(fd, "missing.json")
            link = directory / f"{'a' * 64}.json"
            link.symlink_to("/dev/null")
            with self.assertRaises(commit.ObservationGCCommitError):
                commit._assert_receipt_is_deletable(fd, link.name)
            link.unlink()
            write_exact(link, b"{}", mode=0o640)
            with self.assertRaises(commit.ObservationGCCommitError):
                commit._assert_receipt_is_deletable(fd, link.name)
            link.unlink()
        finally:
            os.close(fd)

    def test_symlinked_candidate_fails_the_whole_commit(self):
        receipts = self.series(4)
        path = receipt_path(self.root, receipts[0])
        path.unlink()
        path.symlink_to("/dev/null")
        before = tree_state(self.root)
        with self.assertRaises(commit.ObservationGCCommitError):
            self.commit(retention_target=1)
        self.assertEqual(tree_state(self.root), before)

    def test_failure_mid_batch_leaves_objects_and_retry_completes(self):
        receipts = self.series(6)
        source_key = receipts[0]["source_key"]
        objects_before = self.object_paths()
        calls = {"count": 0}
        original = commit._assert_receipt_is_deletable

        def failing(parent_fd, name):
            calls["count"] += 1
            if calls["count"] > 2:
                raise commit.ObservationGCCommitError("injected mid-batch failure")
            return original(parent_fd, name)

        with mock.patch.object(commit, "_assert_receipt_is_deletable", failing):
            with self.assertRaises(commit.ObservationGCCommitError):
                self.commit(retention_target=1)
        remaining = self.receipt_ids(source_key)
        self.assertEqual(len(remaining), 4)
        self.assertEqual(self.object_paths(), objects_before)

        summary = self.commit(retention_target=1)
        self.assertEqual(summary["receipt_deleted_count"], 3)
        self.assertEqual(len(self.receipt_ids(source_key)), 1)
        self.assertEqual(self.object_paths(), objects_before)
        self.assertEqual(
            self.plan(retention_target=1)["totals"]["receipt_candidate_count"], 0
        )


class ContractTests(ExecutorTestCase):
    def test_planner_command_still_deletes_nothing(self):
        self.series(6)
        before = tree_state(self.root)
        plan = self.plan(retention_target=1)
        self.assertIs(plan["authorizes_deletion"], False)
        self.assertIs(plan["deletion_supported"], False)
        self.assertEqual(gc.main(["plan", "--store-root", str(self.root)]), 0)
        self.assertEqual(tree_state(self.root), before)

    def test_cli_refuses_without_the_commit_flag(self):
        self.series(6)
        before = tree_state(self.root)
        self.assertEqual(commit.main(["commit", "--store-root", str(self.root)]), 3)
        self.assertEqual(tree_state(self.root), before)
        self.assertEqual(commit.main(["plan", "--store-root", str(self.root)]), 3)
        self.assertEqual(tree_state(self.root), before)
        # With --commit the CLI runs at the production target, which leaves
        # these six receipts well inside the window: it succeeds and deletes
        # nothing.  Actual deletion is covered by the direct-call tests.
        self.assertEqual(
            commit.main(["commit", "--store-root", str(self.root), "--commit"]), 0
        )
        self.assertEqual(tree_state(self.root), before)

    def test_summary_is_bounded_and_path_free(self):
        self.series(6)
        payload = commit.summary_bytes(self.commit(retention_target=1)).decode("utf-8")
        self.assertNotIn(str(self.root), payload)
        self.assertNotIn("/tmp", payload)
        self.assertNotIn("receipt_id", payload)
        self.assertLess(len(payload), 512)

    def test_module_only_removes_receipts(self):
        self.assertEqual(COMMIT_SOURCE_TEXT.count("os.unlink"), 1)
        used = set()
        for node in ast.walk(COMMIT_SOURCE_TREE):
            if isinstance(node, ast.Attribute):
                used.add(node.attr)
            elif isinstance(node, ast.Name):
                used.add(node.id)
        for forbidden in ("rmdir", "removedirs", "rmtree", "remove", "replace", "rename"):
            self.assertNotIn(forbidden, used)
        for forbidden in ("shutil", "objects", "semantic"):
            self.assertNotIn(forbidden, COMMIT_SOURCE_TEXT.split('"""')[2])

    def test_no_network(self):
        self.series(4)
        with mock.patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network forbidden")
        ):
            self.commit(retention_target=1)
        for forbidden in ("urllib", "requests", "socket", "http"):
            self.assertNotIn(forbidden, COMMIT_SOURCE_TEXT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
