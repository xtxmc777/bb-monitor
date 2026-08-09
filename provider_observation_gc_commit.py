#!/usr/bin/env python3

"""Bounded receipt retention executor (slice 2A-2b.6c.4).

This is the first destructive slice, and it is deliberately the smallest one
that can exist: it removes receipts that the planner already classified as
retention candidates, and nothing else.  Semantic objects are never touched --
not the ones whose last receipt is being removed, not orphans, not anything.
``object_deleted_count`` is reported and is always zero.

Planning and deleting happen under **one** exclusive GC lock.  Planning,
releasing the lock and deleting later would act on a snapshot that writers were
free to change in between, so this module never does that: it takes
``LOCK_EX | LOCK_NB``, asks the planner for an authoritative plan, deletes the
candidates from that very plan, and only then releases the lock.  While it
holds the lock no ``put_observation`` and no pin creation can be in flight,
because both take the same lock in shared mode.

If a writer holds the lock the executor does not wait: it reports BUSY and
deletes nothing.  The monitor always wins.  Retry, backoff and scheduling
belong to whoever runs this, not to this slice.

Crash consistency needs no transaction.  Objects are untouched, so a crash
halfway through a batch leaves deleted receipts whose objects still exist --
the safe direction.  The next run takes a fresh authoritative plan and removes
whatever is still a candidate.  There is no rollback and none is needed.

Not implemented here, on purpose: object sweep, orphan deletion, epoch, grace,
stale temporary cleanup, unpin, capacity enforcement, ACCEPTED, delta.
"""

import argparse
import importlib
import os
from pathlib import Path
import re
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
PLANNER_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_gc.py"

COMMIT_SCHEMA_VERSION = 1
COMMIT_STATUS_COMMITTED = "COMMITTED"

# An operational batch size, not a capacity bound: it limits how much one run
# may remove, never what may be classified as removable.
MAX_RECEIPT_DELETIONS_PER_RUN = 2000

_RECEIPT_NAME_RE = re.compile(r"^[0-9a-f]{64}\.json$")


class ObservationGCCommitError(ValueError):
    """The store, the plan, or a deletion target is not safe to act on."""


def _load_planner_module():
    try:
        status = PLANNER_MODULE_PATH.lstat()
    except OSError as exc:
        raise ObservationGCCommitError("planner module is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationGCCommitError("planner module is not regular")
    resolved = PLANNER_MODULE_PATH.resolve()
    if resolved.parent != REPOSITORY_ROOT:
        raise ObservationGCCommitError("planner module escaped repository")
    try:
        module = importlib.import_module("provider_observation_gc")
    except Exception as exc:
        raise ObservationGCCommitError("planner module import failed") from exc
    if Path(module.__file__).resolve() != resolved:
        raise ObservationGCCommitError("planner module resolved outside repository")
    return module


_gc = _load_planner_module()
_store = _gc._store

ObservationGCBusyError = _gc.ObservationGCBusyError


def _bounded_batch(value):
    if value is None:
        return MAX_RECEIPT_DELETIONS_PER_RUN
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value <= 0
        or value > MAX_RECEIPT_DELETIONS_PER_RUN
    ):
        raise ObservationGCCommitError("deletion batch size is invalid")
    return value


def _selected_candidates(plan, batch):
    """Pick at most ``batch`` candidates in one deterministic order.

    Sources come in the plan's own order, which is sorted by source key, and
    each source's candidates in the order the planner produced.  Every entry is
    already safely classified; the batch only decides how many of them this run
    removes.
    """

    selected = []
    remaining = 0
    for entry in plan["sources"]:
        for receipt_id in entry["candidate_receipt_ids"]:
            if len(selected) < batch:
                selected.append((entry["source_key"], receipt_id))
            else:
                remaining += 1
    return selected, remaining


def _assert_receipt_is_deletable(parent_fd, name):
    try:
        status = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        raise ObservationGCCommitError("receipt cannot be inspected") from exc
    if not stat.S_ISREG(status.st_mode):
        raise ObservationGCCommitError("receipt is not a regular file")
    if status.st_uid != os.geteuid():
        raise ObservationGCCommitError("receipt owner is invalid")
    if stat.S_IMODE(status.st_mode) != _store.FILE_MODE:
        raise ObservationGCCommitError("receipt mode is invalid")
    if status.st_size > _store.MAX_RECEIPT_BYTES:
        raise ObservationGCCommitError("receipt exceeds its size bound")


def _delete_source_receipts(v1_fd, source_key, receipt_ids):
    deleted = 0
    with _gc._child_directory(v1_fd, "sources") as sources_fd, _gc._child_directory(
        sources_fd, source_key
    ) as source_fd, _gc._child_directory(source_fd, "receipts") as receipts_fd:
        for receipt_id in receipt_ids:
            name = f"{receipt_id}.json"
            if not _RECEIPT_NAME_RE.fullmatch(name):
                raise ObservationGCCommitError("receipt filename is unsupported")
            _assert_receipt_is_deletable(receipts_fd, name)
            try:
                os.unlink(name, dir_fd=receipts_fd)
            except OSError as exc:
                raise ObservationGCCommitError("receipt cannot be removed") from exc
            deleted += 1
        os.fsync(receipts_fd)
    return deleted


def _protected_receipt_ids(entry):
    protected = set(entry["protected"]["latest_set_receipt_ids"])
    protected.update(entry["protected"]["pin_protected_receipt_ids"])
    protected.update(entry["protected"]["accepted_protected_receipt_ids"])
    latest_hold = entry["protected"]["latest_hold_receipt_id"]
    if latest_hold is not None:
        protected.add(latest_hold)
    return protected


def _assert_plan_is_actionable(plan):
    if plan["plan_consistency"] != _gc.PLAN_CONSISTENCY_AUTHORITATIVE:
        raise ObservationGCCommitError("plan is not authoritative")
    for entry in plan["sources"]:
        candidates = set(entry["candidate_receipt_ids"])
        if len(candidates) != len(entry["candidate_receipt_ids"]):
            raise ObservationGCCommitError("plan repeats a candidate")
        overlap = candidates & _protected_receipt_ids(entry)
        if overlap:
            raise ObservationGCCommitError("plan proposes a protected receipt")


def commit_retention(
    root,
    *,
    retention_target=None,
    max_scan_entries=None,
    toolkit=None,
    max_deletions=None,
):
    """Delete the receipt candidates of one authoritative plan, under its lock."""

    batch = _bounded_batch(max_deletions)
    try:
        with _gc.locked_plan(
            root,
            retention_target=retention_target,
            max_scan_entries=max_scan_entries,
            toolkit=toolkit,
        ) as (v1_fd, plan):
            _assert_plan_is_actionable(plan)
            selected, remaining = _selected_candidates(plan, batch)
            by_source = {}
            for source_key, receipt_id in selected:
                by_source.setdefault(source_key, []).append(receipt_id)
            deleted = 0
            for source_key in sorted(by_source):
                deleted += _delete_source_receipts(
                    v1_fd, source_key, by_source[source_key]
                )
            return {
                "affected_source_count": len(by_source),
                "commit_schema_version": COMMIT_SCHEMA_VERSION,
                "deletion_batch_size": batch,
                "object_deleted_count": 0,
                "receipt_candidate_count": plan["totals"]["receipt_candidate_count"],
                "receipt_deleted_count": deleted,
                "remaining_candidate_count": remaining,
                "status": COMMIT_STATUS_COMMITTED,
            }
    except ObservationGCBusyError:
        raise
    except ObservationGCCommitError:
        raise
    except Exception as exc:
        raise ObservationGCCommitError("retention commit failed") from exc


def summary_bytes(summary):
    """Canonical UTF-8 bytes for one commit summary."""

    try:
        return _store._canonical_bytes(summary)
    except _store.ObservationStoreError as exc:
        raise ObservationGCCommitError("summary is not strict JSON") from exc


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise ObservationGCCommitError("commit arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    commit = subparsers.add_parser("commit", add_help=False)
    commit.add_argument("--store-root", required=True, type=Path)
    # Deleting requires saying so.  There is no dry-run here: the dry run is
    # `provider_observation_gc.py plan`.
    commit.add_argument("--commit", action="store_true")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.mode != "commit":
            raise ObservationGCCommitError("commit mode is invalid")
        if not args.commit:
            raise ObservationGCCommitError("refusing to delete without --commit")
        summary = commit_retention(args.store_root)
        payload = summary_bytes(summary)
    except ObservationGCBusyError:
        print("OBSERVATION_GC_COMMIT: BUSY", file=sys.stderr)
        return 4
    except Exception:
        print("OBSERVATION_GC_COMMIT: FAILED", file=sys.stderr)
        return 3
    print(payload.decode("utf-8"))
    return 0


__all__ = [
    "COMMIT_SCHEMA_VERSION",
    "MAX_RECEIPT_DELETIONS_PER_RUN",
    "ObservationGCBusyError",
    "ObservationGCCommitError",
    "commit_retention",
    "summary_bytes",
]


if __name__ == "__main__":
    raise SystemExit(main())
