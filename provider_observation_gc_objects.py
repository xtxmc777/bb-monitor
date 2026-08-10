#!/usr/bin/env python3

"""Two-pass orphan semantic object sweep (slice 2A-2b.6c.5).

An object is removed only when no receipt anywhere references it -- the mark is
global, because the store is a content-addressed CAS in which one object may be
shared across sources, and a per-source view would be wrong.

**An object is never removed the first time it is seen unreferenced.**  It has
to be unreferenced in two consecutive authoritative sweeps: the first records
it in ``v1/gc/orphan_seen_v1.json``, and only a later sweep that still finds it
unreferenced may delete it.  That is deliberately not a clock: there is no age,
no TTL and no wall-clock anywhere in this module.  If a receipt starts
referencing the object again in between, it simply is not in the current
unreferenced set and drops back out of the state.

Receipts and their objects are never removed in one invocation.  Receipt
retention lives in ``provider_observation_gc_commit.py`` and deletes receipts
only; an object orphaned by that run is merely remembered by the next sweep,
and can only disappear one sweep later.

The durable state is a safety hint, never the source of truth.  The source of
truth is always the current authoritative global reference graph, so a key in
the state that no longer exists is not corruption.

Everything happens under one ``LOCK_EX | LOCK_NB`` on the shared GC lock: plan,
delete and state update.  A writer or another collector holding that lock means
BUSY -- no deletion and no state mutation.  Retry and scheduling belong to
whoever runs this.

Not implemented here: receipt deletion, stale temporary cleanup, unpin,
capacity enforcement, ACCEPTED, delta.
"""

import argparse
import importlib
import os
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
PLANNER_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_gc.py"

SWEEP_SCHEMA_VERSION = 1
SWEEP_STATUS_SWEPT = "SWEPT"

# An operational batch size, not a capacity bound.
MAX_OBJECT_DELETIONS_PER_RUN = 1000


class ObservationGCObjectError(ValueError):
    """The store, the plan, the state, or a deletion target is not safe."""


def _load_planner_module():
    try:
        status = PLANNER_MODULE_PATH.lstat()
    except OSError as exc:
        raise ObservationGCObjectError("planner module is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationGCObjectError("planner module is not regular")
    resolved = PLANNER_MODULE_PATH.resolve()
    if resolved.parent != REPOSITORY_ROOT:
        raise ObservationGCObjectError("planner module escaped repository")
    try:
        module = importlib.import_module("provider_observation_gc")
    except Exception as exc:
        raise ObservationGCObjectError("planner module import failed") from exc
    if Path(module.__file__).resolve() != resolved:
        raise ObservationGCObjectError("planner module resolved outside repository")
    return module


_gc = _load_planner_module()
_store = _gc._store

ObservationGCBusyError = _gc.ObservationGCBusyError


def _bounded_batch(value):
    if value is None:
        return MAX_OBJECT_DELETIONS_PER_RUN
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value <= 0
        or value > MAX_OBJECT_DELETIONS_PER_RUN
    ):
        raise ObservationGCObjectError("deletion batch size is invalid")
    return value


def _split_object_key(key):
    match = _gc._OBJECT_KEY_RE.fullmatch(key) if isinstance(key, str) else None
    if match is None or match.group(1) not in _store.STORE_OBJECT_KINDS:
        raise ObservationGCObjectError("object key is unsupported")
    return match.group(1), match.group(2)


def _assert_object_is_deletable(parent_fd, name):
    try:
        status = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        raise ObservationGCObjectError("semantic object cannot be inspected") from exc
    if not stat.S_ISREG(status.st_mode):
        raise ObservationGCObjectError("semantic object is not a regular file")
    if status.st_uid != os.geteuid():
        raise ObservationGCObjectError("semantic object owner is invalid")
    if stat.S_IMODE(status.st_mode) != _store.FILE_MODE:
        raise ObservationGCObjectError("semantic object mode is invalid")
    if status.st_size > _store.MAX_OBJECT_BYTES:
        raise ObservationGCObjectError("semantic object exceeds its size bound")


def _delete_objects(v1_fd, keys):
    """Remove the given objects, shard by shard.  Directories are never removed."""

    by_shard = {}
    for key in keys:
        object_kind, semantic_sha = _split_object_key(key)
        by_shard.setdefault((object_kind, semantic_sha[:2]), []).append(
            (key, semantic_sha)
        )

    deleted = []
    with _gc._child_directory(v1_fd, "objects") as objects_fd:
        for object_kind, shard in sorted(by_shard):
            with _gc._child_directory(objects_fd, object_kind) as kind_fd, (
                _gc._child_directory(kind_fd, "sha256")
            ) as digest_fd, _gc._child_directory(digest_fd, shard) as shard_fd:
                for key, semantic_sha in by_shard[(object_kind, shard)]:
                    name = f"{semantic_sha}.json"
                    _assert_object_is_deletable(shard_fd, name)
                    try:
                        os.unlink(name, dir_fd=shard_fd)
                    except OSError as exc:
                        raise ObservationGCObjectError(
                            "semantic object cannot be removed"
                        ) from exc
                    deleted.append(key)
                os.fsync(shard_fd)
    return deleted


def _open_or_create_state_directory(v1_fd):
    try:
        os.mkdir(_gc.V1_GC_ENTRY, _store.DIRECTORY_MODE, dir_fd=v1_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        raise ObservationGCObjectError("GC state namespace cannot be created") from exc
    else:
        os.chmod(
            _gc.V1_GC_ENTRY,
            _store.DIRECTORY_MODE,
            dir_fd=v1_fd,
            follow_symlinks=False,
        )
        os.fsync(v1_fd)
    try:
        gc_fd = os.open(_gc.V1_GC_ENTRY, _gc._DIR_FLAGS, dir_fd=v1_fd)
    except OSError as exc:
        raise ObservationGCObjectError("GC state namespace is unsafe") from exc
    try:
        _store._validate_directory_stat(
            os.fstat(gc_fd), label="GC state namespace"
        )
    except Exception:
        os.close(gc_fd)
        raise
    return gc_fd


def _write_orphan_state(v1_fd, keys):
    """Replace the durable state atomically.  This is mutable GC state."""

    document = {
        "orphan_state_schema_version": _gc.ORPHAN_STATE_SCHEMA_VERSION,
        "unreferenced_object_keys": list(keys),
    }
    _gc.validate_orphan_state(document)
    payload = _store._canonical_bytes(document)
    if len(payload) > _gc.MAX_ORPHAN_STATE_BYTES:
        raise ObservationGCObjectError("GC orphan state exceeds its size bound")

    gc_fd = _open_or_create_state_directory(v1_fd)
    try:
        temporary = f".gc.tmp-{os.getpid()}-{os.urandom(16).hex()}"
        fd = None
        try:
            fd = os.open(
                temporary, _store._WRITE_FLAGS, _store.FILE_MODE, dir_fd=gc_fd
            )
            os.fchmod(fd, _store.FILE_MODE)
            offset = 0
            view = memoryview(payload)
            while offset < len(view):
                written = os.write(fd, view[offset:])
                if written <= 0:
                    raise ObservationGCObjectError("GC orphan state write stalled")
                offset += written
            os.fsync(fd)
        finally:
            if fd is not None:
                os.close(fd)
        try:
            os.replace(
                temporary,
                _gc.ORPHAN_STATE_NAME,
                src_dir_fd=gc_fd,
                dst_dir_fd=gc_fd,
            )
        except OSError as exc:
            try:
                os.unlink(temporary, dir_fd=gc_fd)
            except FileNotFoundError:
                pass
            raise ObservationGCObjectError(
                "GC orphan state cannot be published"
            ) from exc
        os.fsync(gc_fd)
    finally:
        os.close(gc_fd)


def sweep_objects(
    root,
    *,
    retention_target=None,
    max_scan_entries=None,
    toolkit=None,
    max_deletions=None,
):
    """Delete objects unreferenced in two consecutive authoritative sweeps."""

    batch = _bounded_batch(max_deletions)
    try:
        toolkit = _gc._Toolkit() if toolkit is None else toolkit
        with _gc.locked_plan(
            root,
            retention_target=retention_target,
            max_scan_entries=max_scan_entries,
            toolkit=toolkit,
        ) as (v1_fd, plan):
            if plan["plan_consistency"] != _gc.PLAN_CONSISTENCY_AUTHORITATIVE:
                raise ObservationGCObjectError("plan is not authoritative")
            current = tuple(plan["objects"]["unreferenced_object_keys"])
            for key in current:
                _split_object_key(key)
            _present, previous = _gc.read_orphan_state(v1_fd, toolkit=toolkit)

            eligible = sorted(set(previous) & set(current))
            selected = eligible[:batch]
            deleted = _delete_objects(v1_fd, selected) if selected else []
            _write_orphan_state(v1_fd, sorted(set(current) - set(deleted)))
            return {
                "eligible_object_count": len(eligible),
                "object_deleted_count": len(deleted),
                "previously_seen_orphan_count": len(previous),
                "receipt_deleted_count": 0,
                "remaining_eligible_count": len(eligible) - len(deleted),
                "status": SWEEP_STATUS_SWEPT,
                "sweep_batch_size": batch,
                "sweep_schema_version": SWEEP_SCHEMA_VERSION,
                "unreferenced_object_count": len(current),
            }
    except ObservationGCBusyError:
        raise
    except ObservationGCObjectError:
        raise
    except Exception as exc:
        raise ObservationGCObjectError("object sweep failed") from exc


def summary_bytes(summary):
    """Canonical UTF-8 bytes for one sweep summary."""

    try:
        return _store._canonical_bytes(summary)
    except _store.ObservationStoreError as exc:
        raise ObservationGCObjectError("summary is not strict JSON") from exc


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise ObservationGCObjectError("sweep arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    sweep = subparsers.add_parser("sweep", add_help=False)
    sweep.add_argument("--store-root", required=True, type=Path)
    # Deleting requires saying so.  The dry run is
    # `provider_observation_gc.py plan`, which already lists unreferenced
    # objects.
    sweep.add_argument("--commit", action="store_true")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.mode != "sweep":
            raise ObservationGCObjectError("sweep mode is invalid")
        if not args.commit:
            raise ObservationGCObjectError("refusing to delete without --commit")
        summary = sweep_objects(args.store_root)
        payload = summary_bytes(summary)
    except ObservationGCBusyError:
        print("OBSERVATION_GC_OBJECTS: BUSY", file=sys.stderr)
        return 4
    except Exception:
        print("OBSERVATION_GC_OBJECTS: FAILED", file=sys.stderr)
        return 3
    print(payload.decode("utf-8"))
    return 0


__all__ = [
    "MAX_OBJECT_DELETIONS_PER_RUN",
    "SWEEP_SCHEMA_VERSION",
    "ObservationGCBusyError",
    "ObservationGCObjectError",
    "summary_bytes",
    "sweep_objects",
]


if __name__ == "__main__":
    raise SystemExit(main())
