#!/usr/bin/env python3

"""Read-only retention and GC planner for the local observation store.

This module observes ``FilesystemObservationStore`` v1 and
reports what a future collector *would* consider, and nothing else.  It is
read-only by construction: it contains no unlink, remove, rmdir, rmtree,
mkdir, link, rename, chmod or write call, and it never opens a store path for
writing.  There is no ``--commit`` mode to enable.

Consistency contract.  Every writer -- ``put_observation`` and pin creation --
holds ``v1/locks/gc.lock`` in shared mode for the whole of its publication, and
this planner takes that same lock exclusively and non-blocking before it looks
at anything.  A plan therefore never observes a half-published object, receipt
or pin, and is stamped ``plan_consistency = "AUTHORITATIVE"``.

If a writer holds the lock the planner does not wait and does not plan on an
inconsistent snapshot: it raises ``ObservationGCBusyError``.  Writers always
win, because the monitor must never be delayed by a collector.  Planning stays
read-only regardless: ``authorizes_deletion`` and ``deletion_supported`` remain
false, and there is still no code path that removes anything.

The scan order is pins, then receipts, then objects -- the reverse of the order
in which those entries are created.  A pin is only published after its receipt,
and a receipt only after its object, and none of the three is ever deleted
today.  Scanning in reverse creation order therefore guarantees that whatever
an earlier pass observed still has its target visible to a later pass, so a pin
without its receipt, or a receipt without its object, is genuine corruption
rather than a concurrency artefact, and is reported by failing closed.

Temporary files left behind by a hard-killed writer are recognised by their
exact name shape and counted, not mistaken for corruption and never removed.
Any other unknown name still aborts the scan.

Retention target.  Retention is driven by a receipt *count* per source, and
that count is a **target, not a strict maximum**.  Protected roots and
indivisible ``fetched_at`` tie groups always win over the target, so a source
may legitimately retain more receipts than the target asks for; the plan
reports that as ``protected_overflow_count`` with
``retention_target_satisfied = false`` rather than proposing a protected
receipt for deletion.  Nothing is ever deleted merely to reach the number.

Wall clock age is never a deletion criterion in this slice: the planner reads
no system clock at all, and the seven-day figure is advisory reporting only,
measured against the newest ``fetched_at`` of each source rather than against
``now()``.  Ambiguous ordering fails toward retention.

Safety pins (``v1/pins``) are active roots: a valid pin protects its receipt,
and the receipt in turn keeps its object marked.  A malformed pin, or a pin
whose target receipt is absent, aborts the whole plan -- a pin is never quietly
ignored.  ``v1/gc`` holds the collector's durable orphan state, which this
module reads and validates but never writes -- only the object sweeper writes
it.  Reserved and not implemented here: accepted references (``v1/refs``),
which must be absent or empty.  Anything unrecognised in either namespace, or
any unknown entry under ``v1``, aborts the scan rather than being classified.

Unresolved invariant recorded for slice 2A-2b.6c.6: because concurrent puts for
different sources will hold the shared GC lock simultaneously, a naive
"measure, compare, then write" capacity check cannot give a strict hard bound —
two puts can pass the check concurrently.  That slice will need a reservation
or serialization protocol, or an explicitly bounded overshoot contract.  No
byte limit proposed anywhere is strict until then.

This module performs no network access, spawns no process other than the
existing pinned-toolkit verification, and never reads a semantic object payload.
"""

import argparse
from contextlib import contextmanager
import fcntl
import importlib
import os
from pathlib import Path
import re
import stat
import sys
import types


REPOSITORY_ROOT = Path(__file__).resolve().parent

PLAN_SCHEMA_VERSION = 1

# Retained for readers of older plans.  This planner never emits it: it either
# holds the exclusive GC lock, or it refuses to plan at all.
PLAN_CONSISTENCY_ADVISORY = "ADVISORY"
PLAN_CONSISTENCY_AUTHORITATIVE = "AUTHORITATIVE"
PLAN_CONSISTENCIES = frozenset(
    {PLAN_CONSISTENCY_ADVISORY, PLAN_CONSISTENCY_AUTHORITATIVE}
)

ROOT_KIND_RECEIPT = "receipt"
ROOT_KIND_PIN = "pin"
# Active since slice 2A-2b.7k: an accepted root protects both the view object
# it names and the receipt that promoted it.
ROOT_KIND_ACCEPTED = "accepted"
ROOT_KINDS = (ROOT_KIND_RECEIPT, ROOT_KIND_PIN, ROOT_KIND_ACCEPTED)
ACTIVE_ROOT_KINDS = frozenset(
    {ROOT_KIND_RECEIPT, ROOT_KIND_PIN, ROOT_KIND_ACCEPTED}
)

# A retention target, not a hard maximum.  Protections and tie safety may
# legitimately keep more than this; capacity bounds are slice 6c.6.
RETENTION_TARGET_RECEIPTS_PER_SOURCE = 1008
ADVISORY_AGE_DAYS = 7
MAX_SCAN_ENTRIES = 1000000

V1_REQUIRED_ENTRIES = frozenset({"locks", "objects", "sources"})
# Nothing is reserved-and-empty any more: ``refs`` now holds accepted roots.
V1_RESERVED_EMPTY_ENTRIES = frozenset()
V1_PIN_ENTRY = "pins"
V1_GC_ENTRY = "gc"
V1_REFS_ENTRY = "refs"
V1_KNOWN_ENTRIES = (
    V1_REQUIRED_ENTRIES
    | V1_RESERVED_EMPTY_ENTRIES
    | {V1_PIN_ENTRY, V1_GC_ENTRY, V1_REFS_ENTRY}
)

# The collector's own durable state.  This planner reads and validates it; only
# the object sweeper writes it.
ORPHAN_STATE_NAME = "orphan_seen_v1.json"
ORPHAN_STATE_SCHEMA_VERSION = 1
ORPHAN_STATE_FIELDS = frozenset(
    {"orphan_state_schema_version", "unreferenced_object_keys"}
)
MAX_ORPHAN_STATE_KEYS = 65536
MAX_ORPHAN_STATE_BYTES = 8 * 1024 * 1024

_JSON_NAME_RE = re.compile(r"^([0-9a-f]{64})\.json$")
_SHA256_NAME_RE = re.compile(r"^[0-9a-f]{64}$")
_SHARD_NAME_RE = re.compile(r"^[0-9a-f]{2}$")
_LOCK_NAME_RE = re.compile(r"^(?:[0-9a-f]{64}|gc|capacity)\.lock$")
# The store's own publication temporaries: ".<prefix>.tmp-<pid>-<32 hex>".
# Left behind only by a hard-killed writer.  Counted, never classified as
# corruption, never removed here.
_TEMPORARY_NAME_RE = re.compile(
    r"^\.(object|receipt|pin|gc|accept)\.tmp-[0-9]{1,10}-[0-9a-f]{32}$"
)
_OBJECT_KEY_RE = re.compile(r"^([a-z0-9_]{1,64})/([0-9a-f]{64})$")

DECISION_HOLD = "HOLD"


class ObservationGCError(ValueError):
    """The store, its layout, or the toolkit boundary is not plannable."""


class ObservationGCBusyError(ObservationGCError):
    """A writer holds the GC lock; no plan is produced."""


def _load_repository_module(filename, module_name):
    path = REPOSITORY_ROOT / filename
    try:
        status = path.lstat()
    except OSError as exc:
        raise ObservationGCError("repository module is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationGCError("repository module is not regular")
    resolved = path.resolve()
    if resolved.parent != REPOSITORY_ROOT:
        raise ObservationGCError("repository module escaped repository")
    try:
        module = importlib.import_module(module_name)
    except Exception as exc:
        raise ObservationGCError("repository module import failed") from exc
    if Path(module.__file__).resolve() != resolved:
        raise ObservationGCError("repository module resolved outside repository")
    return module


_store = _load_repository_module(
    "provider_observation_store.py", "provider_observation_store"
)
_pin = _load_repository_module(
    "provider_observation_pin.py", "provider_observation_pin"
)
_accept = _load_repository_module(
    "provider_observation_accept.py", "provider_observation_accept"
)

_DIR_FLAGS = _store._DIR_FLAGS

# The store's receipt validator only consults ``_max_object_bytes`` on its
# instance.  Reusing the validator through this context object keeps one
# implementation of receipt validation instead of a second, driftable copy,
# and avoids constructing a store, whose initializer may create directories.
_RECEIPT_VALIDATOR = _store.FilesystemObservationStore._validate_receipt
_RECEIPT_VALIDATOR_CONTEXT = types.SimpleNamespace(
    _max_object_bytes=_store.MAX_OBJECT_BYTES
)
_OPEN_REGULAR = _store.FilesystemObservationStore._open_regular
_VALIDATE_ROOT_PATH = _store.FilesystemObservationStore._validate_root_path


class _Toolkit:
    """Read-only view of the exactly pinned toolkit contract."""

    def __init__(self, codec=None):
        try:
            self._codec = (
                codec if codec is not None else _store._ToolkitArtifactCodec()
            )
        except Exception as exc:
            raise ObservationGCError("toolkit pin verification failed") from exc

        artifact_module = getattr(self._codec, "_artifact_module", None)
        payload_digest = getattr(artifact_module, "_payload_sha256", None)
        if payload_digest is None:
            raise ObservationGCError("toolkit payload digest API is missing")
        self._payload_digest = payload_digest

        try:
            clock_module = importlib.import_module("bbprogram.clock")
        except Exception as exc:
            raise ObservationGCError("toolkit clock API import failed") from exc
        try:
            toolkit_root = _store.resolve_toolkit_root()
        except _store.ObservationStoreError as exc:
            raise ObservationGCError("toolkit root is not resolvable") from exc
        expected_clock = (
            toolkit_root / "program-intelligence" / "bbprogram" / "clock.py"
        ).resolve()
        if Path(clock_module.__file__).resolve() != expected_clock:
            raise ObservationGCError("toolkit clock API resolved outside pin")
        self._parse_timestamp = clock_module.parse_timestamp

    def loads(self, text):
        try:
            return self._codec.loads(text)
        except Exception as exc:
            raise ObservationGCError("stored JSON is invalid") from exc

    def binding_digest(self, binding):
        """Digest one observation binding under the pinned contract.

        Both the toolkit digest and the store's own canonical encoding are
        computed and compared, so a serialization drift between the two fails
        closed instead of silently weakening the check.
        """

        if not isinstance(binding, dict):
            raise ObservationGCError("observation binding must be an object")
        try:
            toolkit_digest = self._payload_digest(binding)
        except Exception as exc:
            raise ObservationGCError("observation binding is not encodable") from exc
        monitor_digest = _store._sha256_bytes(_store._canonical_bytes(binding))
        if toolkit_digest != monitor_digest:
            raise ObservationGCError("binding digest contract drifted")
        return toolkit_digest

    def parse_timestamp(self, value):
        try:
            return self._parse_timestamp(value, label="receipt fetched_at")
        except Exception as exc:
            raise ObservationGCError("receipt fetched_at is invalid") from exc


class _ScanBudget:
    def __init__(self, maximum=None):
        maximum = MAX_SCAN_ENTRIES if maximum is None else maximum
        if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum <= 0:
            raise ObservationGCError("scan bound is invalid")
        self.maximum = maximum
        self.used = 0
        self.stale_temporary_entries = 0

    def spend(self, count):
        self.used += count
        if self.used > self.maximum:
            raise ObservationGCError("store scan exceeded its entry bound")

    def note_temporary(self):
        self.stale_temporary_entries += 1


class _ReceiptRecord:
    __slots__ = (
        "decision_status",
        "moment",
        "object_key",
        "receipt_id",
        "run_id",
        "source",
        "source_key",
    )

    def __init__(self, *, receipt, moment):
        reference = receipt["artifact_ref"]
        self.decision_status = receipt["status"]["decision_status"]
        self.moment = moment
        self.object_key = (reference["object_kind"], reference["semantic_sha256"])
        self.receipt_id = receipt["receipt_id"]
        self.run_id = receipt["run_id"]
        self.source = dict(receipt["source"])
        self.source_key = receipt["source_key"]


def _open_store_root(path):
    """Open an existing store root without creating any component."""

    parts = path.parts[1:]
    if not parts:
        raise ObservationGCError("filesystem root cannot be the store root")
    current_fd = os.open("/", _DIR_FLAGS)
    try:
        for component in parts:
            try:
                next_fd = os.open(component, _DIR_FLAGS, dir_fd=current_fd)
            except FileNotFoundError:
                raise ObservationGCError("store root does not exist") from None
            except OSError as exc:
                raise ObservationGCError("store root path is unsafe") from exc
            os.close(current_fd)
            current_fd = next_fd
        _store._validate_directory_stat(os.fstat(current_fd), label="store root")
        return current_fd
    except Exception:
        os.close(current_fd)
        raise


@contextmanager
def _child_directory(parent_fd, name):
    if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
        raise ObservationGCError("store path component is invalid")
    try:
        child_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        raise ObservationGCError("store directory is missing") from None
    except OSError as exc:
        raise ObservationGCError("store directory is unsafe") from exc
    try:
        _store._validate_directory_stat(
            os.fstat(child_fd), label="store directory"
        )
        yield child_fd
    finally:
        os.close(child_fd)


def _listing(parent_fd, budget):
    try:
        names = os.listdir(parent_fd)
    except OSError as exc:
        raise ObservationGCError("store directory cannot be listed") from exc
    budget.spend(len(names))
    return sorted(names)


def _read_bounded_file(parent_fd, filename, *, maximum, label):
    try:
        fd, status = _OPEN_REGULAR(
            parent_fd, filename, maximum=maximum, label=label
        )
    except _store.ObservationStoreError as exc:
        raise ObservationGCError(f"{label} is unsafe") from exc
    try:
        payload = _store._read_bounded_regular(
            fd, status.st_size, maximum, label=label
        )
    except _store.ObservationStoreError as exc:
        raise ObservationGCError(f"{label} is unreadable") from exc
    finally:
        os.close(fd)
    return payload


def _read_receipt_bytes(parent_fd, filename):
    return _read_bounded_file(
        parent_fd,
        filename,
        maximum=_store.MAX_RECEIPT_BYTES,
        label="observation receipt",
    )


def _load_receipt(parent_fd, filename, receipt_id, source_key, toolkit):
    payload = _read_receipt_bytes(parent_fd, filename)
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ObservationGCError("observation receipt is not UTF-8") from exc
    receipt = toolkit.loads(text)
    if not isinstance(receipt, dict):
        raise ObservationGCError("observation receipt root is invalid")
    try:
        _RECEIPT_VALIDATOR(
            _RECEIPT_VALIDATOR_CONTEXT, receipt, expected_id=receipt_id
        )
    except _store.ObservationStoreError as exc:
        raise ObservationGCError("observation receipt is invalid") from exc
    except Exception as exc:
        raise ObservationGCError("receipt validator contract drifted") from exc
    if receipt["source_key"] != source_key:
        raise ObservationGCError("observation receipt is under a foreign source")
    if _store._canonical_bytes(receipt) != payload:
        raise ObservationGCError("observation receipt is not canonical")
    binding = receipt["observation_binding"]
    if toolkit.binding_digest(binding) != receipt["artifact_ref"][
        "binding_payload_sha256"
    ]:
        raise ObservationGCError("observation receipt binding digest mismatch")
    moment = toolkit.parse_timestamp(binding.get("fetched_at"))
    return _ReceiptRecord(receipt=receipt, moment=moment)


def _scan_reserved(v1_fd, name, budget):
    """A reserved namespace must be absent or empty; anything else aborts."""

    try:
        child_fd = os.open(name, _DIR_FLAGS, dir_fd=v1_fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ObservationGCError("reserved store namespace is unsafe") from exc
    try:
        _store._validate_directory_stat(
            os.fstat(child_fd), label="reserved store namespace"
        )
        if _listing(child_fd, budget):
            raise ObservationGCError(
                "reserved store namespace is populated and unresolvable"
            )
    finally:
        os.close(child_fd)
    return True


@contextmanager
def _exclusive_gc_lock(v1_fd):
    """Hold ``v1/locks/gc.lock`` exclusively, or refuse to plan at all."""

    with _child_directory(v1_fd, "locks") as locks_fd:
        try:
            fd, _status = _OPEN_REGULAR(
                locks_fd, _store.GC_LOCK_NAME, maximum=0, label="GC lock"
            )
        except _store.ObservationStoreError as exc:
            raise ObservationGCError("GC lock is missing or unsafe") from exc
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ObservationGCBusyError("GC lock is held by a writer") from exc
            except OSError as exc:
                raise ObservationGCError("GC lock operation failed") from exc
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def validate_orphan_state(document):
    """Strictly validate the collector's durable orphan state.  Pure: no I/O.

    The state is only a safety hint -- an object may be deleted only if it was
    already unreferenced in the previous sweep *and* is unreferenced in the
    current authoritative plan.  The reference graph remains the source of
    truth, so a key here that no longer exists is not corruption.
    """

    if not isinstance(document, dict):
        raise ObservationGCError("GC orphan state must be an object")
    if set(document) != set(ORPHAN_STATE_FIELDS):
        raise ObservationGCError("GC orphan state fields do not match schema")
    version = document["orphan_state_schema_version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != ORPHAN_STATE_SCHEMA_VERSION
    ):
        raise ObservationGCError("GC orphan state version is invalid")
    keys = document["unreferenced_object_keys"]
    if not isinstance(keys, list) or len(keys) > MAX_ORPHAN_STATE_KEYS:
        raise ObservationGCError("GC orphan state key list is invalid")
    previous = None
    for key in keys:
        if not isinstance(key, str):
            raise ObservationGCError("GC orphan state key is not text")
        match = _OBJECT_KEY_RE.fullmatch(key)
        if match is None or match.group(1) not in _store.STORE_OBJECT_KINDS:
            raise ObservationGCError("GC orphan state key is unsupported")
        if previous is not None and key <= previous:
            raise ObservationGCError("GC orphan state keys are not sorted")
        previous = key
    return document


def read_orphan_state(v1_fd, *, toolkit, budget=None):
    """Return ``(present, keys)`` for the durable orphan state.

    Absent or empty ``v1/gc`` is normal.  Anything unrecognised in it, or a
    state document that does not validate, aborts rather than being ignored.
    """

    budget = _ScanBudget() if budget is None else budget
    try:
        gc_fd = os.open(V1_GC_ENTRY, _DIR_FLAGS, dir_fd=v1_fd)
    except FileNotFoundError:
        return False, ()
    except OSError as exc:
        raise ObservationGCError("GC state namespace is unsafe") from exc
    try:
        _store._validate_directory_stat(
            os.fstat(gc_fd), label="GC state namespace"
        )
        document = None
        for name in _listing(gc_fd, budget):
            if _TEMPORARY_NAME_RE.fullmatch(name):
                budget.note_temporary()
                continue
            if name != ORPHAN_STATE_NAME:
                raise ObservationGCError("GC state namespace holds unknown entries")
            payload = _read_bounded_file(
                gc_fd,
                name,
                maximum=MAX_ORPHAN_STATE_BYTES,
                label="GC orphan state",
            )
            try:
                text = payload.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise ObservationGCError("GC orphan state is not UTF-8") from exc
            document = validate_orphan_state(toolkit.loads(text))
            if _store._canonical_bytes(document) != payload:
                raise ObservationGCError("GC orphan state is not canonical")
    finally:
        os.close(gc_fd)
    if document is None:
        return False, ()
    return True, tuple(document["unreferenced_object_keys"])


def _scan_accepted(v1_fd, toolkit, budget):
    """Read every accepted root.  A malformed root is never quietly ignored."""

    try:
        refs_fd = os.open(V1_REFS_ENTRY, _DIR_FLAGS, dir_fd=v1_fd)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ObservationGCError("accepted namespace is unsafe") from exc
    documents = []
    try:
        _store._validate_directory_stat(
            os.fstat(refs_fd), label="accepted namespace"
        )
        for filename in _listing(refs_fd, budget):
            if _TEMPORARY_NAME_RE.fullmatch(filename):
                budget.note_temporary()
                continue
            match = _accept.ROOT_NAME_RE.fullmatch(filename)
            if match is None:
                raise ObservationGCError("accepted root filename is unsupported")
            payload = _read_bounded_file(
                refs_fd,
                filename,
                maximum=_accept.MAX_ACCEPTED_ROOT_BYTES,
                label="accepted root",
            )
            try:
                text = payload.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise ObservationGCError("accepted root is not UTF-8") from exc
            document = toolkit.loads(text)
            try:
                _accept.validate_accepted_root(document)
            except _accept.ObservationAcceptError as exc:
                raise ObservationGCError("accepted root is invalid") from exc
            if document["accepted_root_id"] != match.group(1):
                raise ObservationGCError(
                    "accepted root identity does not match its path"
                )
            if _store._canonical_bytes(document) != payload:
                raise ObservationGCError("accepted root is not canonical")
            documents.append(document)
    finally:
        os.close(refs_fd)
    return documents


def _scan_pins(v1_fd, toolkit, budget):
    """Read every safety pin.  A pin is never quietly ignored."""

    try:
        pins_fd = os.open(V1_PIN_ENTRY, _DIR_FLAGS, dir_fd=v1_fd)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ObservationGCError("pin namespace is unsafe") from exc
    documents = []
    try:
        _store._validate_directory_stat(
            os.fstat(pins_fd), label="pin namespace"
        )
        for filename in _listing(pins_fd, budget):
            if _TEMPORARY_NAME_RE.fullmatch(filename):
                budget.note_temporary()
                continue
            match = _pin.PIN_NAME_RE.fullmatch(filename)
            if match is None:
                raise ObservationGCError("safety pin filename is unsupported")
            payload = _read_bounded_file(
                pins_fd,
                filename,
                maximum=_pin.MAX_PIN_BYTES,
                label="safety pin",
            )
            try:
                text = payload.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise ObservationGCError("safety pin is not UTF-8") from exc
            document = toolkit.loads(text)
            try:
                _pin.validate_pin_document(document)
            except _pin.ObservationPinError as exc:
                raise ObservationGCError("safety pin is invalid") from exc
            if document["pin_id"] != match.group(1):
                raise ObservationGCError("safety pin identity does not match its path")
            if _store._canonical_bytes(document) != payload:
                raise ObservationGCError("safety pin is not canonical")
            documents.append(document)
    finally:
        os.close(pins_fd)
    return documents


def _scan_locks(v1_fd, budget):
    with _child_directory(v1_fd, "locks") as locks_fd:
        for name in _listing(locks_fd, budget):
            if not _LOCK_NAME_RE.fullmatch(name):
                raise ObservationGCError("store lock filename is unsupported")
            try:
                status = os.stat(name, dir_fd=locks_fd, follow_symlinks=False)
            except OSError as exc:
                raise ObservationGCError("store lock cannot be inspected") from exc
            try:
                _store._validate_regular_stat(
                    status, label="source lock", maximum=0
                )
            except _store.ObservationStoreError as exc:
                raise ObservationGCError("store lock is unsafe") from exc


def _scan_sources(v1_fd, toolkit, budget):
    records = {}
    with _child_directory(v1_fd, "sources") as sources_fd:
        for source_key in _listing(sources_fd, budget):
            if not _SHA256_NAME_RE.fullmatch(source_key):
                raise ObservationGCError("store source directory is unsupported")
            with _child_directory(sources_fd, source_key) as source_fd:
                names = _listing(source_fd, budget)
                if set(names) - {"receipts"}:
                    raise ObservationGCError("store source holds unknown entries")
                found = []
                if "receipts" in names:
                    with _child_directory(source_fd, "receipts") as receipts_fd:
                        for filename in _listing(receipts_fd, budget):
                            if _TEMPORARY_NAME_RE.fullmatch(filename):
                                budget.note_temporary()
                                continue
                            match = _JSON_NAME_RE.fullmatch(filename)
                            if match is None:
                                raise ObservationGCError(
                                    "store receipt filename is unsupported"
                                )
                            found.append(
                                _load_receipt(
                                    receipts_fd,
                                    filename,
                                    match.group(1),
                                    source_key,
                                    toolkit,
                                )
                            )
                records[source_key] = found
    return records


def _scan_objects(v1_fd, budget):
    """Record object identity and size from stat only; never read a payload."""

    sizes = {}
    with _child_directory(v1_fd, "objects") as objects_fd:
        for object_kind in _listing(objects_fd, budget):
            if object_kind not in _store.STORE_OBJECT_KINDS:
                raise ObservationGCError("store object kind is unsupported")
            with _child_directory(objects_fd, object_kind) as kind_fd:
                names = _listing(kind_fd, budget)
                if set(names) - {"sha256"}:
                    raise ObservationGCError("store object kind holds unknown entries")
                if "sha256" not in names:
                    continue
                with _child_directory(kind_fd, "sha256") as digest_fd:
                    for shard in _listing(digest_fd, budget):
                        if not _SHARD_NAME_RE.fullmatch(shard):
                            raise ObservationGCError("store object shard is unsupported")
                        with _child_directory(digest_fd, shard) as shard_fd:
                            for filename in _listing(shard_fd, budget):
                                if _TEMPORARY_NAME_RE.fullmatch(filename):
                                    budget.note_temporary()
                                    continue
                                match = _JSON_NAME_RE.fullmatch(filename)
                                if match is None:
                                    raise ObservationGCError(
                                        "store object filename is unsupported"
                                    )
                                semantic_sha = match.group(1)
                                if semantic_sha[:2] != shard:
                                    raise ObservationGCError(
                                        "store object is in the wrong shard"
                                    )
                                try:
                                    status = os.stat(
                                        filename,
                                        dir_fd=shard_fd,
                                        follow_symlinks=False,
                                    )
                                except OSError as exc:
                                    raise ObservationGCError(
                                        "semantic object cannot be inspected"
                                    ) from exc
                                try:
                                    _store._validate_regular_stat(
                                        status,
                                        label="semantic object",
                                        maximum=_store.MAX_OBJECT_BYTES,
                                    )
                                except _store.ObservationStoreError as exc:
                                    raise ObservationGCError(
                                        "semantic object is unsafe"
                                    ) from exc
                                sizes[(object_kind, semantic_sha)] = status.st_size
    return sizes


def _descending_groups(records):
    """Group receipts by instant, newest first, so ties stay indivisible."""

    ordered = sorted(records, key=lambda record: (record.moment, record.receipt_id))
    groups = []
    for record in ordered:
        if groups and groups[-1][0] == record.moment:
            groups[-1][1].append(record)
        else:
            groups.append((record.moment, [record]))
    groups.reverse()
    return groups


def _source_plan(
    source_key, records, *, retention_target, pinned_ids=(), accepted_ids=()
):
    groups = _descending_groups(records)
    latest_set = sorted(record.receipt_id for record in groups[0][1]) if groups else []

    holds = [
        record for record in records if record.decision_status == DECISION_HOLD
    ]
    latest_hold = None
    if holds:
        latest_hold = max(
            holds, key=lambda record: (record.moment, record.receipt_id)
        ).receipt_id

    window = []
    beyond_window = []
    count = 0
    for _moment, group in groups:
        if count < retention_target:
            # A tie group is indivisible, so the group crossing the target is
            # kept whole.  The target is a target, never a strict maximum.
            window.extend(group)
            count += len(group)
        else:
            beyond_window.extend(group)

    pinned = sorted(set(pinned_ids))
    accepted = sorted(set(accepted_ids))
    protected = set(latest_set) | set(pinned) | set(accepted)
    if latest_hold is not None:
        protected.add(latest_hold)

    candidates = sorted(
        record.receipt_id
        for record in beyond_window
        if record.receipt_id not in protected
    )
    protected_beyond_window = sorted(
        record.receipt_id
        for record in beyond_window
        if record.receipt_id in protected
    )

    newest = groups[0][0] if groups else None
    oldest = groups[-1][0] if groups else None
    advisory_age_count = 0
    if newest is not None:
        threshold = ADVISORY_AGE_DAYS * 86400
        advisory_age_count = sum(
            1
            for record in records
            if (newest - record.moment).total_seconds() > threshold
        )

    retained_count = len(records) - len(candidates)
    return {
        "advisory": {
            "age_days_threshold": ADVISORY_AGE_DAYS,
            "age_reference": "newest_fetched_at_in_source",
            "distinct_fetched_at_count": len(groups),
            "newest_fetched_at": _format_moment(newest),
            "oldest_fetched_at": _format_moment(oldest),
            "receipts_beyond_age_threshold": advisory_age_count,
            "tie_group_count": sum(1 for _m, group in groups if len(group) > 1),
        },
        "candidate_receipt_count": len(candidates),
        "candidate_receipt_ids": candidates,
        "protected": {
            "accepted_protected_receipt_ids": accepted,
            "latest_hold_receipt_id": latest_hold,
            "latest_set_receipt_ids": latest_set,
            "pin_protected_receipt_ids": pinned,
            "protected_beyond_window_receipt_ids": protected_beyond_window,
        },
        "protected_overflow_count": max(0, retained_count - retention_target),
        "receipt_count": len(records),
        "retained_receipt_count": retained_count,
        "retention_target_receipt_count": retention_target,
        "retention_target_satisfied": retained_count <= retention_target,
        "source": (
            dict(records[0].source)
            if records
            else {"partition": None, "provider": None, "source_id": None}
        ),
        "source_key": source_key,
    }


def _format_moment(moment):
    """Format a UTC instant exactly as the pinned toolkit clock does."""

    if moment is None:
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _lower_median(values):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def plan_store(root, *, retention_target=None, max_scan_entries=None, toolkit=None):
    """Return one AUTHORITATIVE retention/GC plan for an existing store root.

    Raises ``ObservationGCBusyError`` when a writer holds the GC lock: no plan
    is produced rather than an inconsistent one.  Every other store or
    filesystem anomaly surfaces as ``ObservationGCError``, so the planner has
    exactly one other failure mode, and it is closed.
    """

    try:
        with locked_plan(
            root,
            retention_target=retention_target,
            max_scan_entries=max_scan_entries,
            toolkit=toolkit,
        ) as (_v1_fd, plan):
            return plan
    except ObservationGCError:
        raise
    except _store.ObservationStoreError as exc:
        raise ObservationGCError("store layout is not plannable") from exc
    except OSError as exc:
        raise ObservationGCError("store cannot be inspected safely") from exc


@contextmanager
def locked_plan(root, *, retention_target=None, max_scan_entries=None, toolkit=None):
    """Yield ``(v1_fd, plan)`` while still holding the exclusive GC lock.

    A caller that acts on a plan must act under the very lock that produced it;
    planning, releasing the lock and deleting later would act on a snapshot
    that writers were free to change.  The plan is complete before the caller
    is resumed, so the caller only has to decide what to do with it.

    Errors are raised as-is; ``plan_store`` and any acting caller are the
    single points that convert store or filesystem errors into their own
    closed failure mode.
    """

    if retention_target is None:
        retention_target = RETENTION_TARGET_RECEIPTS_PER_SOURCE
    if (
        isinstance(retention_target, bool)
        or not isinstance(retention_target, int)
        or retention_target <= 0
    ):
        raise ObservationGCError("retention target is invalid")

    budget = _ScanBudget(max_scan_entries)
    try:
        root_path = _VALIDATE_ROOT_PATH(root)
    except _store.ObservationStoreError as exc:
        raise ObservationGCError("store root is not plannable") from exc

    toolkit = _Toolkit() if toolkit is None else toolkit

    root_fd = _open_store_root(root_path)
    try:
        with _child_directory(root_fd, _store.STORE_NAMESPACE) as v1_fd, (
            _exclusive_gc_lock(v1_fd)
        ):
            yield v1_fd, _plan_locked(
                v1_fd,
                retention_target=retention_target,
                budget=budget,
                toolkit=toolkit,
            )
    finally:
        os.close(root_fd)


def _plan_locked(v1_fd, *, retention_target, budget, toolkit):
    """Build one plan from a store already excluded by the GC lock."""

    entries = _listing(v1_fd, budget)
    unknown = set(entries) - V1_KNOWN_ENTRIES
    if unknown:
        raise ObservationGCError("store namespace holds unknown entries")
    missing = V1_REQUIRED_ENTRIES - set(entries)
    if missing:
        raise ObservationGCError("store namespace is incomplete")
    reserved_present = sorted(
        name
        for name in sorted(V1_RESERVED_EMPTY_ENTRIES)
        if _scan_reserved(v1_fd, name, budget)
    )
    _scan_locks(v1_fd, budget)
    gc_state_present, _orphan_keys = read_orphan_state(
        v1_fd, toolkit=toolkit, budget=budget
    )
    # Pins, then receipts, then objects: the reverse of the order in
    # which they are created.  See the module docstring.
    accepted = _scan_accepted(v1_fd, toolkit, budget)
    pins = _scan_pins(v1_fd, toolkit, budget)
    records = _scan_sources(v1_fd, toolkit, budget)
    sizes = _scan_objects(v1_fd, budget)

    pinned_by_source = {}
    for document in pins:
        source_key = document["source_key"]
        receipt_id = document["receipt_id"]
        known = {record.receipt_id for record in records.get(source_key, ())}
        if receipt_id not in known:
            raise ObservationGCError("safety pin targets a missing receipt")
        pinned_by_source.setdefault(source_key, set()).add(receipt_id)

    accepted_by_source = {}
    accepted_object_keys = set()
    for document in accepted:
        source_key = document["source_key"]
        receipt_id = document["receipt_id"]
        known = {record.receipt_id for record in records.get(source_key, ())}
        if receipt_id not in known:
            raise ObservationGCError("accepted root targets a missing receipt")
        accepted_by_source.setdefault(source_key, set()).add(receipt_id)
        view = document["view"]
        accepted_object_keys.add(
            (view["object_kind"], view["semantic_sha256"])
        )

    marked = set()
    for source_records in records.values():
        for record in source_records:
            marked.add(record.object_key)
    # An accepted view is a root in its own right: retention may never orphan
    # the object an accepted state is reconstructed from.
    marked |= accepted_object_keys
    missing_views = sorted(
        f"{kind}/{digest}"
        for kind, digest in accepted_object_keys
        if (kind, digest) not in sizes
    )
    if missing_views:
        raise ObservationGCError("accepted root references a missing view")

    dangling = sorted(
        {f"{kind}/{digest}" for kind, digest in marked if (kind, digest) not in sizes}
    )
    if dangling:
        raise ObservationGCError("retained receipt references a missing object")

    unreferenced = sorted(key for key in sizes if key not in marked)
    all_sizes = list(sizes.values())
    by_kind = {}
    for (object_kind, _digest), size in sizes.items():
        bucket = by_kind.setdefault(object_kind, {"byte_total": 0, "count": 0})
        bucket["byte_total"] += size
        bucket["count"] += 1

    sources = [
        _source_plan(
            source_key,
            records[source_key],
            retention_target=retention_target,
            pinned_ids=pinned_by_source.get(source_key, ()),
            accepted_ids=accepted_by_source.get(source_key, ()),
        )
        for source_key in sorted(records)
    ]
    receipt_total = sum(entry["receipt_count"] for entry in sources)
    candidate_total = sum(entry["candidate_receipt_count"] for entry in sources)
    overflow_total = sum(entry["protected_overflow_count"] for entry in sources)
    unsatisfied_total = sum(
        1 for entry in sources if not entry["retention_target_satisfied"]
    )

    return {
        "advisory_only": {
            "age_is_deletion_criterion": False,
            "pin_expiry_is_enforced": False,
            "wall_clock_used": False,
        },
        "authorizes_deletion": False,
        "bounds": {
            "max_object_bytes": _store.MAX_OBJECT_BYTES,
            "max_receipt_bytes": _store.MAX_RECEIPT_BYTES,
            "max_pin_bytes": _pin.MAX_PIN_BYTES,
            "max_pins": _pin.MAX_PINS,
            "max_scan_entries": budget.maximum,
            "retention_target_is_strict_maximum": False,
            "retention_target_receipts_per_source": retention_target,
            "scanned_entries": budget.used,
        },
        "contract": {
            "active_root_kinds": sorted(ACTIVE_ROOT_KINDS),
            "gc_state_present": gc_state_present,
            "orphan_state_schema_version": ORPHAN_STATE_SCHEMA_VERSION,
            "pin_schema_version": _pin.PIN_SCHEMA_VERSION,
            "receipt_schema_version": _store.RECEIPT_SCHEMA_VERSION,
            "reserved_namespaces_present": reserved_present,
            "reserved_root_kinds": sorted(set(ROOT_KINDS) - ACTIVE_ROOT_KINDS),
            "store_schema_version": _store.STORE_SCHEMA_VERSION,
            "toolkit_head": _store.TOOLKIT_HEAD,
        },
        "deletion_supported": False,
        "objects": {
            "by_kind": by_kind,
            "size_max": max(all_sizes) if all_sizes else None,
            "size_median_lower": _lower_median(all_sizes),
            "size_min": min(all_sizes) if all_sizes else None,
            "unreferenced_object_keys": [
                f"{kind}/{digest}" for kind, digest in unreferenced
            ],
        },
        "plan_consistency": PLAN_CONSISTENCY_AUTHORITATIVE,
        "plan_consistency_reason": (
            "the exclusive GC lock excluded every writer for the whole scan"
        ),
        "plan_schema_version": PLAN_SCHEMA_VERSION,
        "sources": sources,
        "totals": {
            "accepted_root_count": len(accepted),
            "accepted_protected_receipt_count": sum(
                len(entry["protected"]["accepted_protected_receipt_ids"])
                for entry in sources
            ),
            "accepted_view_object_count": len(accepted_object_keys),
            "object_byte_total": sum(all_sizes),
            "object_count": len(sizes),
            "pin_count": len(pins),
            # An operational bound, not a strict concurrent maximum: the writer
            # refuses at the bound, so exceeding it is reported, never fatal.
            "pin_count_exceeds_bound": len(pins) > _pin.MAX_PINS,
            "pin_protected_receipt_count": sum(
                len(entry["protected"]["pin_protected_receipt_ids"])
                for entry in sources
            ),
            "protected_overflow_count": overflow_total,
            "receipt_candidate_count": candidate_total,
            "receipt_count": receipt_total,
            "referenced_object_count": len(marked),
            "retention_target_unsatisfied_source_count": unsatisfied_total,
            "source_count": len(sources),
            "stale_temporary_entry_count": budget.stale_temporary_entries,
            "unreferenced_object_byte_total": sum(sizes[key] for key in unreferenced),
            "unreferenced_object_count": len(unreferenced),
        },
    }


def plan_bytes(plan):
    """Canonical UTF-8 bytes for one plan document."""

    try:
        return _store._canonical_bytes(plan)
    except _store.ObservationStoreError as exc:
        raise ObservationGCError("plan is not strict JSON") from exc


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise ObservationGCError("planner arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    # There is deliberately no commit mode in this slice.
    plan = subparsers.add_parser("plan", add_help=False)
    plan.add_argument("--store-root", required=True, type=Path)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.mode != "plan":
            raise ObservationGCError("planner mode is invalid")
        document = plan_store(args.store_root)
        payload = plan_bytes(document)
    except ObservationGCBusyError:
        print("OBSERVATION_GC: BUSY", file=sys.stderr)
        return 4
    except Exception:
        print("OBSERVATION_GC: FAILED", file=sys.stderr)
        return 3
    print(payload.decode("utf-8"))
    return 0


__all__ = [
    "ACTIVE_ROOT_KINDS",
    "ADVISORY_AGE_DAYS",
    "MAX_ORPHAN_STATE_BYTES",
    "MAX_ORPHAN_STATE_KEYS",
    "MAX_SCAN_ENTRIES",
    "ORPHAN_STATE_FIELDS",
    "ORPHAN_STATE_NAME",
    "ORPHAN_STATE_SCHEMA_VERSION",
    "ObservationGCBusyError",
    "ObservationGCError",
    "PLAN_CONSISTENCY_ADVISORY",
    "PLAN_CONSISTENCY_AUTHORITATIVE",
    "PLAN_SCHEMA_VERSION",
    "RETENTION_TARGET_RECEIPTS_PER_SOURCE",
    "ROOT_KINDS",
    "V1_GC_ENTRY",
    "locked_plan",
    "plan_bytes",
    "plan_store",
    "read_orphan_state",
    "validate_orphan_state",
]


if __name__ == "__main__":
    raise SystemExit(main())
