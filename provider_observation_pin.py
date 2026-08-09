#!/usr/bin/env python3

"""Safety pins for the local observation store (slice 2A-2b.6c.2).

A pin is one immutable statement: *this receipt, and the semantic object it
references, must be preserved by retention and GC*.  That is all it means.  A
pin is not ACCEPTED, not a promotion, not a decision status, not a delta
baseline and not recon eligibility.  NORMALIZED/CANDIDATE still is not
ACCEPTED.

The pin document carries no time at all.  A timestamp inside the identity
would break idempotency (the same request would produce a different pin), and
a timestamp outside the identity would break crash retry (same ``pin_id``,
different bytes, hence a collision).  Protection therefore lasts until an
explicit future unpin, never until a clock says so.  There is no expiry, no
cleanup and no delete API in this slice.

Target verification is bounded on purpose.  The pin writer proves that the
receipt exists and is internally consistent, that it belongs to the source it
is filed under, and that its object exists with the recorded size and payload
digest -- the digest is computed by streaming the object in ~1 MiB chunks, so
peak memory does not depend on the object size.  The semantic object is never
parsed.  A pin says "preserve", not "valid", and preserving a corrupt object is
the desirable behaviour: GC must not be allowed to delete the evidence.

Publication reuses the store's proven immutable pattern: write a temporary
file, fsync it, publish with ``os.link`` which never overwrites, fsync the
directory, then reload and verify.  A retry of the same request republishes
nothing and succeeds; a foreign file under the same ``pin_id`` fails closed.

Slice dependency: once 2A-2b.6c.3 introduces the shared GC lock, pin creation
must take it in shared mode, otherwise a pin created during a collector scan
could be invisible to that scan.  Until deletion exists at all, the absence of
a lock here cannot lose data.
"""

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"

PIN_SCHEMA_VERSION = 1
PIN_FIELDS = frozenset(
    {
        "owner",
        "pin_id",
        "pin_schema_version",
        "reason",
        "receipt_id",
        "source_key",
    }
)
# Every semantic field is part of the identity, so one pin_id has exactly one
# possible content and different owner/reason give independent pins.
PIN_IDENTITY_FIELDS = frozenset(PIN_FIELDS - {"pin_id"})

MAX_PIN_BYTES = 4 * 1024
MAX_PINS = 256
MAX_PIN_OWNER = 128
MAX_PIN_REASON = 512
OBJECT_CHUNK_BYTES = 1024 * 1024

ACK_SCHEMA_VERSION = 1
PIN_STATUS_PINNED = "PINNED"

PIN_NAME_RE = re.compile(r"^([0-9a-f]{64})\.json$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ObservationPinError(ValueError):
    """The pin request, its target, or the pin namespace is invalid."""


class ObservationPinCollisionError(ObservationPinError):
    """A pin already exists under this identity with different content."""


def _load_store_module():
    try:
        status = STORE_MODULE_PATH.lstat()
    except OSError as exc:
        raise ObservationPinError("store module is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationPinError("store module is not regular")
    resolved = STORE_MODULE_PATH.resolve()
    if resolved.parent != REPOSITORY_ROOT:
        raise ObservationPinError("store module escaped repository")
    try:
        module = importlib.import_module("provider_observation_store")
    except Exception as exc:
        raise ObservationPinError("store module import failed") from exc
    if Path(module.__file__).resolve() != resolved:
        raise ObservationPinError("store module resolved outside repository")
    return module


_store = _load_store_module()


def _expect_text(value, *, maximum, label):
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ObservationPinError(f"pin {label} is invalid")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ObservationPinError(f"pin {label} holds a control character")
    return value


def _expect_digest(value, *, label):
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise ObservationPinError(f"pin {label} must be SHA256")
    return value


def pin_id_for(document):
    """Return the deterministic identity digest of one pin document."""

    if not isinstance(document, dict):
        raise ObservationPinError("pin document must be an object")
    identity = {}
    for field in sorted(PIN_IDENTITY_FIELDS):
        if field not in document:
            raise ObservationPinError("pin document is missing an identity field")
        identity[field] = document[field]
    try:
        payload = _store._canonical_bytes(identity)
    except _store.ObservationStoreError as exc:
        raise ObservationPinError("pin document is not strict JSON") from exc
    return _store._sha256_bytes(payload)


def build_pin(*, source_key, receipt_id, owner, reason):
    """Build one validated pin document from a request."""

    document = {
        "owner": _expect_text(owner, maximum=MAX_PIN_OWNER, label="owner"),
        "pin_schema_version": PIN_SCHEMA_VERSION,
        "reason": _expect_text(reason, maximum=MAX_PIN_REASON, label="reason"),
        "receipt_id": _expect_digest(receipt_id, label="receipt ID"),
        "source_key": _expect_digest(source_key, label="source key"),
    }
    document["pin_id"] = pin_id_for(document)
    return validate_pin_document(document)


def validate_pin_document(document):
    """Strictly validate one pin document.  Pure: no I/O, no clock."""

    if not isinstance(document, dict):
        raise ObservationPinError("pin document must be an object")
    if set(document) != set(PIN_FIELDS):
        raise ObservationPinError("pin fields do not match schema")
    version = document["pin_schema_version"]
    if (
        isinstance(version, bool)
        or not isinstance(version, int)
        or version != PIN_SCHEMA_VERSION
    ):
        raise ObservationPinError("pin schema version is invalid")
    _expect_text(document["owner"], maximum=MAX_PIN_OWNER, label="owner")
    _expect_text(document["reason"], maximum=MAX_PIN_REASON, label="reason")
    _expect_digest(document["receipt_id"], label="receipt ID")
    _expect_digest(document["source_key"], label="source key")
    _expect_digest(document["pin_id"], label="pin ID")
    if pin_id_for(document) != document["pin_id"]:
        raise ObservationPinError("pin ID does not match its identity")
    return document


def _bounded_read(parent_fd, name, *, maximum, label):
    fd, status = _store.FilesystemObservationStore._open_regular(
        parent_fd, name, maximum=maximum, label=label
    )
    try:
        return _store._read_bounded_regular(fd, status.st_size, maximum, label=label)
    finally:
        os.close(fd)


def _binding_digest(store, binding):
    """Digest one observation binding under the exactly pinned toolkit."""

    if not isinstance(binding, dict):
        raise ObservationPinError("observation binding must be an object")
    artifact_module = getattr(store._codec, "_artifact_module", None)
    payload_digest = getattr(artifact_module, "_payload_sha256", None)
    if payload_digest is None:
        raise ObservationPinError("toolkit payload digest API is missing")
    toolkit_digest = payload_digest(binding)
    monitor_digest = _store._sha256_bytes(_store._canonical_bytes(binding))
    if toolkit_digest != monitor_digest:
        raise ObservationPinError("binding digest contract drifted")
    return toolkit_digest


def _verify_receipt(store, source_key, receipt_id):
    """Prove the target receipt exists and is internally consistent."""

    with store._path_directory(
        (_store.STORE_NAMESPACE, "sources", source_key, "receipts"), create=False
    ) as parent_fd:
        payload = _bounded_read(
            parent_fd,
            f"{receipt_id}.json",
            maximum=_store.MAX_RECEIPT_BYTES,
            label="observation receipt",
        )
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ObservationPinError("observation receipt is not UTF-8") from exc
    receipt = store._codec.loads(text)
    if not isinstance(receipt, dict):
        raise ObservationPinError("observation receipt root is invalid")
    store._validate_receipt(receipt, expected_id=receipt_id)
    if receipt["source_key"] != source_key:
        raise ObservationPinError("observation receipt is under a foreign source")
    if _store._canonical_bytes(receipt) != payload:
        raise ObservationPinError("observation receipt is not canonical")
    if _binding_digest(store, receipt["observation_binding"]) != receipt[
        "artifact_ref"
    ]["binding_payload_sha256"]:
        raise ObservationPinError("observation receipt binding digest mismatch")
    return receipt


def _verify_object(store, reference, expected_size):
    """Prove the referenced object exists, without ever parsing its payload."""

    object_kind = reference["object_kind"]
    if object_kind not in _store.OBJECT_KINDS:
        raise ObservationPinError("artifact reference kind is unsupported")
    semantic_sha = reference["semantic_sha256"]
    digest = hashlib.sha256()
    with store._path_directory(
        (
            _store.STORE_NAMESPACE,
            "objects",
            object_kind,
            "sha256",
            semantic_sha[:2],
        ),
        create=False,
    ) as parent_fd:
        fd, status = _store.FilesystemObservationStore._open_regular(
            parent_fd,
            f"{semantic_sha}.json",
            maximum=_store.MAX_OBJECT_BYTES,
            label="semantic object",
        )
        try:
            if status.st_size != expected_size:
                raise ObservationPinError("semantic object size mismatch")
            remaining = status.st_size
            while remaining > 0:
                chunk = os.read(fd, min(OBJECT_CHUNK_BYTES, remaining))
                if not chunk:
                    raise ObservationPinError("semantic object is truncated")
                digest.update(chunk)
                remaining -= len(chunk)
            if os.read(fd, 1):
                raise ObservationPinError("semantic object exceeds its recorded size")
        finally:
            os.close(fd)
    if digest.hexdigest() != reference["object_payload_sha256"]:
        raise ObservationPinError("semantic object payload digest mismatch")


def _count_pins(parent_fd):
    try:
        names = os.listdir(parent_fd)
    except OSError as exc:
        raise ObservationPinError("pin namespace cannot be listed") from exc
    return sum(1 for name in names if PIN_NAME_RE.fullmatch(name))


def _publish_pin(store, parent_fd, document, payload):
    filename = f"{document['pin_id']}.json"
    existing = None
    try:
        os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ObservationPinError("pin cannot be inspected") from exc
    else:
        existing = _bounded_read(
            parent_fd, filename, maximum=MAX_PIN_BYTES, label="safety pin"
        )
        if existing != payload:
            raise ObservationPinCollisionError("safety pin collision")
        return False

    temporary = store._temporary_name("pin")
    fd = None
    linked = False
    try:
        fd = os.open(temporary, _store._WRITE_FLAGS, _store.FILE_MODE, dir_fd=parent_fd)
        os.fchmod(fd, _store.FILE_MODE)
        store._write_all(fd, payload)
        os.fsync(fd)
        try:
            os.link(
                temporary,
                filename,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
                follow_symlinks=False,
            )
            linked = True
        except FileExistsError:
            pass
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    if linked:
        os.fsync(parent_fd)
    published = _bounded_read(
        parent_fd, filename, maximum=MAX_PIN_BYTES, label="safety pin"
    )
    if published != payload:
        raise ObservationPinCollisionError("safety pin collision")
    return linked


def create_pin(root, *, source_key, receipt_id, owner, reason, _store_factory=None):
    """Verify one receipt target and publish an immutable safety pin."""

    document = build_pin(
        source_key=source_key, receipt_id=receipt_id, owner=owner, reason=reason
    )
    payload = _store._canonical_bytes(document)
    if len(payload) > MAX_PIN_BYTES:
        raise ObservationPinError("safety pin exceeds its size bound")

    factory = (
        _store_factory
        if _store_factory is not None
        else _store.FilesystemObservationStore
    )
    try:
        store = factory(root)
        # The shared GC lock covers verification, publication and reload, so a
        # collector holding it exclusively can never miss a pin being created.
        # The capacity lock serializes the free-space check with the write it
        # admits, in the store's global order: gc -> capacity -> source.
        with store.gc_shared_lock(), store.capacity_lock():
            receipt = _verify_receipt(store, source_key, receipt_id)
            _verify_object(
                store,
                receipt["artifact_ref"],
                receipt["sizes"]["object_byte_count"],
            )
            with store._path_directory(
                (_store.STORE_NAMESPACE, "pins"), create=True
            ) as parent_fd:
                filename = f"{document['pin_id']}.json"
                try:
                    os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    fresh = True
                except OSError as exc:
                    raise ObservationPinError("pin cannot be inspected") from exc
                else:
                    # A retry of an existing pin is always allowed, bound or not.
                    fresh = False
                if fresh and _count_pins(parent_fd) >= MAX_PINS:
                    raise ObservationPinError("safety pin namespace is at its bound")
                store.assert_capacity(len(payload))
                _publish_pin(store, parent_fd, document, payload)
            reloaded = read_pin(store, document["pin_id"])
    except ObservationPinError:
        raise
    except _store.ObservationStoreCapacityError:
        # One closed capacity failure type across every writer.
        raise
    except _store.ObservationStoreError as exc:
        raise ObservationPinError("safety pin target is not verifiable") from exc
    except OSError as exc:
        raise ObservationPinError("safety pin cannot be published safely") from exc
    if reloaded != document:
        raise ObservationPinError("published safety pin did not reload identically")
    return document


def read_pin(store, pin_id):
    """Read, validate and return one published pin."""

    _expect_digest(pin_id, label="pin ID")
    with store._path_directory(
        (_store.STORE_NAMESPACE, "pins"), create=False
    ) as parent_fd:
        payload = _bounded_read(
            parent_fd, f"{pin_id}.json", maximum=MAX_PIN_BYTES, label="safety pin"
        )
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ObservationPinError("safety pin is not UTF-8") from exc
    document = store._codec.loads(text)
    validate_pin_document(document)
    if document["pin_id"] != pin_id:
        raise ObservationPinError("safety pin identity does not match its path")
    if _store._canonical_bytes(document) != payload:
        raise ObservationPinError("safety pin is not canonical")
    return document


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise ObservationPinError("pin arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    # There is deliberately no unpin mode in this slice.
    pin = subparsers.add_parser("pin", add_help=False)
    pin.add_argument("--store-root", required=True, type=Path)
    pin.add_argument("--source-key", required=True)
    pin.add_argument("--receipt-id", required=True)
    pin.add_argument("--owner", required=True)
    pin.add_argument("--reason", required=True)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.mode != "pin":
            raise ObservationPinError("pin mode is invalid")
        document = create_pin(
            args.store_root,
            source_key=args.source_key,
            receipt_id=args.receipt_id,
            owner=args.owner,
            reason=args.reason,
        )
        ack = {
            "ack_schema_version": ACK_SCHEMA_VERSION,
            "pin_id": document["pin_id"],
            "pin_status": PIN_STATUS_PINNED,
            "receipt_id": document["receipt_id"],
            "source_key": document["source_key"],
        }
    except Exception:
        print("OBSERVATION_PIN: FAILED", file=sys.stderr)
        return 3
    print(
        json.dumps(
            ack,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    return 0


__all__ = [
    "MAX_PINS",
    "MAX_PIN_BYTES",
    "MAX_PIN_OWNER",
    "MAX_PIN_REASON",
    "ObservationPinCollisionError",
    "ObservationPinError",
    "PIN_FIELDS",
    "PIN_IDENTITY_FIELDS",
    "PIN_NAME_RE",
    "PIN_SCHEMA_VERSION",
    "build_pin",
    "create_pin",
    "pin_id_for",
    "read_pin",
    "validate_pin_document",
]


if __name__ == "__main__":
    raise SystemExit(main())
