#!/usr/bin/env python3

"""What the technical radar owes a reader, written down before it is owed.

One durable record per SOURCE_TECHNICAL_CHANGE event, keyed by the event's own
deterministic identity.  That key is the whole design: the radar can re-derive
the same event after any crash, so admitting it twice has to be free, and it
is -- the second admission finds the first one already there and returns it.

The ordering this exists to enforce is small and strict.  A change is admitted
here *before* K's snapshot and L's inventory advance, because those two are
what make the change re-derivable.  Advance them first and a crash before
admission leaves the stored state already agreeing with the world: the change
becomes unrecomputable and nobody is ever told.  Admit first and the same crash
costs one repeated comparison.

This is deliberately not a delivery framework.  It knows one event family, has
no provider vocabulary, no sequence numbers, no subjects and no reconciliation,
and it borrows nothing from the Bugcrowd or Intigriti ledgers but their
durability habits: write to a temporary file, fsync it, link it into place so a
second admission collides instead of overwriting, and fsync the directory so
the name survives power loss rather than merely a dead process.

There is no SENDING state and no journal.  Telegram offers no idempotency key,
so between "Telegram accepted this" and "the record says SENT" there is a
window nothing can close; a third state would only move it.  Sent is written
after the transport answers, never before, which makes a duplicate the worst
outcome instead of a silence.
"""

import contextlib
import json
import os
import re
import stat
from pathlib import Path


OUTBOX_SCHEMA_VERSION = 1
OUTBOX_DIRECTORY = "technical-outbox"
NAMESPACE = "v1"

STATUS_PENDING = "PENDING"
STATUS_SENT = "SENT"
STATUSES = (STATUS_PENDING, STATUS_SENT)

OUTCOME_ADMITTED = "ADMITTED"
OUTCOME_REPEATED = "REPEATED"

RECORD_FIELDS = ("event", "event_id", "outbox_schema_version", "status")

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_RECORD_BYTES = 64 * 1024

EVENT_ID_RE = re.compile(r"^[0-9a-f]{64}$")


class TechnicalOutboxError(ValueError):
    """One closed failure type.  A record that cannot be trusted stops the drain."""


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _secure_directory(path):
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    if stat.S_IMODE(path.stat().st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def _namespace(root, *, create):
    path = Path(root) / OUTBOX_DIRECTORY / NAMESPACE
    return _secure_directory(path) if create else path


def record_path(root, event_id, *, create=False):
    if not isinstance(event_id, str) or not EVENT_ID_RE.match(event_id):
        raise TechnicalOutboxError("event id is not an identity")
    return _namespace(root, create=create) / f"{event_id}.json"


def validate(record):
    """Everything a stored record must be before anything acts on it.

    The event is checked for its own identity rather than its full shape: the
    radar owns that schema, and an outbox that re-declared it would be a second
    place for the two to disagree.
    """

    if not isinstance(record, dict) or set(record) != set(RECORD_FIELDS):
        raise TechnicalOutboxError("outbox record schema mismatch")
    if record["outbox_schema_version"] != OUTBOX_SCHEMA_VERSION:
        raise TechnicalOutboxError("outbox record schema version is unknown")
    if record["status"] not in STATUSES:
        raise TechnicalOutboxError("outbox record status is unknown")
    event = record["event"]
    if not isinstance(event, dict):
        raise TechnicalOutboxError("outbox record carries no event")
    if not isinstance(record["event_id"], str) or not EVENT_ID_RE.match(
            record["event_id"]):
        raise TechnicalOutboxError("outbox record identity is malformed")
    if event.get("event_id") != record["event_id"]:
        raise TechnicalOutboxError("outbox record disagrees with its event")
    return record


def new_record(event):
    return validate({
        "event": event,
        "event_id": event.get("event_id") if isinstance(event, dict) else None,
        "outbox_schema_version": OUTBOX_SCHEMA_VERSION,
        "status": STATUS_PENDING,
    })


def read(root, event_id):
    """One record, or None.  A record that is there but wrong is never None."""

    path = record_path(root, event_id)
    if path.is_symlink():
        raise TechnicalOutboxError("outbox record is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise TechnicalOutboxError("outbox record is unreadable") from exc
    if len(payload) > MAX_RECORD_BYTES:
        raise TechnicalOutboxError("outbox record exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise TechnicalOutboxError("outbox record is not strict JSON") from exc
    validate(document)
    if document["event_id"] != event_id:
        raise TechnicalOutboxError("outbox record is filed under another identity")
    return document


def _stage(directory, record):
    payload = _canonical_bytes(record)
    if len(payload) > MAX_RECORD_BYTES:
        raise TechnicalOutboxError("outbox record exceeds its bound")
    temporary = directory / f".{record['event_id']}.tmp.{os.getpid()}"
    descriptor = os.open(temporary,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                         FILE_MODE)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    return temporary


def _sync_directory(directory):
    opened = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(opened)
    finally:
        os.close(opened)


def admit(root, event):
    """Take responsibility for one event, exactly once.

    No-clobber by construction: the link fails if the name is taken, so a
    replayed event can never overwrite a record that has already been sent.
    """

    record = new_record(event)
    directory = _namespace(root, create=True)
    path = record_path(root, record["event_id"], create=True)
    temporary = _stage(directory, record)
    try:
        try:
            os.link(temporary, path)
        except FileExistsError:
            existing = read(root, record["event_id"])
            if existing is None:
                raise TechnicalOutboxError(
                    "outbox record vanished while being admitted") from None
            if existing["event"] != event:
                # Same identity, different event.  Whatever caused that, one of
                # the two is wrong, and quietly returning the older one would
                # deliver the wrong change under the right name.
                raise TechnicalOutboxError(
                    "admitted event disagrees with the stored one")
            return {"outcome": OUTCOME_REPEATED, "record": existing}
        _sync_directory(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    return {"outcome": OUTCOME_ADMITTED, "record": record}


def mark_sent(root, record):
    """Written only after a transport answered.  Never before, never undone."""

    validate(record)
    known = read(root, record["event_id"])
    if known is None:
        raise TechnicalOutboxError("cannot mark an unadmitted event as sent")
    if known["event"] != record["event"]:
        raise TechnicalOutboxError("outbox record changed under the sender")
    if known["status"] == STATUS_SENT:
        return known
    updated = dict(known, status=STATUS_SENT)
    directory = _namespace(root, create=True)
    temporary = _stage(directory, updated)
    try:
        os.replace(temporary, record_path(root, record["event_id"]))
        _sync_directory(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    return updated


def pending(root):
    """Everything still owed, in a stable order.  A bad record stops the drain."""

    directory = _namespace(root, create=False)
    if not directory.is_dir():
        return []
    records = []
    for path in sorted(directory.glob("*.json")):
        record = read(root, path.stem)
        if record is not None and record["status"] == STATUS_PENDING:
            records.append(record)
    return records
