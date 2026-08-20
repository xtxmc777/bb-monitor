#!/usr/bin/env python3

"""What the technical radar owes a reader, written down before it is owed.

Two identities live here and they are not the same thing.  The radar's
``event_id`` says *what happened* -- this document, in this state, becoming
that one -- and a source that changes and changes back produces the same
signature again, correctly, because it is the same transition.  Delivery needs
the other question answered: *which time*.  A page that gains a link, loses it
and gains it again has moved three times and a reader is owed three messages,
so a ledger keyed on the transition alone would file the third under the first
and deliver nothing.

So each source carries a sequence.  A transition that differs from the one last
allocated for that source takes the next number; a transition identical to the
last one is the same occurrence being re-derived and takes the number it
already has.  That single comparison is what separates a replay from a
recurrence: the radar re-deriving an uncommitted change gets its occurrence
back, while a genuine return to a previous state advances.

The ordering this exists to enforce is small and strict.  A change is admitted
here *before* K's snapshot and L's inventory advance, because those two are what
make the change re-derivable.  Advance them first and a crash before admission
leaves the stored state already agreeing with the world: the change becomes
unrecomputable and nobody is ever told.  Admit first and the same crash costs
one repeated comparison.

This is deliberately not a delivery framework.  It knows one event family, has
no provider vocabulary, no subjects and no reconciliation, and it borrows
nothing from the Bugcrowd or Intigriti ledgers but their durability habits:
write to a temporary file, fsync it, link it into place so a second admission
collides instead of overwriting, and fsync the directory so the name survives
power loss rather than merely a dead process.

There is no SENDING state and no journal.  Telegram offers no idempotency key,
so between "Telegram accepted this" and "the record says SENT" there is a
window nothing can close; a third state would only move it.  Sent is written
after the transport answers, never before, which makes a duplicate the worst
outcome instead of a silence.
"""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
from pathlib import Path


OUTBOX_SCHEMA_VERSION = 2
SOURCE_SCHEMA_VERSION = 1

OUTBOX_DIRECTORY = "technical-outbox"
NAMESPACE = "v1"
OCCURRENCE_DIRECTORY = "occurrences"
SOURCE_DIRECTORY = "sources"

STATUS_PENDING = "PENDING"
STATUS_SENT = "SENT"
STATUSES = (STATUS_PENDING, STATUS_SENT)

OUTCOME_ADMITTED = "ADMITTED"
OUTCOME_REPEATED = "REPEATED"

RECORD_FIELDS = (
    "event",
    "event_id",
    "occurrence_id",
    "occurrence_seq",
    "outbox_schema_version",
    "source_key",
    "status",
)

SOURCE_FIELDS = (
    "event_id",
    "occurrence_seq",
    "source_key",
    "source_schema_version",
)

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_RECORD_BYTES = 64 * 1024
MAX_SOURCE_BYTES = 4 * 1024

DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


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


def _namespace(root, kind, *, create):
    path = Path(root) / OUTBOX_DIRECTORY / NAMESPACE / kind
    return _secure_directory(path) if create else path


def _digest(value, *, label):
    if not isinstance(value, str) or not DIGEST_RE.match(value):
        raise TechnicalOutboxError(f"{label} is not an identity")
    return value


def _sequence(value):
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise TechnicalOutboxError("occurrence sequence is not a position")
    return value


def occurrence_id_for(source_key, occurrence_seq, event_id):
    """Which time this source made this move.  Distinct per occurrence."""

    return hashlib.sha256(_canonical_bytes({
        "event_id": _digest(event_id, label="event id"),
        "occurrence_seq": _sequence(occurrence_seq),
        "source_key": _digest(source_key, label="source key"),
    })).hexdigest()


def record_path(root, source_key, occurrence_seq, *, create=False):
    _digest(source_key, label="source key")
    directory = _namespace(root, OCCURRENCE_DIRECTORY, create=create) / source_key
    if create:
        _secure_directory(directory)
    return directory / f"{_sequence(occurrence_seq)}.json"


def source_path(root, source_key, *, create=False):
    _digest(source_key, label="source key")
    return _namespace(root, SOURCE_DIRECTORY, create=create) / f"{source_key}.json"


# ------------------------------------------------------------------ reading


def _read_json(path, *, maximum, label):
    if path.is_symlink():
        raise TechnicalOutboxError(f"{label} is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise TechnicalOutboxError(f"{label} is unreadable") from exc
    if len(payload) > maximum:
        raise TechnicalOutboxError(f"{label} exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise TechnicalOutboxError(f"{label} is not strict JSON") from exc
    if not isinstance(document, dict):
        raise TechnicalOutboxError(f"{label} is not an object")
    return document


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
    _digest(record["event_id"], label="outbox record identity")
    _digest(record["source_key"], label="outbox record source key")
    _sequence(record["occurrence_seq"])
    if event.get("event_id") != record["event_id"]:
        raise TechnicalOutboxError("outbox record disagrees with its event")
    if event.get("source_key") != record["source_key"]:
        raise TechnicalOutboxError("outbox record disagrees with its source")
    if record["occurrence_id"] != occurrence_id_for(
            record["source_key"], record["occurrence_seq"], record["event_id"]):
        raise TechnicalOutboxError("outbox record identity does not check out")
    return record


def validate_source(document):
    if not isinstance(document, dict) or set(document) != set(SOURCE_FIELDS):
        raise TechnicalOutboxError("source sequence schema mismatch")
    if document["source_schema_version"] != SOURCE_SCHEMA_VERSION:
        raise TechnicalOutboxError("source sequence schema version is unknown")
    _digest(document["source_key"], label="source sequence key")
    _digest(document["event_id"], label="source sequence transition")
    _sequence(document["occurrence_seq"])
    return document


def read(root, source_key, occurrence_seq):
    """One occurrence, or None.  One that is there but wrong is never None."""

    document = _read_json(record_path(root, source_key, occurrence_seq),
                          maximum=MAX_RECORD_BYTES, label="outbox record")
    if document is None:
        return None
    validate(document)
    if (document["source_key"] != source_key
            or document["occurrence_seq"] != occurrence_seq):
        raise TechnicalOutboxError("outbox record is filed under another identity")
    return document


def read_source(root, source_key):
    document = _read_json(source_path(root, source_key),
                          maximum=MAX_SOURCE_BYTES, label="source sequence")
    if document is None:
        return None
    validate_source(document)
    if document["source_key"] != source_key:
        raise TechnicalOutboxError("source sequence is filed under another key")
    return document


# ------------------------------------------------------------------ writing


def _stage(directory, name, document, *, maximum):
    payload = _canonical_bytes(document)
    if len(payload) > maximum:
        raise TechnicalOutboxError("outbox record exceeds its bound")
    temporary = directory / f".{name}.tmp.{os.getpid()}"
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


def new_record(event, *, occurrence_seq):
    if not isinstance(event, dict):
        raise TechnicalOutboxError("outbox record carries no event")
    source_key = _digest(event.get("source_key"), label="source key")
    event_id = _digest(event.get("event_id"), label="event id")
    return validate({
        "event": event,
        "event_id": event_id,
        "occurrence_id": occurrence_id_for(source_key, occurrence_seq, event_id),
        "occurrence_seq": occurrence_seq,
        "outbox_schema_version": OUTBOX_SCHEMA_VERSION,
        "source_key": source_key,
        "status": STATUS_PENDING,
    })


@contextlib.contextmanager
def source_lock(root, source_key):
    """Serialize every writer of one source's sequence, across processes.

    A single oneshot timer is the only writer today, so this mostly guards
    against an operator running the radar by hand while it is already running:
    without it the two would allocate the same position for different
    transitions, and the link below would fail one of them closed rather than
    letting both have a number.
    """

    directory = _namespace(root, SOURCE_DIRECTORY, create=True)
    handle = os.open(directory / f"{_digest(source_key, label='source key')}.lock",
                     os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, FILE_MODE)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        os.close(handle)


def _publish_source(root, source_key, *, occurrence_seq, event_id):
    document = validate_source({
        "event_id": event_id,
        "occurrence_seq": occurrence_seq,
        "source_key": source_key,
        "source_schema_version": SOURCE_SCHEMA_VERSION,
    })
    directory = _namespace(root, SOURCE_DIRECTORY, create=True)
    temporary = _stage(directory, source_key, document, maximum=MAX_SOURCE_BYTES)
    try:
        os.replace(temporary, source_path(root, source_key))
        _sync_directory(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    return document


def admit(root, event):
    """Take responsibility for one occurrence of one transition, exactly once.

    The sequence advances only when the transition differs from the one last
    allocated for this source.  That is the whole recurrence rule: re-deriving
    an uncommitted change hands back its own occurrence, while a source that
    returns to a state it has been in before is a new thing to say.
    """

    if not isinstance(event, dict):
        raise TechnicalOutboxError("outbox record carries no event")
    source_key = _digest(event.get("source_key"), label="source key")
    event_id = _digest(event.get("event_id"), label="event id")
    with source_lock(root, source_key):
        return _admit(root, event, source_key=source_key, event_id=event_id)


def _admit(root, event, *, source_key, event_id):
    known = read_source(root, source_key)
    if known is not None and known["event_id"] == event_id:
        # The same move being re-derived, not made again.
        occurrence_seq = known["occurrence_seq"]
    else:
        occurrence_seq = (known["occurrence_seq"] + 1) if known else 1

    record = new_record(event, occurrence_seq=occurrence_seq)
    directory = record_path(root, source_key, occurrence_seq,
                            create=True).parent
    temporary = _stage(directory, f"{occurrence_seq}.json", record,
                       maximum=MAX_RECORD_BYTES)
    outcome = OUTCOME_ADMITTED
    try:
        try:
            os.link(temporary, record_path(root, source_key, occurrence_seq))
        except FileExistsError:
            existing = read(root, source_key, occurrence_seq)
            if existing is None:
                raise TechnicalOutboxError(
                    "outbox record vanished while being admitted") from None
            if existing["event"] != event:
                # Same position, different transition.  Whatever caused that,
                # one of the two is wrong, and quietly returning the older one
                # would deliver the wrong change under the right name.
                raise TechnicalOutboxError(
                    "admitted event disagrees with the stored occurrence")
            record = existing
            outcome = OUTCOME_REPEATED
        else:
            _sync_directory(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()

    # Written after the occurrence exists.  A crash in between leaves the
    # sequence one short, and the retry re-allocates the same position and
    # finds its own record already there.
    _publish_source(root, source_key, occurrence_seq=occurrence_seq,
                    event_id=event_id)
    return {"outcome": outcome, "record": record}


def mark_sent(root, record):
    """Written only after a transport answered.  Never before, never undone."""

    validate(record)
    known = read(root, record["source_key"], record["occurrence_seq"])
    if known is None:
        raise TechnicalOutboxError("cannot mark an unadmitted occurrence as sent")
    if known["event"] != record["event"]:
        raise TechnicalOutboxError("outbox record changed under the sender")
    if known["status"] == STATUS_SENT:
        return known
    updated = dict(known, status=STATUS_SENT)
    directory = record_path(root, record["source_key"],
                            record["occurrence_seq"], create=True).parent
    temporary = _stage(directory, f"{record['occurrence_seq']}.json", updated,
                       maximum=MAX_RECORD_BYTES)
    try:
        os.replace(temporary, record_path(root, record["source_key"],
                                          record["occurrence_seq"]))
        _sync_directory(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    return updated


def pending(root):
    """Everything still owed, oldest occurrence first.  A bad record stops it."""

    directory = _namespace(root, OCCURRENCE_DIRECTORY, create=False)
    if not directory.is_dir():
        return []
    found = []
    for path in directory.glob("*/*.json"):
        try:
            occurrence_seq = int(path.stem)
        except ValueError:
            raise TechnicalOutboxError("outbox record is not an occurrence")
        found.append((path.parent.name, occurrence_seq))
    records = []
    for source_key, occurrence_seq in sorted(found):
        record = read(root, source_key, occurrence_seq)
        if record is not None and record["status"] == STATUS_PENDING:
            records.append(record)
    return records
