#!/usr/bin/env python3

"""Durable delivery ledger for accepted Intigriti targeting facts.

One occurrence is one fact about one target, and this is where that fact stops
being derivable and starts being owed.  Writing PENDING is the moment the
delivery layer takes ownership of the retry: from there a crash, a restart or
an unreachable transport costs a delay, never a silence, and the producer that
found the change is free to move on.

It is deliberately not the Bugcrowd reconciliation gate.  That gate exists to
decide which of *two* streams gets to tell the user something both can see, and
its state carries the machinery for it -- witnessed sources, witnessed
accounts, symmetric-fact eligibility, a public/auth vocabulary.  Intigriti has
one stream and nothing to reconcile, so importing those concepts would mean
carrying a question this provider cannot ask.  What is reused is the part that
is genuinely about durability: the atomic publish, the per-subject lock, the
(subject, sequence) address, and recovery by bounded read rather than by scan.

Identity is not decided here.  Subject, signature and occurrence id all come
from ``provider_delivery_gate``, which is the one algorithm this project has,
and every stored record is verifiable against it from its own fields -- so a
record that was edited or corrupted is refused rather than delivered.

Nothing in this module sends anything.  There is no transport, no credential
and no network import: a sender is a separate concern and arrives later.
"""

import contextlib
import fcntl
import json
import os
import stat
from pathlib import Path

import provider_delivery_gate as gate
import provider_intigriti_alert as alert


DELIVERY_SCHEMA_VERSION = 1
SUBJECT_STATE_SCHEMA_VERSION = 1

# One directory generation, so a rollback can leave the previous one intact
# rather than editing records somebody may still be owed.
STATE_NAMESPACE = "v1"
SUBJECT_DIRECTORY = "subjects"
DELIVERY_DIRECTORY = "deliveries"

STATUS_PENDING = "PENDING"
STATUS_SENT = "SENT"
DELIVERY_STATUSES = (STATUS_PENDING, STATUS_SENT)

# A status may stand still or move forward and never back.  Nothing here
# un-sends a message, because nothing here can un-read one.
STATUS_SUCCESSORS = {
    STATUS_PENDING: frozenset({STATUS_PENDING, STATUS_SENT}),
    STATUS_SENT: frozenset({STATUS_SENT}),
}

OUTCOME_OPENED = "OCCURRENCE_OPENED"
OUTCOME_REPEATED = "OCCURRENCE_REPEATED"
OUTCOMES = (OUTCOME_OPENED, OUTCOME_REPEATED)

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 16 * 1024

SUBJECT_STATE_FIELDS = (
    "last_transition_signature",
    "occurrence_seq",
    "semantic_subject_id",
    "subject_state_schema_version",
)

# What the record has to carry, and nothing beyond it.  Four groups: the
# identity the delivery layer is addressed by, the fact itself in the shared
# vocabulary, the meaning the renderer needs, and the programme context a human
# reads.  No slug and no URL: Intigriti publishes a handle and this record does
# not invent the rest.
DELIVERY_FIELDS = (
    "asset_type",
    "canonical_asset_value",
    "canonical_program_key",
    "confidentiality_level",
    "delivery_schema_version",
    "fact_type",
    "new_scope_status",
    "occurrence_id",
    "occurrence_seq",
    "old_scope_status",
    "program_handle",
    "program_name",
    "provider",
    "scope_effect",
    "semantic_subject_id",
    "status",
    "transition_signature",
)

PROGRAM_FIELDS = ("confidentiality_level", "handle", "name")

# The alert layer's fact names are its own; the gate's are shared.  Stored
# records speak the shared one, so the identity they claim can be checked by
# handing their own fields straight back to the gate.
_ALERT_FACT_TYPES = {mapped: name
                     for name, mapped in alert.GATE_FACT_TYPES.items()}


class IntigritiDeliveryError(ValueError):
    """One closed failure type.  An unreadable record is never a missing one."""


# ------------------------------------------------------------------ storage


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise IntigritiDeliveryError("delivery state root must be absolute")
    if path.is_symlink():
        raise IntigritiDeliveryError("delivery state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise IntigritiDeliveryError("delivery state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def _namespace(root, kind, *, create):
    path = Path(root) / STATE_NAMESPACE / kind
    return _secure_directory(path) if create else path


def _publish(directory, name, record):
    """Write, fsync, rename, fsync the directory.  Then it exists.

    The directory sync is the half the handoff writer next door already does
    and is what makes the rename survive power loss rather than merely a
    process death.
    """

    payload = _canonical_bytes(record)
    if len(payload) > MAX_STATE_BYTES:
        raise IntigritiDeliveryError("delivery state record exceeds its bound")
    path = directory / name
    temporary = directory / f".{name}.tmp.{os.getpid()}"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        FILE_MODE)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        opened = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(opened)
        finally:
            os.close(opened)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    return record


def _read_json(path, *, label):
    if path.is_symlink():
        raise IntigritiDeliveryError(f"{label} is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise IntigritiDeliveryError(f"{label} is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise IntigritiDeliveryError(f"{label} exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise IntigritiDeliveryError(f"{label} is not strict JSON") from exc
    if not isinstance(document, dict):
        raise IntigritiDeliveryError(f"{label} is not an object")
    return document


@contextlib.contextmanager
def subject_lock(root, subject_id):
    """Serialize every writer of one subject, across processes."""

    directory = _namespace(root, SUBJECT_DIRECTORY, create=True)
    handle = os.open(directory / f"{subject_id}.lock",
                     os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, FILE_MODE)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        os.close(handle)


# ------------------------------------------------------------ subject state


def new_subject_state(subject_id):
    return {
        "last_transition_signature": None,
        "occurrence_seq": 0,
        "semantic_subject_id": subject_id,
        "subject_state_schema_version": SUBJECT_STATE_SCHEMA_VERSION,
    }


def read_subject(root, subject_id):
    path = (_namespace(root, SUBJECT_DIRECTORY, create=False)
            / f"{subject_id}.json")
    record = _read_json(path, label="subject state")
    if record is None:
        return new_subject_state(subject_id)
    if set(record) != set(SUBJECT_STATE_FIELDS):
        raise IntigritiDeliveryError("subject state schema mismatch")
    if record["subject_state_schema_version"] != SUBJECT_STATE_SCHEMA_VERSION:
        raise IntigritiDeliveryError("subject state version mismatch")
    if record["semantic_subject_id"] != subject_id:
        raise IntigritiDeliveryError("subject state identity mismatch")
    if not isinstance(record["occurrence_seq"], int) or isinstance(
            record["occurrence_seq"], bool) or record["occurrence_seq"] < 0:
        raise IntigritiDeliveryError("subject state sequence is not a count")
    return record


def write_subject(root, record):
    if set(record) != set(SUBJECT_STATE_FIELDS):
        raise IntigritiDeliveryError("subject state schema mismatch")
    return _publish(_namespace(root, SUBJECT_DIRECTORY, create=True),
                    f"{record['semantic_subject_id']}.json", record)


# ---------------------------------------------------------- delivery record


def delivery_path(root, subject_id, occurrence_seq, *, create=False):
    """Addressed by (subject, sequence), never by occurrence id alone.

    The id alone hides an orphan: after a crash the next transition may assert
    something else, which hashes to a different id at the same sequence, so the
    unfinished occurrence becomes invisible and a second occurrence 1 can open
    for one subject.  One file per pair makes that impossible by construction
    and turns recovery into a single bounded read.
    """

    parent = _namespace(root, DELIVERY_DIRECTORY, create=create) / subject_id
    if create:
        parent = _secure_directory(parent)
    return parent / f"{int(occurrence_seq)}.json"


def verify_identity(record):
    """A stored record must still prove the identity it claims.

    Everything the gate hashes is in the record, so a subject, signature or
    occurrence id that does not come back is evidence of tampering or
    corruption -- not something to deliver.
    """

    fact_type = _ALERT_FACT_TYPES.get(record["fact_type"])
    if fact_type is None:
        raise IntigritiDeliveryError("delivery record fact type is unsupported")
    try:
        item = gate.fact(provider=gate.PROVIDER_INTIGRITI,
                         canonical_program_key=record["canonical_program_key"],
                         asset_type=record["asset_type"],
                         canonical_value=record["canonical_asset_value"],
                         fact_type=record["fact_type"],
                         old_state=record["old_scope_status"],
                         new_state=record["new_scope_status"])
        subject = gate.semantic_subject_id(item)
        signature = gate.transition_signature(item)
        identity = gate.occurrence_id(subject, record["occurrence_seq"],
                                      signature)
    except gate.GateError as exc:
        raise IntigritiDeliveryError(
            "delivery record identity is not derivable") from exc
    if (subject != record["semantic_subject_id"]
            or signature != record["transition_signature"]
            or identity != record["occurrence_id"]):
        raise IntigritiDeliveryError(
            "delivery record identity is not derivable")
    return record


def read_delivery(root, subject_id, occurrence_seq):
    record = _read_json(delivery_path(root, subject_id, occurrence_seq),
                        label="delivery record")
    if record is None:
        return None
    if set(record) != set(DELIVERY_FIELDS):
        raise IntigritiDeliveryError("delivery record schema mismatch")
    if record["delivery_schema_version"] != DELIVERY_SCHEMA_VERSION:
        raise IntigritiDeliveryError("delivery record version mismatch")
    if record["provider"] != gate.PROVIDER_INTIGRITI:
        raise IntigritiDeliveryError("delivery record is of another provider")
    if record["status"] not in DELIVERY_STATUSES:
        raise IntigritiDeliveryError("delivery record status is unsupported")
    if record["scope_effect"] not in alert.SCOPE_EFFECTS:
        raise IntigritiDeliveryError("delivery record scope effect is unreviewed")
    if record["semantic_subject_id"] != subject_id:
        raise IntigritiDeliveryError("delivery record subject mismatch")
    if record["occurrence_seq"] != occurrence_seq:
        raise IntigritiDeliveryError("delivery record sequence mismatch")
    return verify_identity(record)


def write_delivery(root, record):
    """Publish one delivery record, refusing to move its status backwards."""

    if set(record) != set(DELIVERY_FIELDS):
        raise IntigritiDeliveryError("delivery record schema mismatch")
    if record["status"] not in DELIVERY_STATUSES:
        raise IntigritiDeliveryError("delivery record status is unsupported")
    verify_identity(record)
    subject_id = record["semantic_subject_id"]
    sequence = record["occurrence_seq"]
    existing = read_delivery(root, subject_id, sequence)
    if existing is not None:
        if record["status"] not in STATUS_SUCCESSORS[existing["status"]]:
            raise IntigritiDeliveryError("delivery status cannot move backwards")
        if existing["occurrence_id"] != record["occurrence_id"]:
            raise IntigritiDeliveryError(
                "one subject sequence cannot hold two occurrences")
    path = delivery_path(root, subject_id, sequence, create=True)
    return _publish(path.parent, path.name, record)


def delivery_record(transition, program, *, occurrence_seq, status):
    """One occurrence, carrying exactly what a later reader will need.

    The programme context is taken from whoever opened the occurrence and is
    never revisited: a renamed programme is the same happening, and rewriting
    the record would change nothing except the chance of sending it twice.
    """

    if not transition.get("deliverable"):
        raise IntigritiDeliveryError("transition is not deliverable")
    if transition["scope_effect"] not in alert.SCOPE_EFFECTS:
        raise IntigritiDeliveryError("transition scope effect is unreviewed")
    mapped = alert.GATE_FACT_TYPES.get(transition["fact_type"])
    if mapped is None:
        raise IntigritiDeliveryError("transition fact type has no gate equivalent")
    return {
        "asset_type": transition["asset_type"],
        "canonical_asset_value": transition["value"],
        "canonical_program_key": transition["program_key"],
        "confidentiality_level": program.get("confidentiality_level"),
        "delivery_schema_version": DELIVERY_SCHEMA_VERSION,
        "fact_type": mapped,
        "new_scope_status": transition["new_status"],
        "occurrence_id": gate.occurrence_id(
            transition["semantic_subject_id"], occurrence_seq,
            transition["transition_signature"]),
        "occurrence_seq": occurrence_seq,
        "old_scope_status": transition["old_status"],
        "program_handle": program.get("handle"),
        "program_name": program.get("name"),
        "provider": gate.PROVIDER_INTIGRITI,
        "scope_effect": transition["scope_effect"],
        "semantic_subject_id": transition["semantic_subject_id"],
        "status": status,
        "transition_signature": transition["transition_signature"],
    }


def as_transition(record):
    """The shape the renderer expects, rebuilt from the record alone.

    The point of storing these fields is that by the time anybody renders this,
    the scope artifacts and the handoff it came from may be gone.
    """

    fact_type = _ALERT_FACT_TYPES.get(record["fact_type"])
    if fact_type is None:
        raise IntigritiDeliveryError("delivery record fact type is unsupported")
    return {
        "asset_type": record["asset_type"],
        "deliverable": True,
        "fact_type": fact_type,
        "new_status": record["new_scope_status"],
        "old_status": record["old_scope_status"],
        "program_key": record["canonical_program_key"],
        "provider": alert.PROVIDER,
        "scope_effect": record["scope_effect"],
        "semantic_subject_id": record["semantic_subject_id"],
        "transition_signature": record["transition_signature"],
        "value": record["canonical_asset_value"],
    }


# ----------------------------------------------------------------- recovery


def reconstruct_subject(state, record):
    """Rebuild the subject state a crash prevented from being written.

    Everything needed is in the delivery record, which is why it is written
    first.  No sequence is invented here -- the number comes from the record --
    so running this twice produces what running it once did.
    """

    if record["semantic_subject_id"] != state["semantic_subject_id"]:
        raise IntigritiDeliveryError("orphan occurrence is of another subject")
    if record["occurrence_seq"] != state["occurrence_seq"] + 1:
        raise IntigritiDeliveryError("orphan occurrence is out of sequence")
    return {
        "last_transition_signature": record["transition_signature"],
        "occurrence_seq": record["occurrence_seq"],
        "semantic_subject_id": state["semantic_subject_id"],
        "subject_state_schema_version": SUBJECT_STATE_SCHEMA_VERSION,
    }


def recover_subject(root, subject_id, state):
    """Catch a subject up with occurrences that outlived their subject write.

    One bounded read per recovered occurrence, addressed by the sequence that
    must come next -- never a scan of history.
    """

    while True:
        record = read_delivery(root, subject_id, state["occurrence_seq"] + 1)
        if record is None:
            return state
        state = reconstruct_subject(state, record)


# ------------------------------------------------------------------- submit


def submit(root, transition, *, program):
    """Admit one accepted fact.  Local, atomic, and it touches no network.

    A transition that repeats the one this subject is already standing on is a
    repeat: it opens nothing and increments nothing, so a retry after a crash
    costs a second look rather than a second message.
    """

    if not transition.get("deliverable"):
        raise IntigritiDeliveryError("transition is not deliverable")
    subject_id = transition["semantic_subject_id"]
    signature = transition["transition_signature"]
    with subject_lock(root, subject_id):
        durable = read_subject(root, subject_id)
        # Recovery first: an occurrence whose delivery survived but whose
        # subject write did not is already part of this subject's history, and
        # judging the incoming fact against a stale state is how two
        # occurrences end up both numbered one.
        state = recover_subject(root, subject_id, durable)
        recovered = state["occurrence_seq"] != durable["occurrence_seq"]
        if state["last_transition_signature"] == signature:
            if recovered:
                write_subject(root, state)
            return {
                "delivery_created": False,
                "occurrence_id": read_delivery(
                    root, subject_id, state["occurrence_seq"])["occurrence_id"],
                "occurrence_seq": state["occurrence_seq"],
                "outcome": OUTCOME_REPEATED,
                "recovered_orphan": recovered,
            }
        sequence = state["occurrence_seq"] + 1
        record = delivery_record(transition, program, occurrence_seq=sequence,
                                 status=STATUS_PENDING)
        # Delivery first, then the subject: a crash between them replays into
        # the same (subject, sequence) rather than a second one.
        write_delivery(root, record)
        write_subject(root, {
            "last_transition_signature": signature,
            "occurrence_seq": sequence,
            "semantic_subject_id": subject_id,
            "subject_state_schema_version": SUBJECT_STATE_SCHEMA_VERSION,
        })
    return {
        "delivery_created": True,
        "occurrence_id": record["occurrence_id"],
        "occurrence_seq": sequence,
        "outcome": OUTCOME_OPENED,
        "recovered_orphan": recovered,
    }


def mark_sent(root, record):
    """Written only after a sender is acknowledged.  Never before.

    Idempotent on purpose: a crash between the acknowledgement and this write
    replays it, and replaying it must cost nothing.
    """

    return write_delivery(root, dict(record, status=STATUS_SENT))


def pending(root):
    """Everything still owed to a human, in a stable order."""

    directory = _namespace(root, DELIVERY_DIRECTORY, create=False)
    if not directory.is_dir():
        return []
    records = []
    for path in sorted(directory.glob("*/*.json")):
        record = read_delivery(root, path.parent.name, int(path.stem))
        if record is not None and record["status"] == STATUS_PENDING:
            records.append(record)
    return records
