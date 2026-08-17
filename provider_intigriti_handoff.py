#!/usr/bin/env python3

"""Durable handoff of an accepted Intigriti targeting transition.

The measurement worker keeps exactly one revision back, which is enough to
*derive* a change and not enough to *hand it over*.  An adversarial replay
against the deployed code showed the gap plainly: with the consumer skipped
once, one of two transitions survived; with it stopped across three rotations,
one of three; and when a real asset addition was followed by a programme status
flip before the consumer ran, **none** of it survived.  That last case is the
likely one, not the exotic one -- status flips are what actually drives
rotation here, and they would quietly overwrite the only evidence a scope
change ever happened.

So an accepted targeting transition stops being a thing you can only see by
looking at two files at the right moment, and becomes a durable record.  The
measurement worker stays the authority: it decides what was accepted and writes
the fact.  This is not another provider source and it is not a second opinion
about the scope -- it is the fact measurement already accepted, written down
where a delayed, stopped, crashed or rebooted consumer can still find it.

The record is self-sufficient on purpose.  Once it exists, delivery correctness
must not depend on either scope file still being on disk, because the whole
point is that they will not be.

Identity is deterministic and carries a per-programme sequence alongside the
four digests bounding the comparison.  The digests alone would not do: ADD ->
REMOVE -> ADD returns a programme to a state it held before, so the third
transition compares byte-identical scopes to the first and would collapse onto
it -- exactly the recurrence bug the Bugcrowd occurrence work already paid for
once.  A replay is distinguished from a recurrence by looking at the programme's
*latest* record: same comparison as the last one means a crash replay and
writes nothing; anything else is a new transition and takes the next sequence.

That sequence belongs to measurement and is deliberately not the consumer's
``occurrence_seq``.  One counts accepted transitions the producer recorded, the
other counts durable occurrences the delivery layer opened, and letting a
producer replay advance a delivery counter would make a repeat look new.
"""

import hashlib
import json
import os
import stat
from pathlib import Path

import provider_intigriti_alert as alert


HANDOFF_SCHEMA_VERSION = 1

HANDOFF_DIRECTORY = "handoff"
DIR_MODE = 0o700
FILE_MODE = 0o600

# A full scope replacement of the largest programme we have seen would produce
# a few dozen changes; this is far above that and still bounded.  If it ever
# bites, the record says so rather than pretending it carried everything.
MAX_HANDOFF_CHANGES = 2000

# Targeting transitions are rare -- none at all across the corpus so far -- so
# a thousand records is a very large backlog, not a tight cap.  Pruning is by
# sequence and never by "the consumer read it": a read is not a guarantee that
# anything durable happened downstream.
MAX_HANDOFF_RECORDS = 1000

RECORD_FIELDS = (
    "account_alias",
    "changes",
    "changes_truncated",
    "counts",
    "current_artifact_digest",
    "current_targeting_digest",
    "descriptive_change_count",
    "handoff_schema_version",
    "handoff_sequence",
    "previous_artifact_digest",
    "previous_targeting_digest",
    "program",
    "program_id",
    "program_key",
    "program_transition_seq",
    "provenance",
    "targeting_change_count",
    "transition_id",
    "transitions",
)

PROGRAM_FIELDS = ("confidentiality_level", "handle", "name", "status")


class HandoffError(ValueError):
    """One closed failure type.  A missing handoff is never a silent success."""


def _canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def comparison_digests(previous_scope, current_scope):
    """The four digests that pin exactly which comparison this was."""

    return {
        "current_artifact_digest": current_scope["semantic_sha256"],
        "current_targeting_digest": alert.targeting_digest(current_scope),
        "previous_artifact_digest": previous_scope["semantic_sha256"],
        "previous_targeting_digest": alert.targeting_digest(previous_scope),
    }


def transition_id(*, program_key, previous_scope, current_scope, sequence):
    """Which transition this is, including *which time* it happened.

    The four digests alone are not an identity, and the Bugcrowd work already
    paid for learning why: ADD -> REMOVE -> ADD returns the programme to a
    state it held before, so the third transition compares byte-identical
    scopes to the first and would collapse onto it -- silently dropping a real
    change.  A per-programme sequence separates them.

    This is the measurement side's sequence and deliberately not the
    consumer's ``occurrence_seq``.  One counts accepted transitions the
    producer recorded; the other counts durable occurrences the delivery layer
    opened, and letting a producer replay advance a delivery counter would make
    a repeat look like a new occurrence.
    """

    body = dict(comparison_digests(previous_scope, current_scope))
    body["program_key"] = program_key
    body["program_transition_seq"] = sequence
    return hashlib.sha256(_canonical(body)).hexdigest()


def directory(state_root, *, create=False):
    path = Path(state_root) / HANDOFF_DIRECTORY
    if create:
        path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
        if stat.S_IMODE(path.stat().st_mode) != DIR_MODE:
            path.chmod(DIR_MODE)
    return path


def read_record(path):
    try:
        payload = Path(path).read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HandoffError("handoff record is unreadable") from exc
    try:
        record = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise HandoffError("handoff record is not strict JSON") from exc
    if not isinstance(record, dict) or set(record) != set(RECORD_FIELDS):
        raise HandoffError("handoff record schema mismatch")
    if record["handoff_schema_version"] != HANDOFF_SCHEMA_VERSION:
        raise HandoffError("handoff record version mismatch")
    return record


def read_all(state_root):
    """Every pending handoff, oldest first.  Read-only for the consumer."""

    path = directory(state_root)
    if not path.is_dir():
        return []
    records = []
    for entry in sorted(path.glob("*.json")):
        record = read_record(entry)
        if record is not None:
            records.append(record)
    records.sort(key=lambda row: (row["handoff_sequence"], row["transition_id"]))
    return records


def _next_sequence(path):
    """Derived by scanning, so a crash cannot leave a counter out of step.

    The sequence orders pruning and nothing else; it is not identity, so two
    records sharing one after an unlucky crash costs nothing.
    """

    highest = 0
    for entry in path.glob("*.json"):
        try:
            record = json.loads(entry.read_bytes().decode("utf-8"))
            highest = max(highest, int(record.get("handoff_sequence", 0)))
        except (OSError, UnicodeError, ValueError, TypeError):
            continue
    return highest + 1


def latest_for_program(path, program_key):
    """The most recent accepted transition recorded for one programme."""

    latest = None
    for entry in path.glob("*.json"):
        try:
            record = json.loads(entry.read_bytes().decode("utf-8"))
        except (OSError, UnicodeError, ValueError):
            continue
        if record.get("program_key") != program_key:
            continue
        if latest is None or record.get("program_transition_seq", 0) > latest.get(
                "program_transition_seq", 0):
            latest = record
    return latest


def build_record(*, program_id, program_key, account_alias, previous_scope,
                 current_scope, delta, program, provenance, sequence,
                 program_sequence):
    """A self-sufficient description of one accepted targeting transition.

    Everything the consumer needs to decide occurrences and render a message is
    here, because by the time it looks, neither scope file is guaranteed to
    still describe this comparison.
    """

    changes = delta["changes"][:MAX_HANDOFF_CHANGES]
    record = {
        "account_alias": account_alias,
        "changes": changes,
        "changes_truncated": len(delta["changes"]) > len(changes),
        "counts": delta["counts"],
        "current_artifact_digest": current_scope["semantic_sha256"],
        "current_targeting_digest": alert.targeting_digest(current_scope),
        "descriptive_change_count": delta["descriptive_change_count"],
        "handoff_schema_version": HANDOFF_SCHEMA_VERSION,
        "handoff_sequence": sequence,
        "previous_artifact_digest": previous_scope["semantic_sha256"],
        "previous_targeting_digest": alert.targeting_digest(previous_scope),
        "program": {field: program.get(field) for field in PROGRAM_FIELDS},
        "program_id": program_id,
        "program_key": program_key,
        "program_transition_seq": program_sequence,
        "provenance": provenance,
        "targeting_change_count": delta["targeting_change_count"],
        "transition_id": transition_id(program_key=program_key,
                                       previous_scope=previous_scope,
                                       current_scope=current_scope,
                                       sequence=program_sequence),
        "transitions": alert.plan_occurrences(delta, program_key),
    }
    if set(record) != set(RECORD_FIELDS):
        raise HandoffError("handoff record schema mismatch")
    return record


def publish(state_root, record):
    """Write once.  An existing record for this transition is left untouched.

    Immutability is what makes the producer side replay-safe: a crash between
    writing this and rotating the scope files means the next cycle derives the
    same transition, finds it already recorded, and moves on.
    """

    path = directory(state_root, create=True)
    target = path / f"{record['transition_id']}.json"
    if target.exists():
        return False
    temporary = path / f".{record['transition_id']}.tmp.{os.getpid()}"
    data = _canonical(record)
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, target)
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return True


def record_transition(state_root, *, program_id, program_key, account_alias,
                      previous_scope, current_scope, delta, program,
                      provenance):
    """Record an accepted targeting transition, if it is one.

    Metadata-only, description-only and unexplained artifact movement produce
    nothing here.  The handoff carries facts the delta considers real; anything
    else stays an operational measurement.
    """

    if delta["targeting_change_count"] <= 0:
        return None
    path = directory(state_root, create=True)
    digests = comparison_digests(previous_scope, current_scope)
    latest = latest_for_program(path, program_key)
    if latest is not None and all(
            latest.get(field) == value for field, value in digests.items()):
        # The same comparison we already recorded for this programme: a replay
        # after a crash between writing this and rotating the scope files.
        # Recurrence is distinguished by the *previous* record differing, not
        # by the digests being unique across all time.
        return None
    program_sequence = (latest or {}).get("program_transition_seq", 0) + 1
    record = build_record(
        program_id=program_id, program_key=program_key,
        account_alias=account_alias, previous_scope=previous_scope,
        current_scope=current_scope, delta=delta, program=program,
        provenance=provenance, sequence=_next_sequence(path),
        program_sequence=program_sequence)
    return record if publish(state_root, record) else None


def prune(state_root, *, maximum=MAX_HANDOFF_RECORDS):
    """Bounded retention by sequence, never by "the consumer read it".

    A read is not evidence that anything durable happened downstream, so
    acknowledgement is not what frees a record.  The bound is large enough that
    it cannot plausibly discard an unconsumed transition; when live delivery
    exists, the gate's own acknowledgement becomes the stronger boundary.
    """

    path = directory(state_root)
    if not path.is_dir():
        return 0
    entries = sorted(path.glob("*.json"))
    if len(entries) <= maximum:
        return 0
    records = []
    for entry in entries:
        try:
            records.append((json.loads(entry.read_bytes().decode("utf-8"))
                            .get("handoff_sequence", 0), entry))
        except (OSError, UnicodeError, ValueError):
            records.append((0, entry))
    records.sort()
    removed = 0
    for _sequence, entry in records[:len(records) - maximum]:
        entry.unlink(missing_ok=True)
        removed += 1
    return removed
