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


# Version 1 is the historical contract: its ``transitions`` carry identities
# from the Intigriti-local algorithm.  Version 2 carries the provider-neutral
# core's.  The field set is identical -- the version declares which algorithm
# produced the identities inside, which is a contract and not a shape, and it
# is load-bearing precisely because the shape cannot tell them apart.
#
# Both are read forever: ``read_all`` parses every committed record on every
# consumer cycle, before it ever reaches the acknowledgement check, so losing
# version 1 would stop the whole evidence path rather than degrade it.  Only
# version 2 is ever written.
HANDOFF_SCHEMA_VERSION = 2
SUPPORTED_HANDOFF_SCHEMA_VERSIONS = (1, 2)

HANDOFF_DIRECTORY = "handoff"
# Two states, one atomic rename between them.  A record in ``prepared`` exists
# and is not deliverable; the rename into ``committed`` is what makes it
# visible, and it happens only after the measurement rotation is durable.
PREPARED_DIRECTORY = "prepared"
COMMITTED_DIRECTORY = "committed"
STATE_PREPARED = "PREPARED"
STATE_COMMITTED = "COMMITTED"

# There is no safe automatic GC while nobody here knows what was acknowledged,
# so at the bound the producer holds rather than discarding evidence.
CAPACITY_EXHAUSTED = "HANDOFF_CAPACITY_EXHAUSTED"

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

# Pruning is the one thing that can make an already-used per-programme sequence
# look unused.  The sequence is derived by scanning surviving records, and
# pruning is what stops them surviving: ADD -> REMOVE -> ADD then returns a
# programme to a state it held before, the third comparison is byte-identical
# to the first, and with the first gone the third inherits its number and its
# ``transition_id``.  That is exactly the recurrence collapse the sequence
# exists to prevent, and an integration run reproduced it -- a re-added target
# delivered nothing and had its evidence released.
#
# So the number that was used is remembered where pruning cannot reach it.  One
# small file per programme, named by the programme's own uuid and carrying its
# full key to be checked on read: the same one-file-per-record shape as
# everything else here, and no shared file two writers could lose an update on.
# It answers exactly one question -- what has this programme already used --
# and is never consulted for anything else.
HIGH_WATER_DIRECTORY = "high-water"
HIGH_WATER_SCHEMA_VERSION = 1
HIGH_WATER_FIELDS = ("high_water_schema_version", "program_key",
                     "program_transition_seq")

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


class HandoffCapacityExhausted(HandoffError):
    """The bound was reached and nothing may be silently discarded.

    Raised instead of pruning: the producer cannot know what a downstream
    consumer durably accepted, so "oldest wins" would quietly delete the very
    evidence this whole mechanism exists to keep.
    """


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


def directory(state_root, *, create=False, state=COMMITTED_DIRECTORY):
    path = Path(state_root) / HANDOFF_DIRECTORY / state
    if create:
        path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
        for element in (path, path.parent):
            if stat.S_IMODE(element.stat().st_mode) != DIR_MODE:
                element.chmod(DIR_MODE)
    return path


def _both(state_root):
    return (directory(state_root, state=PREPARED_DIRECTORY),
            directory(state_root, state=COMMITTED_DIRECTORY))


def count(state_root):
    """Everything held, prepared and committed alike."""

    total = 0
    for path in _both(state_root):
        if path.is_dir():
            total += sum(1 for _ in path.glob("*.json"))
    return total


def _high_water_path(state_root, program_key, *, create=False):
    provider, _, identity = str(program_key).partition(":")
    if provider != alert.PROVIDER or not alert.UUID_RE.match(identity):
        raise HandoffError("program key is not an Intigriti key")
    path = Path(state_root) / HANDOFF_DIRECTORY / HIGH_WATER_DIRECTORY
    if create:
        path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
        for element in (path, path.parent):
            if stat.S_IMODE(element.stat().st_mode) != DIR_MODE:
                element.chmod(DIR_MODE)
    return path / f"{identity}.json"


def read_high_water(state_root, program_key):
    """The highest sequence this programme has ever used.  Zero if none."""

    path = _high_water_path(state_root, program_key)
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return 0
    except OSError as exc:
        raise HandoffError("sequence high water is unreadable") from exc
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise HandoffError("sequence high water is not strict JSON") from exc
    if not isinstance(document, dict) or set(document) != set(HIGH_WATER_FIELDS):
        raise HandoffError("sequence high water schema mismatch")
    if document["high_water_schema_version"] != HIGH_WATER_SCHEMA_VERSION:
        raise HandoffError("sequence high water version mismatch")
    if document["program_key"] != program_key:
        raise HandoffError("sequence high water is of another programme")
    sequence = document["program_transition_seq"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise HandoffError("sequence high water is not a sequence")
    return sequence


def advance_high_water(state_root, program_key, sequence):
    """Remember a used sequence.  Monotonic, idempotent, never decreasing.

    Running it again with the same number, or with a smaller one, leaves the
    file exactly as it was -- which is what makes a repeated prune free and a
    partially completed one safe to finish.
    """

    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise HandoffError("sequence high water is not a sequence")
    current = read_high_water(state_root, program_key)
    if sequence <= current:
        return current
    path = _high_water_path(state_root, program_key, create=True)
    document = {
        "high_water_schema_version": HIGH_WATER_SCHEMA_VERSION,
        "program_key": program_key,
        "program_transition_seq": sequence,
    }
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(_canonical(document))
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return sequence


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
    if not isinstance(record, dict):
        raise HandoffError("handoff record schema mismatch")
    # Version first: a record of an unknown contract must say so, rather than
    # being reported as a field-set problem it does not have.
    if record.get("handoff_schema_version") not in (
            SUPPORTED_HANDOFF_SCHEMA_VERSIONS):
        raise HandoffError("handoff record version mismatch")
    if set(record) != set(RECORD_FIELDS):
        raise HandoffError("handoff record schema mismatch")
    return record


def read_all(state_root):
    """Every COMMITTED handoff, oldest first.  Read-only for the consumer.

    Prepared records are deliberately invisible here.  A transition must not
    become deliverable merely because recovery evidence exists: until the
    measurement rotation is durable, the producer has not finished accepting
    it, and a consumer that emitted it would be reporting a change the
    producer might still be in the middle of.
    """

    path = directory(state_root, state=COMMITTED_DIRECTORY)
    if not path.is_dir():
        return []
    records = []
    for entry in sorted(path.glob("*.json")):
        record = read_record(entry)
        if record is not None:
            records.append(record)
    records.sort(key=lambda row: (row["handoff_sequence"], row["transition_id"]))
    return records


def _next_sequence(state_root):
    """Derived by scanning, so a crash cannot leave a counter out of step.

    The sequence orders records and nothing else; it is not identity, so two
    records sharing one after an unlucky crash costs nothing.
    """

    highest = 0
    for path in _both(state_root):
        if not path.is_dir():
            continue
        for entry in path.glob("*.json"):
            try:
                record = json.loads(entry.read_bytes().decode("utf-8"))
                highest = max(highest, int(record.get("handoff_sequence", 0)))
            except (OSError, UnicodeError, ValueError, TypeError):
                continue
    return highest + 1


def read_prepared(state_root, program_key=None):
    """Producer-facing: transitions written but not yet committed."""

    path = directory(state_root, state=PREPARED_DIRECTORY)
    if not path.is_dir():
        return []
    records = []
    for entry in sorted(path.glob("*.json")):
        try:
            record = json.loads(entry.read_bytes().decode("utf-8"))
        except (OSError, UnicodeError, ValueError):
            continue
        if program_key is None or record.get("program_key") == program_key:
            records.append(record)
    records.sort(key=lambda row: row.get("program_transition_seq", 0))
    return records


def commit(state_root, transition_id):
    """Make one prepared transition deliverable.  One atomic rename.

    Committing is idempotent: an already-committed transition reports success
    without a second record, so a recovery pass can run unconditionally.
    """

    prepared = directory(state_root, state=PREPARED_DIRECTORY)
    committed = directory(state_root, create=True, state=COMMITTED_DIRECTORY)
    source = prepared / f"{transition_id}.json"
    target = committed / f"{transition_id}.json"
    if target.exists():
        source.unlink(missing_ok=True)
        return False
    if not source.exists():
        raise HandoffError("no prepared transition to commit")
    os.replace(source, target)
    descriptor = os.open(committed, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return True


def recover(state_root, program_key):
    """Finish any transition left prepared by an interrupted cycle.

    Run before this programme is allowed to rotate again, so an interrupted
    transition is completed rather than having its comparison overwritten.
    """

    recovered = 0
    for record in read_prepared(state_root, program_key):
        if commit(state_root, record["transition_id"]):
            recovered += 1
    return recovered


def latest_for_program(state_root, program_key):
    """The most recent transition recorded for one programme, in either state.

    Both states count: a prepared record is already an accepted transition, so
    a replay must recognise it and a recurrence must be numbered after it.
    """

    latest = None
    for path in _both(state_root):
        if not path.is_dir():
            continue
        for entry in path.glob("*.json"):
            try:
                record = json.loads(entry.read_bytes().decode("utf-8"))
            except (OSError, UnicodeError, ValueError):
                continue
            if record.get("program_key") != program_key:
                continue
            if latest is None or record.get(
                    "program_transition_seq", 0) > latest.get(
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

    path = directory(state_root, create=True, state=PREPARED_DIRECTORY)
    if (directory(state_root, state=COMMITTED_DIRECTORY)
            / f"{record['transition_id']}.json").exists():
        return False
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
    directory(state_root, create=True, state=PREPARED_DIRECTORY)
    directory(state_root, create=True, state=COMMITTED_DIRECTORY)
    digests = comparison_digests(previous_scope, current_scope)
    latest = latest_for_program(state_root, program_key)
    if latest is not None and all(
            latest.get(field) == value for field, value in digests.items()):
        # The same comparison we already recorded for this programme: a replay
        # after a crash between writing this and rotating the scope files.
        # Recurrence is distinguished by the *previous* record differing, not
        # by the digests being unique across all time.
        return None
    if count(state_root) >= MAX_HANDOFF_RECORDS:
        # Nothing here knows what a downstream consumer durably accepted, so
        # making room means deleting evidence that may never have been
        # delivered.  Hold instead, loudly.
        raise HandoffCapacityExhausted(CAPACITY_EXHAUSTED)
    # The scan answers "what is still here"; the high water answers "what has
    # been here".  A recurrence must be numbered after both, or pruning would
    # hand it an identity that already belongs to something else.
    program_sequence = max((latest or {}).get("program_transition_seq", 0),
                           read_high_water(state_root, program_key)) + 1
    record = build_record(
        program_id=program_id, program_key=program_key,
        account_alias=account_alias, previous_scope=previous_scope,
        current_scope=current_scope, delta=delta, program=program,
        provenance=provenance, sequence=_next_sequence(state_root),
        program_sequence=program_sequence)
    return record if publish(state_root, record) else None


def prune(state_root, *, acknowledged):
    """Remove only transitions somebody has durably acknowledged.

    ``acknowledged`` has no default on purpose.  The previous version pruned by
    age, and a replay proved what that costs: with a thousand and five
    unconsumed transitions it silently deleted the oldest five, including the
    oldest transition nobody had processed.  A record is freed by evidence that
    it was accepted downstream, never by its age and never by "the consumer
    read it" -- a read says nothing about whether anything durable happened.

    Today the producer has no such evidence and passes an empty set, so nothing
    is removed.  When live delivery exists, the shared gate's own acceptance
    becomes the boundary that fills this in.
    """

    if not isinstance(acknowledged, (set, frozenset)):
        raise HandoffError("acknowledged transitions must be a set")
    if not acknowledged:
        return 0

    # Decide first, remember second, delete third.  The order is the whole
    # correctness argument: once a record is gone, the sequence it used is only
    # knowable from the high water, so the high water has to be durable before
    # the record stops being.
    eligible = []
    highest = {}
    for directory in _both(state_root):
        if not directory.is_dir():
            continue
        for entry in sorted(directory.glob("*.json")):
            if entry.stem not in acknowledged:
                continue
            record = read_record(entry)
            if record is None:
                continue
            eligible.append(entry)
            key = record["program_key"]
            highest[key] = max(highest.get(key, 0),
                               record["program_transition_seq"])
    if not eligible:
        return 0
    for key in sorted(highest):
        # Raises rather than returning short: a high water that could not be
        # written means nothing may be deleted, because deleting it would make
        # a used sequence look free.
        advance_high_water(state_root, key, highest[key])
    removed = 0
    for entry in eligible:
        entry.unlink(missing_ok=True)
        removed += 1
    return removed
