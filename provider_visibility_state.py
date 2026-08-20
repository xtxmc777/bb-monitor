#!/usr/bin/env python3

"""Durable previous-versus-current comparison for account visibility.

The semantics already exist and are pure: ``provider_account_visibility``
answers what the streams saw and what the provider claims, over and over, from
scratch each cycle.  What was missing is memory -- without it every cycle looks
like the first one, and a monitor that cannot say "this is different from last
time" has nothing to tell anybody.

Nothing else in bb-monitor already held that memory.  Both existing presence
functions -- Bugcrowd's ``reconcile_presence`` and Intigriti's
``presence_summary`` -- are pure and are called from tests only; the accepted
views, the delivery ledgers and the handoff records are all keyed on assets or
occurrences rather than on a programme's visibility.  So this is one small
store for one semantic unit, and deliberately not a second observation
pipeline: no acceptance, no roots, no garbage collection, no transport.

The durable unit is ``(provider, canonical_program_key)`` and the stored
document is the smallest thing a comparison needs.  Presentation metadata is
left out on purpose: a programme that renamed itself did not change what our
streams saw or what its provider claims about access, and storing the name
would turn every rename into a semantic transition.

Two orderings matter.

A subject absent from the current artifact is left alone.  The artifact
describes the run that produced it, and a partial or failed run must not be
read as a programme disappearing -- the same rule the rest of this project
applies to any source that could not answer.

Transitions are derived before state is written, never after.  Committing
first and crashing would leave the stored state already agreeing with the
world, so the change nobody was told about could never be recomputed; emitting
first and crashing costs a repeat of something the consumer can recognise.  A
duplicate is a nuisance, a silence is a miss.
"""

import hashlib
import json
import os
import stat
from pathlib import Path

import provider_account_visibility as semantics


STATE_SCHEMA_VERSION = 1

STATE_DIRECTORY = "visibility"

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 8 * 1024

# The smallest set a comparison needs, plus the provenance that makes an
# access claim attributable.  Nothing here is presentation.
STATE_FIELDS = (
    "access_claim",
    "access_evidence",
    "access_evidence_field",
    "canonical_program_key",
    "observation",
    "provider",
    "state_schema_version",
    "subject_key",
    "unresolved_reason",
)

# What actually has to differ for the meaning to have moved.  The evidence
# field name is provenance rather than meaning, so a provider renaming its own
# field would not be a semantic transition on its own.
COMPARED_FIELDS = (
    "access_claim",
    "access_evidence",
    "observation",
    "unresolved_reason",
)


class VisibilityStateError(ValueError):
    """One closed failure type.  An unreadable state is never a missing one."""


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise VisibilityStateError("visibility state root must be absolute")
    if path.is_symlink():
        raise VisibilityStateError("visibility state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise VisibilityStateError("visibility state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def _directory(root, *, create=False):
    path = Path(root) / STATE_DIRECTORY
    return _secure_directory(path) if create else path


def state_path(root, subject_key, *, create=False):
    """Named by a digest of the subject, which carries its own identity inside.

    Subject keys hold provider prefixes, colons and provider-chosen slugs;
    hashing the name keeps the filesystem out of the identity question, and the
    stored document is checked against the key it was asked for.
    """

    if not isinstance(subject_key, str) or not subject_key:
        raise VisibilityStateError("subject key is not text")
    digest = hashlib.sha256(subject_key.encode("utf-8")).hexdigest()
    return _directory(root, create=create) / f"{digest}.json"


def build_state(row):
    """One durable document from one row of a visibility artifact."""

    try:
        document = {
            "access_claim": row["access_claim"],
            "access_evidence": row["access_evidence"],
            "access_evidence_field": row["access_evidence_field"],
            "canonical_program_key": row["canonical_program_key"],
            "observation": row["observation"],
            "provider": row["provider"] if "provider" in row else None,
            "state_schema_version": STATE_SCHEMA_VERSION,
            "subject_key": row["subject_key"],
            "unresolved_reason": row["unresolved_reason"],
        }
    except KeyError as exc:
        raise VisibilityStateError("visibility row is missing a field") from exc
    if document["observation"] not in semantics.OBSERVATION_CLASSES:
        raise VisibilityStateError("observation class is unreviewed")
    if document["access_claim"] not in semantics.ACCESS_CLAIMS:
        raise VisibilityStateError("access claim is unreviewed")
    if set(document) != set(STATE_FIELDS):
        raise VisibilityStateError("visibility state schema mismatch")
    return document


def read_state(root, subject_key):
    path = state_path(root, subject_key)
    if path.is_symlink():
        raise VisibilityStateError("visibility state is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise VisibilityStateError("visibility state is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise VisibilityStateError("visibility state exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise VisibilityStateError("visibility state is not strict JSON") from exc
    if not isinstance(document, dict) or set(document) != set(STATE_FIELDS):
        raise VisibilityStateError("visibility state schema mismatch")
    if document["state_schema_version"] != STATE_SCHEMA_VERSION:
        raise VisibilityStateError("visibility state version mismatch")
    if document["subject_key"] != subject_key:
        raise VisibilityStateError("visibility state is of another subject")
    if document["observation"] not in semantics.OBSERVATION_CLASSES:
        raise VisibilityStateError("observation class is unreviewed")
    if document["access_claim"] not in semantics.ACCESS_CLAIMS:
        raise VisibilityStateError("access claim is unreviewed")
    return document


def write_state(root, document):
    """Write, fsync, rename, fsync the directory.  Then it is remembered."""

    if set(document) != set(STATE_FIELDS):
        raise VisibilityStateError("visibility state schema mismatch")
    path = state_path(root, document["subject_key"], create=True)
    payload = _canonical_bytes(document)
    if len(payload) > MAX_STATE_BYTES:
        raise VisibilityStateError("visibility state exceeds its bound")
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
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
    return document


def moved(previous, current):
    """Whether the meaning actually moved, by the fields that carry meaning."""

    if previous is None:
        return False
    return any(previous[field] != current[field] for field in COMPARED_FIELDS)


def transitions(root, artifact):
    """What changed since last time.  Pure: reads state, writes nothing.

    A subject we have never stored is a baseline, not news.  A subject we have
    stored that this artifact does not mention is left alone, because an
    artifact describes the run that produced it and a run that could not see
    something has not proved it gone.
    """

    if not isinstance(artifact, dict) or "programs" not in artifact:
        raise VisibilityStateError("visibility artifact is malformed")
    provider = artifact.get("provider")
    moves = []
    for row in artifact["programs"]:
        current = build_state(dict(row, provider=provider))
        previous = read_state(root, current["subject_key"])
        if not moved(previous, current):
            continue
        moves.append({
            "current": current,
            "previous": previous,
            "subject_key": current["subject_key"],
        })
    return sorted(moves, key=lambda item: item["subject_key"])


def commit(root, artifact):
    """Remember the current meaning.  Idempotent; rewrites nothing unchanged."""

    if not isinstance(artifact, dict) or "programs" not in artifact:
        raise VisibilityStateError("visibility artifact is malformed")
    provider = artifact.get("provider")
    written = 0
    for row in artifact["programs"]:
        current = build_state(dict(row, provider=provider))
        previous = read_state(root, current["subject_key"])
        if previous == current:
            continue
        write_state(root, current)
        written += 1
    return written


def reconcile(root, artifact, sink):
    """Derive, hand over, then remember -- in that order and no other.

    ``sink`` receives every transition before any state is written, so a sink
    that raises leaves the memory untouched and the next run offers the same
    transitions again.  Remembering first would make a lost handover
    unrecoverable, because the state would already agree with the world.
    """

    moves = transitions(root, artifact)
    for move in moves:
        sink(move)
    commit(root, artifact)
    return moves
