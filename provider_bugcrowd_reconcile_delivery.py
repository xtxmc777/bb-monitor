#!/usr/bin/env python3

"""Shared occurrence delivery gate for Bugcrowd scope facts (2A-2d.2a).

Two live streams can now report the same thing that happened at Bugcrowd, so
something has to decide which of them gets to tell the user.  This is that
something, and it is deliberately split in two halves that never run in the
same breath.

Submitting a witness is local, fast and offline: it takes a per-subject lock,
folds the witness into the reconciled state, opens an occurrence if the
transition is genuinely new, writes the delivery PENDING, and returns.  Sending
is somebody else's job entirely -- a small worker that drains PENDING
deliveries.  That split is the whole architecture, and it exists because the
public provider cycle also performs acceptance for five providers: making that
process responsible for a shared Telegram request would let one unreachable API
turn a source-collection run red.  A reconciliation outage may cost a delivery
backlog and must never cost an observation.

Ordering follows the rule this project already chose.  PENDING is durable
before anything is sent and SENT is written only after Telegram acknowledges,
so a crash costs a duplicate rather than a silence.  The window between the ACK
and the SENT write is real and is not closed here: Telegram offers no
idempotency key, delivery is at-least-once, and pretending otherwise would be a
lie told in code.

Only symmetric scope facts pass through the gate.  A status change reaches the
user through the authenticated stream alone -- the public event layer cannot
express it -- so routing it here could only ever suppress the one source able
to report it.  Program-level events are not eligible either: the authenticated
side cannot prove program presence at all, so there is nothing to reconcile.

Nothing in this module is wired to a live stream, and it sends nothing on
import, on submit, or on bootstrap.
"""

import argparse
import contextlib
import fcntl
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
RECONCILE_MODULE_PATH = REPOSITORY_ROOT / "provider_bugcrowd_reconcile.py"

WITNESS_SCHEMA_VERSION = 1
DELIVERY_SCHEMA_VERSION = 1
STATE_NAMESPACE = "v1"

STATUS_PENDING = "PENDING"
STATUS_SENT = "SENT"
# Reconstructed from evidence that predates the cutover and deliberately not
# delivered.  It is not SENT: nobody read it, and saying otherwise would turn a
# suppression into a claim.
STATUS_BASELINED = "BASELINED"
DELIVERY_STATUSES = (STATUS_BASELINED, STATUS_PENDING, STATUS_SENT)

# A delivery may only ever move forward.  A late witness of an occurrence that
# has already been sent must not put it back in the outbox.
STATUS_SUCCESSORS = {
    STATUS_PENDING: frozenset({STATUS_PENDING, STATUS_SENT}),
    STATUS_SENT: frozenset({STATUS_SENT}),
    STATUS_BASELINED: frozenset({STATUS_BASELINED}),
}

OUTCOME_DELIVERABLE = "OCCURRENCE_OPENED"
OUTCOME_WITNESSED = "OCCURRENCE_WITNESSED"
OUTCOME_REPEATED = "WITNESS_REPEATED"
OUTCOME_BYPASSED = "NOT_ELIGIBLE"

SUBJECT_DIRECTORY = "subjects"
DELIVERY_DIRECTORY = "deliveries"

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 16 * 1024
MAX_DISPLAY_CHARS = 300

WITNESS_FIELDS = (
    "account_alias",
    "asset_type",
    "canonical_asset_value",
    "canonical_program_key",
    "fact_type",
    "new_scope_status",
    "old_scope_status",
    "program_name",
    "program_slug",
    "program_url",
    "provider",
    "source",
    "source_event_id",
    "source_generation",
    "witness_schema_version",
)

# What the fact is, plus who first told us and what a human should read.  The
# occurrence identity is the file name, so it is not repeated inside.
DELIVERY_FIELDS = (
    "asset_type",
    "canonical_asset_value",
    "canonical_program_key",
    "delivery_schema_version",
    "fact_type",
    "first_account_alias",
    "first_source",
    "first_source_event_id",
    "new_scope_status",
    "occurrence_id",
    "occurrence_seq",
    "old_scope_status",
    "program_name",
    "program_slug",
    "program_url",
    "provider",
    "semantic_subject_id",
    "status",
    "transition_signature",
)

# Display fields are carried for the message and are deliberately excluded from
# every identity: a program that renames itself must not split one occurrence.
DISPLAY_FIELDS = ("program_name", "program_slug", "program_url")


class ReconcileDeliveryError(ValueError):
    """One closed failure type for every refusal in the gate."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ReconcileDeliveryError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ReconcileDeliveryError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ReconcileDeliveryError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    spec.loader.exec_module(module)
    return module


_reconcile = _load_repository_module(
    RECONCILE_MODULE_PATH, "provider_bugcrowd_reconcile_delivery_private"
)

ELIGIBLE_FACT_TYPES = _reconcile.SYMMETRIC_FACT_TYPES


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _display(row, field):
    value = row.get(field)
    if not isinstance(value, str) or not value:
        return None
    return value if len(value) <= MAX_DISPLAY_CHARS else value[:MAX_DISPLAY_CHARS]


# ------------------------------------------------------------------ witness


def witness(*, canonical_program_key, asset_type, canonical_asset_value,
            fact_type, source, old_scope_status=None, new_scope_status=None,
            source_event_id=None, source_generation=None, account_alias=None,
            program_name=None, program_slug=None, program_url=None):
    """One source-neutral statement that something happened to one asset."""

    if source not in _reconcile.SOURCES:
        raise ReconcileDeliveryError("witness source is unsupported")
    if fact_type not in _reconcile.FACT_TYPES:
        raise ReconcileDeliveryError("witness fact type is unsupported")
    if source == _reconcile.SOURCE_AUTH:
        if not _reconcile.ALIAS_RE.fullmatch(account_alias or ""):
            raise ReconcileDeliveryError("auth witness needs an account alias")
    elif account_alias is not None:
        raise ReconcileDeliveryError("only an auth witness carries an account")
    for status in (old_scope_status, new_scope_status):
        if status is not None and status not in _reconcile.SCOPE_STATUSES:
            raise ReconcileDeliveryError("witness scope status is unsupported")
    if not isinstance(asset_type, str) or not asset_type:
        raise ReconcileDeliveryError("witness has no asset type")
    if not isinstance(canonical_asset_value, str) or not canonical_asset_value:
        raise ReconcileDeliveryError("witness has no canonical asset value")
    if len(canonical_asset_value) > _reconcile.MAX_VALUE_CHARS:
        raise ReconcileDeliveryError("witness asset value exceeds its bound")
    if not isinstance(canonical_program_key, str) or not canonical_program_key:
        raise ReconcileDeliveryError("witness has no canonical program key")
    return {
        "account_alias": account_alias,
        "asset_type": asset_type,
        "canonical_asset_value": canonical_asset_value,
        "canonical_program_key": canonical_program_key,
        "fact_type": fact_type,
        "new_scope_status": new_scope_status,
        "old_scope_status": old_scope_status,
        "program_name": program_name,
        "program_slug": program_slug,
        "program_url": program_url,
        "provider": _reconcile.PROVIDER,
        "source": source,
        "source_event_id": source_event_id,
        "source_generation": source_generation,
        "witness_schema_version": WITNESS_SCHEMA_VERSION,
    }


def as_fact(item):
    """The Slice 1 fact this witness asserts, provenance and all."""

    if set(item) != set(WITNESS_FIELDS):
        raise ReconcileDeliveryError("witness schema mismatch")
    if item["witness_schema_version"] != WITNESS_SCHEMA_VERSION:
        raise ReconcileDeliveryError("witness version mismatch")
    return _reconcile.fact(
        canonical_key=item["canonical_program_key"],
        asset_type=item["asset_type"],
        canonical_value=item["canonical_asset_value"],
        fact_type=item["fact_type"],
        old_status=item["old_scope_status"],
        new_status=item["new_scope_status"],
        source=item["source"],
        account_alias=item["account_alias"],
        source_event_id=item["source_event_id"],
    )


def eligible(item):
    """Whether both streams could ever assert this, and therefore collide."""

    return item["fact_type"] in ELIGIBLE_FACT_TYPES


# ----------------------------------------------------------- source adapters


def _scope_witnesses(rows, *, fact_type, canonical_key, source, program,
                     source_event_id, source_generation, account_alias=None,
                     status_field="scope_status"):
    witnesses = []
    for row in rows or []:
        if not isinstance(row, dict):
            raise ReconcileDeliveryError("asset row is not an object")
        value = row.get("canonical_value")
        asset_type = row.get("asset_type")
        if not isinstance(value, str) or not value or not isinstance(asset_type, str):
            # An asset the source could not canonicalize cannot be reconciled
            # against the other side; it stays source-specific rather than
            # being bridged on a guess.
            continue
        status = row.get(status_field)
        if status not in _reconcile.SCOPE_STATUSES:
            status = None
        witnesses.append(
            witness(
                canonical_program_key=canonical_key,
                asset_type=asset_type,
                canonical_asset_value=value,
                fact_type=fact_type,
                source=source,
                old_scope_status=(
                    status if fact_type == _reconcile.FACT_SCOPE_REMOVED else None
                ),
                new_scope_status=(
                    status if fact_type == _reconcile.FACT_SCOPE_ADDED else None
                ),
                source_event_id=source_event_id,
                source_generation=source_generation,
                account_alias=account_alias,
                program_name=_display(program, "program_name"),
                program_slug=_display(program, "program_slug"),
                program_url=_display(program, "program_url"),
            )
        )
    return witnesses


def witnesses_from_public_event(event, *, source_event_id=None,
                                source_generation=None):
    """Turn one public notification event into zero or more scope witnesses.

    Only a scope change carries assets.  A public program addition or removal
    says nothing the authenticated side can confirm or contradict, so it is not
    eligible and produces nothing here -- it keeps being delivered by the public
    stream exactly as it is today.
    """

    if not isinstance(event, dict):
        raise ReconcileDeliveryError("public event is not an object")
    if event.get("event_type") != "PROGRAM_CHANGED":
        return []
    try:
        canonical_key = _reconcile.canonical_program_key(
            event.get("provider_program_key")
        )
    except _reconcile.ReconcileError:
        # Not a Bugcrowd engagement key: another provider, or a shape this
        # contract has not reviewed.  Never bridged on a guess.
        return []
    return (
        _scope_witnesses(
            event.get("assets_added"),
            fact_type=_reconcile.FACT_SCOPE_ADDED,
            canonical_key=canonical_key, source=_reconcile.SOURCE_PUBLIC,
            program=event, source_event_id=source_event_id,
            source_generation=source_generation,
        )
        + _scope_witnesses(
            event.get("assets_removed"),
            fact_type=_reconcile.FACT_SCOPE_REMOVED,
            canonical_key=canonical_key, source=_reconcile.SOURCE_PUBLIC,
            program=event, source_event_id=source_event_id,
            source_generation=source_generation,
        )
    )


AUTH_FACT_TYPES = {
    "AUTH_SCOPE_ADDED": _reconcile.FACT_SCOPE_ADDED,
    "AUTH_SCOPE_REMOVED": _reconcile.FACT_SCOPE_REMOVED,
}


def witnesses_from_auth_event(event, *, source_event_id=None,
                              source_generation=None):
    """Turn one auth bridge event into at most one witness.

    A status change returns nothing: the public layer cannot express it, so it
    has no counterpart to be reconciled with and stays with the authenticated
    stream that can actually report it.
    """

    if not isinstance(event, dict):
        raise ReconcileDeliveryError("auth event is not an object")
    fact_type = AUTH_FACT_TYPES.get(event.get("event_type"))
    if fact_type is None:
        return []
    try:
        canonical_key = _reconcile.canonical_program_key(
            event.get("provider_program_key")
        )
    except _reconcile.ReconcileError:
        return []
    value = event.get("asset_canonical_value")
    asset_type = event.get("asset_type")
    if not isinstance(value, str) or not value or not isinstance(asset_type, str):
        return []
    return [
        witness(
            canonical_program_key=canonical_key,
            asset_type=asset_type,
            canonical_asset_value=value,
            fact_type=fact_type,
            source=_reconcile.SOURCE_AUTH,
            old_scope_status=event.get("old_scope_status"),
            new_scope_status=event.get("new_scope_status"),
            source_event_id=source_event_id or event.get("event_id"),
            source_generation=source_generation
            or event.get("to_semantic_sha256"),
            account_alias=event.get("account_alias"),
            program_name=_display(event, "program_name"),
            program_slug=_display(event, "program_slug"),
            program_url=_display(event, "program_url"),
        )
    ]


# ------------------------------------------------------------------- state


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise ReconcileDeliveryError("delivery state root must be absolute")
    if path.is_symlink():
        raise ReconcileDeliveryError("delivery state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.stat()
    if not stat.S_ISDIR(status.st_mode):
        raise ReconcileDeliveryError("delivery state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def _namespace(root, kind, *, create):
    path = Path(root) / STATE_NAMESPACE / kind
    if create:
        return _secure_directory(path)
    return path


def _publish(directory, name, record):
    payload = _canonical_bytes(record)
    if len(payload) > MAX_STATE_BYTES:
        raise ReconcileDeliveryError("delivery state record exceeds its bound")
    path = directory / name
    temporary = directory / f".{name}.tmp.{os.getpid()}"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, FILE_MODE
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        path.chmod(FILE_MODE)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
    return record


def _read_json(path, *, label):
    if path.is_symlink():
        raise ReconcileDeliveryError(f"{label} is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ReconcileDeliveryError(f"{label} is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise ReconcileDeliveryError(f"{label} exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ReconcileDeliveryError(f"{label} is not strict JSON") from exc
    if not isinstance(document, dict):
        raise ReconcileDeliveryError(f"{label} is not an object")
    return document


@contextlib.contextmanager
def subject_lock(root, subject_id):
    """Serialize every writer of one subject.

    A file lock rather than anything process-local: the two streams are
    separate processes and, once this is live, separate services -- an
    in-process mutex would serialize nothing that matters.
    """

    directory = _namespace(root, SUBJECT_DIRECTORY, create=True)
    path = directory / f"{subject_id}.lock"
    handle = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, FILE_MODE)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        os.close(handle)


def read_subject(root, subject_id):
    path = _namespace(root, SUBJECT_DIRECTORY, create=False) / f"{subject_id}.json"
    record = _read_json(path, label="subject state")
    if record is None:
        return _reconcile.new_subject_state(subject_id)
    if set(record) != set(_reconcile.SUBJECT_STATE_FIELDS):
        raise ReconcileDeliveryError("subject state schema mismatch")
    if record["semantic_subject_id"] != subject_id:
        raise ReconcileDeliveryError("subject state identity mismatch")
    return record


def write_subject(root, record):
    if set(record) != set(_reconcile.SUBJECT_STATE_FIELDS):
        raise ReconcileDeliveryError("subject state schema mismatch")
    directory = _namespace(root, SUBJECT_DIRECTORY, create=True)
    return _publish(
        directory, f"{record['semantic_subject_id']}.json", record
    )


def _delivery_path(root, subject_id, occurrence_seq, *, create=False):
    """Addressed by (subject, sequence), which is what makes it findable.

    Keying on the occurrence id alone was the bug: after a crash the next
    witness may assert the *opposite* transition, which hashes to a different
    occurrence id for the same sequence number -- so the orphan was invisible
    and a second occurrence 1 could be opened for the same subject.  One file
    per (subject, sequence) makes that pair unique by construction and makes
    recovery a single bounded read rather than a scan.
    """

    parent = _namespace(root, DELIVERY_DIRECTORY, create=create) / subject_id
    if create:
        parent = _secure_directory(parent)
    return parent / f"{int(occurrence_seq)}.json"


def read_delivery(root, subject_id, occurrence_seq):
    record = _read_json(
        _delivery_path(root, subject_id, occurrence_seq), label="delivery record"
    )
    if record is None:
        return None
    if set(record) != set(DELIVERY_FIELDS):
        raise ReconcileDeliveryError("delivery record schema mismatch")
    if record["delivery_schema_version"] != DELIVERY_SCHEMA_VERSION:
        raise ReconcileDeliveryError("delivery record version mismatch")
    if record["semantic_subject_id"] != subject_id:
        raise ReconcileDeliveryError("delivery record subject mismatch")
    if record["occurrence_seq"] != occurrence_seq:
        raise ReconcileDeliveryError("delivery record sequence mismatch")
    if record["status"] not in DELIVERY_STATUSES:
        raise ReconcileDeliveryError("delivery record status is unsupported")
    expected = _reconcile.occurrence_id(
        subject_id, occurrence_seq, record["transition_signature"]
    )
    if record["occurrence_id"] != expected:
        raise ReconcileDeliveryError("delivery record identity is not derivable")
    return record


def write_delivery(root, record):
    """Publish one delivery record, refusing to move its status backwards."""

    if set(record) != set(DELIVERY_FIELDS):
        raise ReconcileDeliveryError("delivery record schema mismatch")
    if record["status"] not in DELIVERY_STATUSES:
        raise ReconcileDeliveryError("delivery record status is unsupported")
    subject_id = record["semantic_subject_id"]
    sequence = record["occurrence_seq"]
    existing = read_delivery(root, subject_id, sequence)
    if existing is not None:
        allowed = STATUS_SUCCESSORS[existing["status"]]
        if record["status"] not in allowed:
            raise ReconcileDeliveryError("delivery status cannot move backwards")
        if existing["occurrence_id"] != record["occurrence_id"]:
            raise ReconcileDeliveryError(
                "one subject sequence cannot hold two occurrences"
            )
    path = _delivery_path(root, subject_id, sequence, create=True)
    return _publish(path.parent, path.name, record)


def delivery_record(item, state, *, status):
    """One occurrence, as the user will eventually read it.

    Display text comes from whichever witness opened the occurrence and is
    never revisited: a later witness with a prettier program name is still the
    same happening, and rewriting the record would change nothing except the
    chance of sending it twice.
    """

    return {
        "asset_type": item["asset_type"],
        "canonical_asset_value": item["canonical_asset_value"],
        "canonical_program_key": item["canonical_program_key"],
        "delivery_schema_version": DELIVERY_SCHEMA_VERSION,
        "fact_type": item["fact_type"],
        # Carried so the provenance of the witness that opened the occurrence
        # survives a crash between the delivery write and the subject write.
        "first_account_alias": item["account_alias"],
        "first_source": item["source"],
        "first_source_event_id": item["source_event_id"],
        "new_scope_status": item["new_scope_status"],
        "occurrence_id": state["occurrence_id"],
        "occurrence_seq": state["occurrence_seq"],
        "old_scope_status": item["old_scope_status"],
        "program_name": item["program_name"],
        "program_slug": item["program_slug"],
        "program_url": item["program_url"],
        "provider": _reconcile.PROVIDER,
        "semantic_subject_id": state["semantic_subject_id"],
        "status": status,
        "transition_signature": state["transition_signature"],
    }


# ------------------------------------------------------------------ recovery


def reconstruct_subject(state, record):
    """Rebuild the subject state that a crash prevented from being written.

    Everything needed is already in the delivery record, which is why it is
    written first: the transition, its sequence, its identity, and the source
    and account of whoever opened it.  Nothing is invented and no sequence is
    incremented here -- the number comes from the record -- so running this
    twice produces the same state as running it once.
    """

    if record["semantic_subject_id"] != state["semantic_subject_id"]:
        raise ReconcileDeliveryError("orphan occurrence is of another subject")
    if record["occurrence_seq"] != state["occurrence_seq"] + 1:
        raise ReconcileDeliveryError("orphan occurrence is out of sequence")
    if record["fact_type"] not in ELIGIBLE_FACT_TYPES:
        raise ReconcileDeliveryError("orphan occurrence is not a presence change")
    accounts = set(state["witnessed_accounts"])
    if record["first_account_alias"] is not None:
        accounts.add(record["first_account_alias"])
    return {
        "occurrence_id": record["occurrence_id"],
        "occurrence_seq": record["occurrence_seq"],
        "semantic_subject_id": state["semantic_subject_id"],
        "state": _reconcile.target_state(record["fact_type"]),
        "subject_state_schema_version": _reconcile.SUBJECT_STATE_SCHEMA_VERSION,
        "transition_signature": record["transition_signature"],
        "witnessed_accounts": sorted(accounts),
        "witnessed_sources": sorted(
            set(state["witnessed_sources"]) | {record["first_source"]}
        ),
    }


def recover_subject(root, subject_id, state):
    """Catch a subject up with occurrences that outlived their subject write.

    One bounded read per recovered occurrence, addressed by the sequence that
    must come next -- never a scan of history.  This runs *before* the incoming
    witness is admitted, so a witness asserting the opposite transition is
    judged against the state the orphan already established rather than against
    a stale one.  That is the difference between occurrences numbered 1 and 2,
    and two occurrences both numbered 1.
    """

    while True:
        record = read_delivery(root, subject_id, state["occurrence_seq"] + 1)
        if record is None:
            return state
        state = reconstruct_subject(state, record)


# ------------------------------------------------------------------ submit


def submit(root, item, *, deliverable=True):
    """Admit one witness.  Local, atomic, and it never touches the network.

    Returns the decision so a caller can log it; the message itself is sent
    later by the drain worker, which is the only reason a Telegram outage
    cannot reach the process that collected the observation.
    """

    if set(item) != set(WITNESS_FIELDS):
        raise ReconcileDeliveryError("witness schema mismatch")
    if not eligible(item):
        # Asymmetric by nature: reconciling it could only suppress the single
        # stream able to report it.
        return {
            "delivery_created": False,
            "occurrence_id": None,
            "outcome": OUTCOME_BYPASSED,
            "recovered_orphan": False,
        }

    fact = as_fact(item)
    subject_id = _reconcile.semantic_subject_id(fact)
    with subject_lock(root, subject_id):
        durable = read_subject(root, subject_id)
        # Recovery first: an occurrence whose delivery survived but whose
        # subject write did not is already part of this subject's history.
        state = recover_subject(root, subject_id, durable)
        recovered = state["occurrence_seq"] != durable["occurrence_seq"]
        updated, decision = _reconcile.admit(state, fact)
        created = False
        if decision["outcome"] == _reconcile.OUTCOME_OPENED and deliverable:
            # Recovery has already consumed any occurrence at this sequence, so
            # this write is the first.  write_delivery still refuses to put a
            # second occurrence on one sequence, which is the invariant this
            # whole ordering exists to protect.
            write_delivery(
                root, delivery_record(item, updated, status=STATUS_PENDING)
            )
            created = True
        write_subject(root, updated)
    return {
        "delivery_created": created,
        "occurrence_id": decision["occurrence_id"],
        "outcome": {
            _reconcile.OUTCOME_OPENED: OUTCOME_DELIVERABLE,
            _reconcile.OUTCOME_WITNESSED: OUTCOME_WITNESSED,
            _reconcile.OUTCOME_REPEATED: OUTCOME_REPEATED,
            _reconcile.OUTCOME_NOT_SYMMETRIC: OUTCOME_BYPASSED,
        }[decision["outcome"]],
        "recovered_orphan": recovered,
    }


def pending_deliveries(root):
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


def rollback_ready(root):
    """Whether the shared worker may be switched off without stranding anything.

    This is the one thing a rollback cannot get wrong.  Once a witness has been
    durably submitted, the source that produced it has moved on: the auth
    baseline advanced past the transition and the public accepted generation
    will not produce that delta again.  Nothing outside this state can rebuild
    an owed occurrence, so disabling the only component able to send it turns a
    real scope change into silence.

    BASELINED and SENT are finished business and never block: the first was
    deliberately never owed, and the second has already been read.
    """

    outstanding = pending_deliveries(root)
    return {
        "pending": len(outstanding),
        "ready": not outstanding,
        "stranded_if_disabled": [
            record["occurrence_id"] for record in outstanding
        ],
    }


def mark_sent(root, record):
    """Written only after Telegram acknowledged.  Never before."""

    return write_delivery(root, dict(record, status=STATUS_SENT))


def drain(root, send):
    """The worker half: send what is owed, mark what was acknowledged.

    ``send`` is injected rather than imported so this module has no transport
    of its own and no path to a credential.  A failed send leaves the record
    PENDING and the next drain retries it -- no provider change is required to
    trigger that retry, which is the property a crash between PENDING and the
    request depends on.
    """

    summary = {"failed": 0, "pending": 0, "sent": 0}
    failures = []
    # Only PENDING: a SENT record has been read and a BASELINED one was
    # deliberately never owed.
    for record in pending_deliveries(root):
        try:
            send(record)
        except Exception as exc:
            summary["failed"] += 1
            summary["pending"] += 1
            failures.append(
                {
                    "occurrence_id": record["occurrence_id"],
                    "reason": type(exc).__name__,
                }
            )
            continue
        # The gap between the line above and the line below is the whole of the
        # at-least-once window: an acknowledged send followed by a crash costs
        # exactly one duplicate on the next drain.
        mark_sent(root, record)
        summary["sent"] += 1
    return summary, failures


# --------------------------------------------------------------- bootstrap


def bootstrap(root, witnesses, *, delivered=None):
    """Initialize shared state from history without telling anybody anything.

    An occurrence is recorded SENT only when the source stream's own delivery
    ledger proves a message went out for it; ``delivered`` is that proof and is
    injected, so this module hardcodes no ledger path and can make no claim of
    its own.  Everything else becomes BASELINED: it happened before the cutover
    and is absorbed into the starting state, which is not the same thing as the
    user having read it.  With no evidence supplied nothing is called SENT --
    the honest default is to claim less, not more.

    Nothing is sent, and the source ledgers are never rewritten.

    Cutover precondition, for whoever runs this against production: the two
    source-specific ledgers must hold no unresolved PENDING deliveries, or
    those must be dealt with first.  Baselining a fact while the old sender
    still owes its message would suppress a delivery nobody ever made.
    """

    summary = {
        "baselined_without_delivery": 0,
        "occurrences": 0,
        "pending": 0,
        "proven_sent": 0,
        "sends": 0,
        "subjects": 0,
        "witnesses": 0,
        "witnessed_both": 0,
    }
    for item in witnesses:
        summary["witnesses"] += 1
        if not eligible(item):
            continue
        fact = as_fact(item)
        subject_id = _reconcile.semantic_subject_id(fact)
        with subject_lock(root, subject_id):
            state = recover_subject(root, subject_id, read_subject(root, subject_id))
            updated, decision = _reconcile.admit(state, fact)
            if decision["outcome"] == _reconcile.OUTCOME_OPENED:
                proven = bool(delivered(item)) if delivered is not None else False
                status = STATUS_SENT if proven else STATUS_BASELINED
                record = delivery_record(item, updated, status=status)
                if read_delivery(
                    root, subject_id, updated["occurrence_seq"]
                ) is None:
                    write_delivery(root, record)
                    summary["occurrences"] += 1
                    summary["proven_sent" if proven else
                            "baselined_without_delivery"] += 1
            write_subject(root, updated)
    directory = _namespace(root, SUBJECT_DIRECTORY, create=False)
    if directory.is_dir():
        for path in sorted(directory.glob("*.json")):
            record = _read_json(path, label="subject state")
            if record is None:
                continue
            summary["subjects"] += 1
            if len(record["witnessed_sources"]) > 1:
                summary["witnessed_both"] += 1
    summary["pending"] = len(pending_deliveries(root))
    return summary


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ReconcileDeliveryError("delivery gate arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--state-root", required=True, type=Path)
    return parser


def main(argv=None):
    """Report what is owed.  Sends nothing: the transport is injected."""

    try:
        args = build_parser().parse_args(argv)
        outstanding = pending_deliveries(args.state_root)
    except (ReconcileDeliveryError, OSError) as exc:
        print(
            f"RECONCILE_DELIVERY: FAILED ({type(exc).__name__})", file=sys.stderr
        )
        return 3
    print(json.dumps({"pending": len(outstanding)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
