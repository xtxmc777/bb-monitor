#!/usr/bin/env python3

"""Account-visible Bugcrowd scope change alerts (slice 2A-2c.1).

The public mirror that four provider families depend on has stopped publishing,
so the one Bugcrowd view that is still first-party and still moving is the
authenticated one.  This bridge turns the observations the AUTH rotation
already collects into the alerts a hunter can act on.  It fetches nothing: two
successful observations of the same program source are content-addressed and
immutable, so the whole comparison is a read of what is already on disk.

What this is not is just as important.  It says nothing about visibility.  An
alert here means exactly one thing -- something changed in a program this
account can see -- and never "private", "invite-only" or "public-only", because
the reconciliation that would justify those words does not exist yet.

It also cannot announce that a program went away.  Per-program collection can
prove that a program's scope changed; it cannot prove that a program stopped
being account-visible, because a program that simply was not collected this
cycle looks identical to one that vanished.  Program presence is a sweep-level
question and is deliberately absent from this slice.

Failure is never a removal.  A failed collection writes no receipt at all, so
the newest receipt for a source is always its newest *successful* observation
-- the intentional in/out scope conflicts that permanently fail five programs
hold their baseline instead of erasing it, with no special case anywhere in
this file.

Delivery follows the semantics the public cycle already chose: the ledger is
written PENDING before the request and flipped to SENT only after Telegram
acknowledges, and the baseline advances only once every event for a transition
is delivered.  A crash costs a duplicate alert, never a lost one.  The ledger is
its own namespace and every event identity carries its source provenance, so an
auth event can never collide with -- or be mistaken for -- a public one.
"""

import argparse
import contextlib
import datetime
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
TELEGRAM_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_telegram.py"

ALERT_SCHEMA_VERSION = 1
BASELINE_SCHEMA_VERSION = 1
DELIVERY_SCHEMA_VERSION = 1

PROVIDER = "bugcrowd"
# Source provenance travels inside every identity: cross-source dedupe against
# the public monitor is a reconciliation problem, and until it is solved the
# honest thing is to keep the two streams distinguishable rather than to guess.
SOURCE_STREAM = "bugcrowd-auth"
VISIBILITY = "account-visible"
OBJECT_KIND = "normalized_source_snapshot_v1"
RECORD_SCOPE = "scope"

SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"

EVENT_SCOPE_ADDED = "AUTH_SCOPE_ADDED"
EVENT_SCOPE_REMOVED = "AUTH_SCOPE_REMOVED"
EVENT_SCOPE_STATUS_CHANGED = "AUTH_SCOPE_STATUS_CHANGED"
EVENT_TYPES = (
    EVENT_SCOPE_ADDED,
    EVENT_SCOPE_REMOVED,
    EVENT_SCOPE_STATUS_CHANGED,
)

HEADINGS = {
    EVENT_SCOPE_ADDED: "BUGCROWD SCOPE ADDED",
    EVENT_SCOPE_REMOVED: "BUGCROWD SCOPE REMOVED",
    EVENT_SCOPE_STATUS_CHANGED: "BUGCROWD SCOPE STATUS CHANGED",
}

STATUS_PENDING = "PENDING"
STATUS_SENT = "SENT"

BASELINE_DIRECTORY = "baselines"
DELIVERY_DIRECTORY = "deliveries"

EVENT_FIELDS = (
    "account_alias",
    "asset_canonical_value",
    "asset_record_id",
    "asset_type",
    "event_schema_version",
    "event_type",
    "from_semantic_sha256",
    "new_scope_status",
    "old_scope_status",
    "platform",
    "program_name",
    "program_slug",
    "program_url",
    "provider",
    "provider_program_key",
    "source",
    "source_id",
    "to_semantic_sha256",
)

# Display text is deliberately excluded: a program that renames itself must not
# turn one undelivered event into a second, different one.
EVENT_IDENTITY_FIELDS = (
    "account_alias",
    "asset_record_id",
    "event_schema_version",
    "event_type",
    "from_semantic_sha256",
    "new_scope_status",
    "old_scope_status",
    "provider",
    "source",
    "source_id",
    "to_semantic_sha256",
)

BASELINE_FIELDS = (
    "accepted_at",
    "account_alias",
    "baseline_schema_version",
    "object_payload_sha256",
    "provider",
    "receipt_id",
    "semantic_sha256",
    "source_id",
    "source_key",
)

DELIVERY_FIELDS = (
    "account_alias",
    "delivery_schema_version",
    "event_id",
    "event_type",
    "from_semantic_sha256",
    "message_sha256",
    "source",
    "source_id",
    "status",
    "to_semantic_sha256",
)

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_BASELINE_BYTES = 8 * 1024
MAX_DELIVERY_BYTES = 8 * 1024
MAX_RECEIPT_BYTES = 32 * 1024
MAX_OBJECT_BYTES = 64 * 1024 * 1024
MAX_ASSET_CHARS = 200
MAX_MESSAGE_CHARS = 3500

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class AuthAlertError(ValueError):
    """One closed failure type for every refusal in this bridge."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise AuthAlertError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise AuthAlertError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise AuthAlertError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    spec.loader.exec_module(module)
    return module


_TELEGRAM_MODULE = None
_RECONCILE_GATE = None
RECONCILE_MODULE_PATH = REPOSITORY_ROOT / "provider_bugcrowd_reconcile_delivery.py"

# Facts the public mirror can also express, and therefore the ones a shared
# occurrence may own.  A status change is not among them: only this stream can
# report it, so it keeps its own delivery.
RECONCILED_EVENT_TYPES = (EVENT_SCOPE_ADDED, EVENT_SCOPE_REMOVED)


def reconcile_gate():
    global _RECONCILE_GATE
    if _RECONCILE_GATE is None:
        _RECONCILE_GATE = _load_repository_module(
            RECONCILE_MODULE_PATH, "provider_auth_alert_reconcile_private"
        )
    return _RECONCILE_GATE


def telegram_sender():
    """The reviewed assets-channel sender, loaded only when something is sent.

    Scope movement belongs in TG_ASSETS and this bridge adds no credential of
    its own, so the public sender is reused verbatim.  Loading it lazily keeps
    the comparison path -- which is all the offline preview and every delta test
    exercise -- free of the public acceptance chain that sender imports.
    """

    global _TELEGRAM_MODULE
    if _TELEGRAM_MODULE is None:
        _TELEGRAM_MODULE = _load_repository_module(
            TELEGRAM_MODULE_PATH, "provider_observation_telegram_auth_alert_private"
        )
    return _TELEGRAM_MODULE


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _utc_now():
    return (
        datetime.datetime.now(tz=datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        + "Z"
    )


# --------------------------------------------------------------- store reads


def _read_bounded(path, *, maximum, label):
    if path.is_symlink():
        raise AuthAlertError(f"{label} is a symlink")
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise AuthAlertError(f"{label} is unreadable") from exc
    if len(payload) > maximum:
        raise AuthAlertError(f"{label} exceeds its bound")
    return payload


def read_receipts(store_root, source_key):
    """Every receipt for one source, oldest first.

    A failed collection publishes no receipt, so this list is exactly the
    source's successful observations and nothing else.
    """

    directory = Path(store_root) / "v1" / "sources" / source_key / "receipts"
    if not directory.is_dir():
        return []
    receipts = []
    for path in sorted(directory.glob("*.json")):
        payload = _read_bounded(path, maximum=MAX_RECEIPT_BYTES, label="receipt")
        try:
            document = json.loads(payload.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise AuthAlertError("receipt is not strict JSON") from exc
        if not isinstance(document, dict):
            raise AuthAlertError("receipt is not an object")
        receipts.append(document)
    receipts.sort(key=lambda item: item["observation_binding"]["fetched_at"])
    return receipts


def source_keys(store_root):
    directory = Path(store_root) / "v1" / "sources"
    if not directory.is_dir():
        return []
    return sorted(entry.name for entry in directory.iterdir() if entry.is_dir())


def read_snapshot(store_root, artifact_ref):
    """Load one normalized snapshot and prove it is the one the receipt names."""

    semantic = artifact_ref.get("semantic_sha256")
    payload_sha = artifact_ref.get("object_payload_sha256")
    for value in (semantic, payload_sha):
        if not isinstance(value, str) or not SHA_RE.match(value):
            raise AuthAlertError("artifact reference digest is malformed")
    if artifact_ref.get("object_kind") != OBJECT_KIND:
        raise AuthAlertError("artifact reference is of another object kind")
    path = (
        Path(store_root)
        / "v1"
        / "objects"
        / OBJECT_KIND
        / "sha256"
        / semantic[:2]
        / f"{semantic}.json"
    )
    payload = _read_bounded(path, maximum=MAX_OBJECT_BYTES, label="observation")
    if hashlib.sha256(payload).hexdigest() != payload_sha:
        raise AuthAlertError("observation payload does not match its receipt")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise AuthAlertError("observation is not strict JSON") from exc
    if not isinstance(document, dict):
        raise AuthAlertError("observation is not an object")
    if document.get("semantic_sha256") != semantic:
        raise AuthAlertError("observation identity does not match its receipt")
    return document


# ------------------------------------------------------------------- delta


def scope_records(snapshot):
    """Index the scope records of one snapshot by the toolkit's own identity.

    ``record_id`` is derived from the program, the asset type and the canonical
    value -- and deliberately not from ``scope_status`` -- which is exactly what
    lets an in/out flip be reported as one status change instead of a removal
    followed by an addition.
    """

    rows = {}
    for record in snapshot.get("records") or []:
        if not isinstance(record, dict):
            raise AuthAlertError("scope record is not an object")
        if record.get("record_kind") != RECORD_SCOPE:
            continue
        identity = record.get("record_id")
        if not isinstance(identity, str) or not identity:
            raise AuthAlertError("scope record has no identity")
        if identity in rows:
            raise AuthAlertError("snapshot repeats a scope record identity")
        status = record.get("scope_status")
        if status not in (SCOPE_IN, SCOPE_OUT):
            raise AuthAlertError("scope record status is unsupported")
        rows[identity] = record
    return rows


def _display(record, field):
    value = record.get(field)
    return value if isinstance(value, str) and value else None


def _truncate(value, limit=MAX_ASSET_CHARS):
    if not isinstance(value, str):
        return None
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _program_of(snapshot):
    programs = snapshot.get("programs") or []
    return programs[0] if programs and isinstance(programs[0], dict) else {}


def _event_for(record, program, *, event_type, account_alias, source_id,
               from_digest, to_digest, old_status, new_status):
    return {
        "account_alias": account_alias,
        "asset_canonical_value": _truncate(_display(record, "canonical_value")),
        "asset_record_id": record["record_id"],
        "asset_type": _display(record, "asset_type"),
        "event_schema_version": ALERT_SCHEMA_VERSION,
        "event_type": event_type,
        "from_semantic_sha256": from_digest,
        "new_scope_status": new_status,
        "old_scope_status": old_status,
        "platform": _display(record, "platform") or _display(program, "platform"),
        "program_name": _display(record, "program_name")
        or _display(program, "program_name"),
        "program_slug": _display(record, "program_slug")
        or _display(program, "program_slug"),
        "program_url": _display(record, "program_url")
        or _display(program, "program_url"),
        "provider": PROVIDER,
        "provider_program_key": record.get("provider_program_key"),
        "source": SOURCE_STREAM,
        "source_id": source_id,
        "to_semantic_sha256": to_digest,
    }


def build_events(previous, current, *, account_alias, source_id,
                 from_digest, to_digest):
    """Compare two successful observations of one program source.

    Program presence is not answered here and cannot be: this compares the scope
    of a program that was observed twice, so nothing it returns can mean that a
    program appeared or disappeared.
    """

    if not ALIAS_RE.fullmatch(account_alias or ""):
        raise AuthAlertError("account alias is invalid")
    before = scope_records(previous)
    after = scope_records(current)
    program = _program_of(current)
    events = []

    for identity in sorted(set(after) - set(before)):
        events.append(
            _event_for(
                after[identity], program,
                event_type=EVENT_SCOPE_ADDED,
                account_alias=account_alias, source_id=source_id,
                from_digest=from_digest, to_digest=to_digest,
                old_status=None, new_status=after[identity]["scope_status"],
            )
        )
    for identity in sorted(set(before) - set(after)):
        events.append(
            _event_for(
                before[identity], _program_of(previous),
                event_type=EVENT_SCOPE_REMOVED,
                account_alias=account_alias, source_id=source_id,
                from_digest=from_digest, to_digest=to_digest,
                old_status=before[identity]["scope_status"], new_status=None,
            )
        )
    for identity in sorted(set(before) & set(after)):
        old_status = before[identity]["scope_status"]
        new_status = after[identity]["scope_status"]
        if old_status == new_status:
            continue
        events.append(
            _event_for(
                after[identity], program,
                event_type=EVENT_SCOPE_STATUS_CHANGED,
                account_alias=account_alias, source_id=source_id,
                from_digest=from_digest, to_digest=to_digest,
                old_status=old_status, new_status=new_status,
            )
        )

    return sorted(
        events, key=lambda item: (item["event_type"], item["asset_record_id"])
    )


def event_id_for(event):
    identity = {field: event[field] for field in EVENT_IDENTITY_FIELDS}
    return hashlib.sha256(_canonical_bytes(identity)).hexdigest()


# ----------------------------------------------------------------- message


def format_message(event):
    """Render one bounded, actionable alert.

    This is a monitoring message rather than a diagnostic, so it names the
    program and the asset on purpose.  It carries no authentication material of
    any kind: the account alias is an internal identity and stays out.
    """

    if not isinstance(event, dict) or event.get("event_type") not in EVENT_TYPES:
        raise AuthAlertError("event type is not supported")
    if event.get("event_schema_version") != ALERT_SCHEMA_VERSION:
        raise AuthAlertError("event schema version is not supported")

    name = event.get("program_name") or event.get("program_slug") or "unknown"
    lines = [f"[{HEADINGS[event['event_type']]}] Bugcrowd — {_truncate(name)}", ""]
    lines.append(f"Visibility: {VISIBILITY}")
    if event.get("program_name"):
        lines.append(f"Program: {_truncate(event['program_name'])}")
    if event.get("program_slug"):
        lines.append(f"Slug: {_truncate(event['program_slug'])}")

    asset = event.get("asset_canonical_value") or event["asset_record_id"][:16]
    kind = event.get("asset_type")
    lines.append(f"Asset: {asset}" + (f"  [{kind}]" if kind else ""))

    if event["event_type"] == EVENT_SCOPE_STATUS_CHANGED:
        lines.append(
            f"Status: {event['old_scope_status']} → {event['new_scope_status']}"
        )
    elif event["event_type"] == EVENT_SCOPE_ADDED:
        lines.append(f"Status: {event['new_scope_status']}")
    else:
        lines.append(f"Status was: {event['old_scope_status']}")

    if event.get("program_url"):
        lines += ["", "Program:", _truncate(event["program_url"], 300)]

    message = "\n".join(line for line in lines if line is not None)
    if len(message) > MAX_MESSAGE_CHARS:
        message = message[: MAX_MESSAGE_CHARS - 1] + "…"
    return message


# ------------------------------------------------------------------- state


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise AuthAlertError("alert state root must be absolute")
    if path.is_symlink():
        raise AuthAlertError("alert state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.stat()
    if not stat.S_ISDIR(status.st_mode):
        raise AuthAlertError("alert state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def _publish(directory, name, record, *, maximum):
    payload = _canonical_bytes(record)
    if len(payload) > maximum:
        raise AuthAlertError("alert state record exceeds its bound")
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


def _account_directory(state_root, kind, account_alias, *, create):
    if not ALIAS_RE.fullmatch(account_alias or ""):
        raise AuthAlertError("account alias is invalid")
    path = Path(state_root) / kind / SOURCE_STREAM / account_alias
    if create:
        return _secure_directory(path)
    return path


def read_baseline(state_root, account_alias, source_key):
    """Return one baseline record, or None.  Malformed is refused, not ignored."""

    directory = _account_directory(
        state_root, BASELINE_DIRECTORY, account_alias, create=False
    )
    path = directory / f"{source_key}.json"
    if not path.exists():
        return None
    payload = _read_bounded(path, maximum=MAX_BASELINE_BYTES, label="baseline")
    try:
        record = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise AuthAlertError("baseline record is not strict JSON") from exc
    if not isinstance(record, dict) or set(record) != set(BASELINE_FIELDS):
        raise AuthAlertError("baseline record schema mismatch")
    if record["baseline_schema_version"] != BASELINE_SCHEMA_VERSION:
        raise AuthAlertError("baseline record version mismatch")
    if record["source_key"] != source_key:
        raise AuthAlertError("baseline record identity mismatch")
    if record["account_alias"] != account_alias:
        raise AuthAlertError("baseline record account mismatch")
    return record


def write_baseline(state_root, record):
    if set(record) != set(BASELINE_FIELDS):
        raise AuthAlertError("baseline record schema mismatch")
    directory = _account_directory(
        state_root, BASELINE_DIRECTORY, record["account_alias"], create=True
    )
    return _publish(
        directory,
        f"{record['source_key']}.json",
        record,
        maximum=MAX_BASELINE_BYTES,
    )


def baseline_record(receipt, *, account_alias):
    return {
        "accepted_at": _utc_now(),
        "account_alias": account_alias,
        "baseline_schema_version": BASELINE_SCHEMA_VERSION,
        "object_payload_sha256": receipt["artifact_ref"]["object_payload_sha256"],
        "provider": PROVIDER,
        "receipt_id": receipt["receipt_id"],
        "semantic_sha256": receipt["artifact_ref"]["semantic_sha256"],
        "source_id": receipt["source"]["source_id"],
        "source_key": receipt["source_key"],
    }


# ---------------------------------------------------------- delivery ledger


def read_delivery(state_root, account_alias, event_id):
    directory = _account_directory(
        state_root, DELIVERY_DIRECTORY, account_alias, create=False
    )
    path = directory / f"{event_id}.json"
    if not path.exists():
        return None
    payload = _read_bounded(path, maximum=MAX_DELIVERY_BYTES, label="delivery")
    try:
        record = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise AuthAlertError("delivery record is not strict JSON") from exc
    if not isinstance(record, dict) or set(record) != set(DELIVERY_FIELDS):
        raise AuthAlertError("delivery record schema mismatch")
    if record["delivery_schema_version"] != DELIVERY_SCHEMA_VERSION:
        raise AuthAlertError("delivery record version mismatch")
    if record["event_id"] != event_id:
        raise AuthAlertError("delivery record identity mismatch")
    if record["status"] not in (STATUS_PENDING, STATUS_SENT):
        raise AuthAlertError("delivery record status is unsupported")
    if record["source"] != SOURCE_STREAM:
        raise AuthAlertError("delivery record is of another source stream")
    return record


def delivery_record(event, *, event_id, message, status):
    return {
        "account_alias": event["account_alias"],
        "delivery_schema_version": DELIVERY_SCHEMA_VERSION,
        "event_id": event_id,
        "event_type": event["event_type"],
        "from_semantic_sha256": event["from_semantic_sha256"],
        "message_sha256": hashlib.sha256(message.encode("utf-8")).hexdigest(),
        "source": SOURCE_STREAM,
        "source_id": event["source_id"],
        "status": status,
        "to_semantic_sha256": event["to_semantic_sha256"],
    }


def write_delivery(state_root, record):
    if set(record) != set(DELIVERY_FIELDS):
        raise AuthAlertError("delivery record schema mismatch")
    directory = _account_directory(
        state_root, DELIVERY_DIRECTORY, record["account_alias"], create=True
    )
    return _publish(
        directory,
        f"{record['event_id']}.json",
        record,
        maximum=MAX_DELIVERY_BYTES,
    )


def deliver_events(events, *, state_root, env_file, transport=None,
                   reconcile_root=None):
    """Send every event that is not already SENT.  One request per event."""

    summary = {"already_sent": 0, "failed": 0, "reconciled": 0, "sent": 0}
    failures = []
    for event in events:
        event_id = event_id_for(event)
        if (
            reconcile_root is not None
            and event["event_type"] in RECONCILED_EVENT_TYPES
        ):
            # Handed off, not delivered: durable PENDING in the shared state
            # owns the retry from here, which is why a successful submission is
            # enough for the baseline to move on.
            try:
                gate = reconcile_gate()
                witnesses = gate.witnesses_from_auth_event(
                    event, source_event_id=event_id
                )
                if len(witnesses) != 1:
                    raise AuthAlertError("auth event is not representable")
                gate.submit(reconcile_root, witnesses[0])
            except Exception as exc:
                # The transition stays open; this bridge is its own service, so
                # trying again later costs nothing but a delay.
                summary["failed"] += 1
                failures.append(
                    {"event_id": event_id, "reason": type(exc).__name__}
                )
                continue
            summary["reconciled"] += 1
            continue
        existing = read_delivery(state_root, event["account_alias"], event_id)
        if existing is not None and existing["status"] == STATUS_SENT:
            summary["already_sent"] += 1
            continue
        message = format_message(event)
        write_delivery(
            state_root,
            delivery_record(
                event, event_id=event_id, message=message, status=STATUS_PENDING
            ),
        )
        # Resolved here rather than above: a transition whose events are all
        # already delivered must not drag the public transport in for nothing.
        telegram = telegram_sender()
        try:
            telegram.send_message(
                message, env_file=env_file, transport=transport
            )
        except telegram.ObservationTelegramError as exc:
            summary["failed"] += 1
            failures.append({"event_id": event_id, "reason": str(exc)})
            continue
        write_delivery(
            state_root,
            delivery_record(
                event, event_id=event_id, message=message, status=STATUS_SENT
            ),
        )
        summary["sent"] += 1
    return summary, failures


# --------------------------------------------------------------- the bridge


def _latest_receipt(store_root, source_key):
    receipts = read_receipts(store_root, source_key)
    return receipts[-1] if receipts else None


def plan_source(store_root, state_root, source_key, *, account_alias):
    """Decide what one program source owes, without sending or writing."""

    receipt = _latest_receipt(store_root, source_key)
    if receipt is None:
        return {"events": [], "outcome": "NO_OBSERVATION", "receipt": None}
    baseline = read_baseline(state_root, account_alias, source_key)
    if baseline is None:
        # Historical observations are baseline material, not news: a first
        # sighting of 250 programs is not 250 things that just happened.
        return {"events": [], "outcome": "BASELINE", "receipt": receipt}
    if baseline["semantic_sha256"] == receipt["artifact_ref"]["semantic_sha256"]:
        # The baseline deliberately keeps the receipt that first carried this
        # content instead of chasing every later receipt that repeats it.  Only
        # the digests decide a delta, so a newer receipt of identical content
        # changes no future answer -- while advancing would rewrite 245 files
        # every ten minutes to record nothing.  The comparison that skips it is
        # a digest equality, so nothing is re-read either.
        return {"events": [], "outcome": "UNCHANGED", "receipt": receipt}
    previous = read_snapshot(
        store_root,
        {
            "object_kind": OBJECT_KIND,
            "object_payload_sha256": baseline["object_payload_sha256"],
            "semantic_sha256": baseline["semantic_sha256"],
        },
    )
    current = read_snapshot(store_root, receipt["artifact_ref"])
    events = build_events(
        previous,
        current,
        account_alias=account_alias,
        source_id=receipt["source"]["source_id"],
        from_digest=baseline["semantic_sha256"],
        to_digest=receipt["artifact_ref"]["semantic_sha256"],
    )
    return {"events": events, "outcome": "CHANGED", "receipt": receipt}


def run_bridge(
    *,
    store_root,
    state_root,
    account_alias,
    env_file=None,
    transport=None,
    send=True,
    reconcile_root=None,
):
    """One pass over every account-visible program source.

    The baseline advances only after every event of a transition is delivered.
    An undelivered event therefore keeps its transition open and is retried on
    the next pass, which is why losing an alert is not a reachable state.
    """

    summary = {
        "already_sent": 0,
        "alert_schema_version": ALERT_SCHEMA_VERSION,
        "reconciled": 0,
        "baseline_written": 0,
        "changed_sources": 0,
        "event_count": 0,
        "failed": 0,
        "scope_added": 0,
        "scope_removed": 0,
        "scope_status_changed": 0,
        "sent": 0,
        "source_count": 0,
        "unchanged_sources": 0,
    }
    failures = []
    for source_key in source_keys(store_root):
        plan = plan_source(
            store_root, state_root, source_key, account_alias=account_alias
        )
        if plan["receipt"] is None:
            continue
        summary["source_count"] += 1
        if plan["outcome"] == "BASELINE":
            write_baseline(
                state_root,
                baseline_record(plan["receipt"], account_alias=account_alias),
            )
            summary["baseline_written"] += 1
            continue
        if plan["outcome"] == "UNCHANGED":
            summary["unchanged_sources"] += 1
            continue

        summary["changed_sources"] += 1
        summary["event_count"] += len(plan["events"])
        for event in plan["events"]:
            if event["event_type"] == EVENT_SCOPE_ADDED:
                summary["scope_added"] += 1
            elif event["event_type"] == EVENT_SCOPE_REMOVED:
                summary["scope_removed"] += 1
            else:
                summary["scope_status_changed"] += 1

        if not send:
            continue
        delivered, problems = deliver_events(
            plan["events"],
            state_root=state_root,
            env_file=env_file,
            transport=transport,
            reconcile_root=reconcile_root,
        )
        for key in ("already_sent", "failed", "reconciled", "sent"):
            summary[key] += delivered[key]
        failures.extend(problems)
        if delivered["failed"]:
            # Transition stays open: the baseline does not move past an event
            # that was never delivered.
            continue
        write_baseline(
            state_root,
            baseline_record(plan["receipt"], account_alias=account_alias),
        )
        summary["baseline_written"] += 1

    if failures:
        summary["delivery_failures"] = failures
    return summary


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise AuthAlertError("auth alert arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--store-root", required=True, type=Path)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--account", required=True)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--no-send", action="store_true")
    parser.add_argument("--reconcile-root", type=Path)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if not args.no_send and args.env_file is None:
            raise AuthAlertError("sending requires a telegram configuration")
        summary = run_bridge(
            store_root=args.store_root,
            state_root=args.state_root,
            account_alias=args.account,
            env_file=args.env_file,
            send=not args.no_send,
            reconcile_root=args.reconcile_root,
        )
    except (AuthAlertError, OSError) as exc:
        print(f"AUTH_ALERT: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary.get("delivery_failures") else 0


if __name__ == "__main__":
    raise SystemExit(main())
