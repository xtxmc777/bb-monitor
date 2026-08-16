#!/usr/bin/env python3

"""One production cycle: observe, accept, diff, notify (slice 2A-2b.7o).

A cycle is one pass of the whole pipeline and nothing more.  It observes the
active sources, promotes exactly the receipts that pass, compares the accepted
state against where it started, turns the difference into events, and sends the
ones that have not been sent.  Every stage is the existing module; this file
orchestrates, it does not reimplement.

Sources are independent.  A provider that fails its fetch, its normalizer, or
its contract simply does not move: its accepted root stays exactly where it
was, and the other four still advance.  A failure is never a removal, and a
source-wide hold publishes nothing at all.

Only the receipts of *this* cycle's run may be promoted.  "The latest receipt"
is not good enough -- a historical receipt from an earlier run must never be
promotable by an unattended scheduler, so the run id is matched exactly.

Delivery is at-least-once by deliberate choice.  Telegram offers no idempotency
key, so between "Telegram accepted the message" and "the ledger says SENT"
there is a crash window in which a duplicate alert is possible on the next
cycle.  Losing an alert is worse than seeing one twice, so the ledger is
written PENDING *before* the request and flipped to SENT only after Telegram
acknowledges.  Nothing here tries to invent exactly-once on top of an API that
cannot provide it.

An empty delta is the normal case, not a failure: no event, no ledger entry, no
request, and the cycle still succeeds.
"""

import argparse
import contextlib
import fcntl
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time


REPOSITORY_ROOT = Path(__file__).resolve().parent

CYCLE_SCHEMA_VERSION = 1
DELIVERY_SCHEMA_VERSION = 1
DELIVERY_NAMESPACE = "v1"
CYCLE_LOCK_NAME = "cycle.lock"

STATUS_PENDING = "PENDING"
STATUS_SENT = "SENT"

CYCLE_STATUS_COMPLETED = "COMPLETED"
CYCLE_STATUS_BUSY = "BUSY"
CYCLE_STATUS_OBSERVATION_FAILED = "OBSERVATION_FAILED"

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_DELIVERY_BYTES = 8 * 1024
RUN_ID_FORMAT = "%Y-%m-%dT%H-%M-%SZ"

DELIVERY_FIELDS = (
    "delivery_schema_version",
    "event_id",
    "event_type",
    "from_accepted_root_id",
    "message_sha256",
    "provider_program_key",
    "source_key",
    "status",
    "to_accepted_root_id",
)


class ProviderCycleError(ValueError):
    """One closed failure type for the orchestrator itself."""


def _load(name, private_name):
    path = REPOSITORY_ROOT / name
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ProviderCycleError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ProviderCycleError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ProviderCycleError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    # Registered before execution: a frozen dataclass resolves its own module
    # through sys.modules while the class body is being processed.
    sys.modules[private_name] = module
    spec.loader.exec_module(module)
    return module


_shadow = _load("provider_shadow.py", "provider_shadow_cycle_shadow")
_accept = _load("provider_observation_accept.py", "provider_shadow_cycle_accept")
_delta = _load("provider_observation_delta.py", "provider_shadow_cycle_delta")
_event = _load("provider_observation_event.py", "provider_shadow_cycle_event")
_telegram = _load(
    "provider_observation_telegram.py", "provider_shadow_cycle_telegram"
)
_store = _accept._store

# Loaded only when reconciliation is switched on, so a cycle without it behaves
# exactly as it did before this file learned the word.
_RECONCILE_GATE = None


def reconcile_gate():
    global _RECONCILE_GATE
    if _RECONCILE_GATE is None:
        _RECONCILE_GATE = _load(
            "provider_bugcrowd_reconcile_delivery.py",
            "provider_shadow_cycle_reconcile",
        )
    return _RECONCILE_GATE


def reconciliation_covers(event, witnesses):
    """Whether the shared gate can carry everything this event tells a human.

    Extracting one asset witness is not a licence to swallow the message.  The
    event is only fully represented when every asset it names became a witness
    *and* the event named every asset it counted -- a truncated list still has
    "and N more" to say, and the reconciled message would quietly drop it.
    Anything else keeps the source-specific path, which is the whole safety net.
    """

    if event.get("event_type") != _event.EVENT_SCOPE_CHANGED:
        return False
    added, removed = event["assets_added"], event["assets_removed"]
    if len(added) != event["assets_added_count"]:
        return False
    if len(removed) != event["assets_removed_count"]:
        return False
    total = event["assets_added_count"] + event["assets_removed_count"]
    if total == 0 or len(witnesses) != total:
        return False
    return True


def hand_off_to_reconciliation(event, *, reconcile_root):
    """Try to give one event to the shared gate.  Never raises, never sends.

    Returning False means "this event is still yours to deliver", and that is
    the answer for every doubt: a partially submitted event falls back to the
    source-specific sender and may produce a duplicate, which is the trade this
    project has already chosen over a change nobody hears about.
    """

    if reconcile_root is None:
        return False
    try:
        gate = reconcile_gate()
        witnesses = gate.witnesses_from_public_event(
            event, source_event_id=event.get("provider_program_key")
        )
        if not reconciliation_covers(event, witnesses):
            return False
        for item in witnesses:
            gate.submit(reconcile_root, item)
    except Exception:
        # The accepted generation has already advanced and will not produce
        # this delta again, so a reconciliation problem must never be the end
        # of the story: fall back and let the old path deliver.
        return False
    return True


# ---------------------------------------------------------------- cycle lock


@contextlib.contextmanager
def cycle_lock(delivery_root):
    """Refuse to run twice at once.  A busy cycle does nothing at all."""

    root = _secure_directory(Path(delivery_root))
    namespace = _secure_directory(root / DELIVERY_NAMESPACE)
    path = namespace / CYCLE_LOCK_NAME
    handle = os.open(path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, FILE_MODE)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)
    finally:
        os.close(handle)


def _secure_directory(path):
    path = Path(path)
    if path.is_symlink():
        raise ProviderCycleError("delivery path traverses a symlink")
    if not path.is_absolute():
        raise ProviderCycleError("delivery root must be absolute")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.stat()
    if not stat.S_ISDIR(status.st_mode):
        raise ProviderCycleError("delivery path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


# ------------------------------------------------------------- delivery ledger


def event_identity(event, *, from_root, to_root):
    """Deterministic identity of one accepted transition.  No wall clock."""

    return {
        "assets_added": sorted(
            asset["record_id"] for asset in event["assets_added"]
        ),
        "assets_removed": sorted(
            asset["record_id"] for asset in event["assets_removed"]
        ),
        "event_schema_version": event["event_schema_version"],
        "event_type": event["event_type"],
        "from_accepted_root_id": from_root,
        "provider_program_key": event["provider_program_key"],
        "source_key": event["source_key"],
        "to_accepted_root_id": to_root,
    }


def event_id_for(event, *, from_root, to_root):
    identity = event_identity(event, from_root=from_root, to_root=to_root)
    return hashlib.sha256(_store._canonical_bytes(identity)).hexdigest()


def _delivery_path(delivery_root, event_id):
    return Path(delivery_root) / DELIVERY_NAMESPACE / f"{event_id}.json"


def read_delivery(delivery_root, event_id):
    """Return one ledger record, or None.  A malformed record is never ignored."""

    path = _delivery_path(delivery_root, event_id)
    try:
        if path.is_symlink():
            raise ProviderCycleError("delivery record is a symlink")
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ProviderCycleError("delivery record is unreadable") from exc
    if len(payload) > MAX_DELIVERY_BYTES:
        raise ProviderCycleError("delivery record exceeds its bound")
    try:
        record = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ProviderCycleError("delivery record is not strict JSON") from exc
    if not isinstance(record, dict) or set(record) != set(DELIVERY_FIELDS):
        raise ProviderCycleError("delivery record schema mismatch")
    if record["delivery_schema_version"] != DELIVERY_SCHEMA_VERSION:
        raise ProviderCycleError("delivery record version mismatch")
    if record["status"] not in (STATUS_PENDING, STATUS_SENT):
        raise ProviderCycleError("delivery record status is unsupported")
    if record["event_id"] != event_id:
        raise ProviderCycleError("delivery record identity mismatch")
    return record


def write_delivery(delivery_root, record):
    """Publish one ledger record atomically.  No token, no chat, no payload."""

    namespace = _secure_directory(Path(delivery_root) / DELIVERY_NAMESPACE)
    path = namespace / f"{record['event_id']}.json"
    payload = _store._canonical_bytes(record)
    if len(payload) > MAX_DELIVERY_BYTES:
        raise ProviderCycleError("delivery record exceeds its bound")
    temporary = namespace / f".{record['event_id']}.tmp.{os.getpid()}"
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


def delivery_record(event, *, event_id, from_root, to_root, message, status):
    return {
        "delivery_schema_version": DELIVERY_SCHEMA_VERSION,
        "event_id": event_id,
        "event_type": event["event_type"],
        "from_accepted_root_id": from_root,
        "message_sha256": hashlib.sha256(message.encode("utf-8")).hexdigest(),
        "provider_program_key": event["provider_program_key"],
        "source_key": event["source_key"],
        "status": status,
        "to_accepted_root_id": to_root,
    }


def deliver_events(
    events, *, delivery_root, env_file, from_root, to_root, transport=None,
    reconcile_root=None,
):
    """Send every event that is not already SENT.  One request per event."""

    summary = {
        "already_sent": 0, "failed": 0, "pending": 0, "reconciled": 0, "sent": 0
    }
    failures = []
    for item in events:
        if hand_off_to_reconciliation(item, reconcile_root=reconcile_root):
            summary["reconciled"] += 1
            continue
        event_id = event_id_for(item, from_root=from_root, to_root=to_root)
        existing = read_delivery(delivery_root, event_id)
        if existing is not None and existing["status"] == STATUS_SENT:
            summary["already_sent"] += 1
            continue

        message = _event.format_telegram_message(item)
        # PENDING is durable before the request, so a crash after Telegram
        # accepted it is recoverable as a duplicate rather than a lost alert.
        write_delivery(
            delivery_root,
            delivery_record(
                item,
                event_id=event_id,
                from_root=from_root,
                to_root=to_root,
                message=message,
                status=STATUS_PENDING,
            ),
        )
        summary["pending"] += 1
        try:
            _telegram.send_message(
                message, env_file=env_file, transport=transport
            )
        except _telegram.ObservationTelegramError as exc:
            summary["failed"] += 1
            failures.append({"event_id": event_id, "reason": str(exc)})
            continue
        write_delivery(
            delivery_root,
            delivery_record(
                item,
                event_id=event_id,
                from_root=from_root,
                to_root=to_root,
                message=message,
                status=STATUS_SENT,
            ),
        )
        summary["pending"] -= 1
        summary["sent"] += 1
    return summary, failures


# ------------------------------------------------------------------- the cycle


def pending_records(delivery_root):
    """Every ledger record still marked PENDING, in a stable order."""

    namespace = Path(delivery_root) / DELIVERY_NAMESPACE
    if not namespace.is_dir():
        return []
    records = []
    for path in sorted(namespace.glob("*.json")):
        record = read_delivery(delivery_root, path.stem)
        if record is not None and record["status"] == STATUS_PENDING:
            records.append(record)
    return records


def retry_pending(store, *, delivery_root, env_file, transport=None):
    """Resend what an earlier cycle left PENDING.

    The message is rebuilt rather than stored: both accepted roots are
    immutable and named in the record, so the transition -- and therefore the
    event and its exact text -- is reproducible from the store alone. That is
    why the ledger never has to keep the message body.
    """

    summary = {
        "already_sent": 0, "failed": 0, "pending": 0, "reconciled": 0, "sent": 0
    }
    failures = []
    outstanding = pending_records(delivery_root)
    if not outstanding:
        return summary, failures
    roots = {
        item["accepted_root_id"]: item
        for item in _accept.read_accepted_roots(store)
    }
    for record in outstanding:
        previous = roots.get(record["from_accepted_root_id"])
        current = roots.get(record["to_accepted_root_id"])
        if previous is None or current is None:
            summary["failed"] += 1
            failures.append(
                {"event_id": record["event_id"], "reason": "accepted root is gone"}
            )
            continue
        document = _delta.delta_between_roots(store, previous, current)
        rebuilt = None
        for item in _event.build_events(document):
            candidate = event_id_for(
                item,
                from_root=record["from_accepted_root_id"],
                to_root=record["to_accepted_root_id"],
            )
            if candidate == record["event_id"]:
                rebuilt = item
                break
        if rebuilt is None:
            summary["failed"] += 1
            failures.append(
                {"event_id": record["event_id"], "reason": "event is not reproducible"}
            )
            continue
        one, problems = deliver_events(
            [rebuilt],
            delivery_root=delivery_root,
            env_file=env_file,
            from_root=record["from_accepted_root_id"],
            to_root=record["to_accepted_root_id"],
            transport=transport,
        )
        for key in summary:
            summary[key] += one[key]
        failures.extend(problems)
    return summary, failures


def _accepted_roots_by_source(store):
    roots = _accept.read_accepted_roots(store)
    current = {}
    for root in roots:
        source_key = root["source_key"]
        latest = _accept.current_accepted_root(roots, source_key)
        current[source_key] = latest
    return current


def new_run_id(clock=None):
    moment = time.gmtime(clock() if clock is not None else time.time())
    return time.strftime(RUN_ID_FORMAT, moment)


def run_cycle(
    *,
    store_root,
    evidence_root,
    delivery_root,
    env_file,
    run_id=None,
    shadow_runner=None,
    transport=None,
    clock=None,
    reconcile_root=None,
):
    """Run exactly one cycle and return a bounded summary."""

    with cycle_lock(delivery_root) as acquired:
        if not acquired:
            # Another cycle holds the lock: no fetch, no acceptance, no send.
            return {
                "cycle_schema_version": CYCLE_SCHEMA_VERSION,
                "status": CYCLE_STATUS_BUSY,
            }
        return _run_locked(
            store_root=store_root,
            evidence_root=evidence_root,
            delivery_root=delivery_root,
            env_file=env_file,
            run_id=run_id,
            shadow_runner=shadow_runner,
            transport=transport,
            clock=clock,
            reconcile_root=reconcile_root,
        )


def _run_locked(
    *,
    store_root,
    evidence_root,
    delivery_root,
    env_file,
    run_id,
    shadow_runner,
    transport,
    clock,
    reconcile_root=None,
):
    store = _store.FilesystemObservationStore(store_root)
    before = _accepted_roots_by_source(store)
    run_id = run_id or new_run_id(clock)

    if _receipts_of_run(store_root, run_id):
        # Two cycles inside one second would share a run id, and the second
        # would then promote the first one's receipts. Refuse instead: the
        # exact-run guard must never be satisfied by somebody else's run.
        raise ProviderCycleError("run id already has stored receipts")

    runner = shadow_runner if shadow_runner is not None else _default_shadow_runner
    observation_exit = runner(
        store_root=store_root, evidence_root=evidence_root, run_id=run_id
    )

    receipts = _receipts_of_run(store_root, run_id)
    if not receipts:
        # Nothing observed: nothing to accept, nothing to compare, nothing to say.
        return {
            "cycle_schema_version": CYCLE_SCHEMA_VERSION,
            "delivery": {"already_sent": 0, "failed": 0, "pending": 0, "sent": 0},
            "event_count": 0,
            "observation_exit_code": observation_exit,
            "receipt_count": 0,
            "run_id": run_id,
            "sources": [],
            "status": CYCLE_STATUS_OBSERVATION_FAILED,
        }

    acceptance = []
    for receipt in receipts:
        entry = {
            "partition": receipt["source"]["partition"],
            "source_key": receipt["source_key"],
        }
        try:
            acknowledgement = _accept.accept_receipt(
                store_root,
                source_identity=receipt["source"],
                receipt_id=receipt["receipt_id"],
            )
            entry["status"] = acknowledgement["status"]
            entry["generation"] = acknowledgement["generation"]
        except _accept.ObservationAcceptError as exc:
            # One source refusing acceptance never moves any other source.
            entry["status"] = "REFUSED"
            entry["reason"] = str(exc)
        acceptance.append(entry)

    after = _accepted_roots_by_source(store)

    events = []
    sources = []
    for entry in sorted(acceptance, key=lambda item: item["partition"]):
        source_key = entry["source_key"]
        previous = before.get(source_key)
        current = after.get(source_key)
        row = dict(entry)
        if current is None:
            row["delta"] = "NO_ACCEPTED_STATE"
            sources.append(row)
            continue
        if previous is None:
            # First acceptance of this source: there is no earlier state to
            # diff against, so it is a baseline rather than a change.
            row["delta"] = "BASELINE"
            sources.append(row)
            continue
        document = _delta.delta_between_roots(store, previous, current)
        produced = _event.build_events(document)
        row["delta"] = {
            "from_generation": document["from_generation"],
            "program_added_count": document["program_added_count"],
            "program_changed_count": document["program_changed_count"],
            "program_removed_count": document["program_removed_count"],
            "to_generation": document["to_generation"],
        }
        row["event_count"] = len(produced)
        sources.append(row)
        for item in produced:
            events.append(
                (
                    item,
                    previous["accepted_root_id"],
                    current["accepted_root_id"],
                )
            )

    # Anything an earlier cycle left PENDING gets its chance before new work.
    delivery, failures = retry_pending(
        store, delivery_root=delivery_root, env_file=env_file, transport=transport
    )
    delivery.setdefault("reconciled", 0)
    for item, from_root, to_root in events:
        summary, problems = deliver_events(
            [item],
            delivery_root=delivery_root,
            env_file=env_file,
            from_root=from_root,
            to_root=to_root,
            transport=transport,
            reconcile_root=reconcile_root,
        )
        for key in delivery:
            delivery[key] += summary[key]
        failures.extend(problems)

    return {
        "cycle_schema_version": CYCLE_SCHEMA_VERSION,
        "delivery": delivery,
        "delivery_failures": failures,
        "event_count": len(events),
        "observation_exit_code": observation_exit,
        "receipt_count": len(receipts),
        "run_id": run_id,
        "sources": sources,
        "status": CYCLE_STATUS_COMPLETED,
    }


def _default_shadow_runner(*, store_root, evidence_root, run_id):
    return _shadow.main(
        [
            "--evidence-root",
            str(evidence_root),
            "--run-id",
            run_id,
            "--observation-store-root",
            str(store_root),
        ]
    )


def _receipts_of_run(store_root, run_id):
    """Exactly this run's receipts.  "Latest" is never good enough."""

    receipts = []
    pattern = Path(store_root) / "v1" / "sources"
    if not pattern.is_dir():
        return receipts
    for path in sorted(pattern.glob("*/receipts/*.json")):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError) as exc:
            raise ProviderCycleError("stored receipt is unreadable") from exc
        if document.get("run_id") == run_id:
            receipts.append(document)
    return receipts


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ProviderCycleError("cycle arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--store-root", required=True, type=Path)
    parser.add_argument("--evidence-root", required=True, type=Path)
    parser.add_argument("--delivery-root", required=True, type=Path)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("--reconcile-root", type=Path)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        summary = run_cycle(
            store_root=args.store_root,
            evidence_root=args.evidence_root,
            delivery_root=args.delivery_root,
            env_file=args.env_file,
            reconcile_root=args.reconcile_root,
        )
    except (
        ProviderCycleError,
        _accept.ObservationAcceptError,
        _delta.ObservationDeltaError,
        _event.ObservationEventError,
        _store.ObservationStoreError,
        OSError,
    ) as exc:
        print(f"PROVIDER_CYCLE: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(json.dumps(summary, sort_keys=True))
    if summary["status"] == CYCLE_STATUS_BUSY:
        return 0
    if summary["status"] != CYCLE_STATUS_COMPLETED:
        return 1
    return 1 if summary.get("delivery_failures") else 0


if __name__ == "__main__":
    raise SystemExit(main())
