#!/usr/bin/env python3

"""One bounded measurement cycle of the Intigriti account shadow.

The collector next door knows how to read Intigriti and how to decide what to
read next.  This is the thing a timer actually runs: it holds the state, spends
the request budget, and writes down what it saw.

Phase 1 is measurement and nothing else.  It does not replace the mirror, does
not touch the public Intigriti accepted generations, does not create removals,
does not send Telegram and cannot reach any Bugcrowd state.  Its whole output
is a private state directory that answers one question over time -- do the
provider's own change signals actually catch every scope change -- because
until that is answered on evidence, promoting any of them to an alert would be
guessing with a straight face.

Two orderings matter and are not negotiable.

Local preconditions are checked before the first request.  A state root with
the wrong mode, a missing token file, a corrupt cursor: all of these are
knowable without the network and must cost zero provider requests.  A run that
discovers a local problem after spending part of somebody's rate limit has
already done the wrong thing.

The activity cursor is written last, after every artifact it depends on is
durable.  A crash anywhere earlier re-reads the same window on the next run and
costs a repeat; a cursor written first would step over activity nobody ever
looked at.  Failures never advance it at all.

Nothing here treats the first run as 218 new programmes.  A baseline is a
baseline: the catalog is recorded, no programme is 'added', no scope has
'changed', and the state says plainly that it has not been watching until now.
"""

import argparse
import json
import os
import stat
import sys
import time
from pathlib import Path

import provider_intigriti_account as api
import provider_intigriti_account_state as state


WORKER_SCHEMA_VERSION = 1

DEFAULT_TOKEN_PATH = "/etc/bb-toolkit/intigriti-researcher-pat"
DEFAULT_SCOPE_BATCH = 8
DEFAULT_ACCOUNT_ALIAS = "shadow-a"

# The module's ceiling, restated here so a command line cannot raise it.
MAX_CYCLE_REQUESTS = api.DEFAULT_REQUEST_BUDGET

# A bootstrap looks back far enough to describe the feed's current shape and no
# further.  Historical activity is measurement input, never a user change.
DEFAULT_BOOTSTRAP_LOOKBACK_SECONDS = 7 * 24 * 3600

DIR_MODE = 0o700
FILE_MODE = 0o600

MAX_CORRELATION_ROWS = 5000

RUN_OK = "ACCOUNT_SHADOW_OK"
RUN_FAILED = api.SOURCE_FAILED


class WorkerError(ValueError):
    """A local precondition failed.  No provider request has been spent."""


# ------------------------------------------------------------------- storage


def _read_json(path):
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read().decode("utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise WorkerError(f"state file is unreadable: {path.name}") from exc


def _write_json(path, document):
    """Write, then rename.  A half-written state file is not a state file."""

    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    data = json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _directory(root, name):
    path = root / name
    path.mkdir(mode=DIR_MODE, exist_ok=True)
    return path


ROTATION_CREATED = "CREATED"
ROTATION_UNCHANGED = "UNCHANGED"
ROTATION_ROTATED = "ROTATED"


def rotate_artifact(previous_path, current_path, artifact):
    """Keep exactly one revision back, so a future delta has something to
    compare against.

    The soak could observe that six scope changes happened and could not say
    what changed in any of them, because each scope was overwritten in place
    and no earlier revision survived.  One revision is enough to fix that and
    is all that is kept -- this is retention, not history.

    Two rules make it safe.  An unchanged artifact does not rotate: inventing a
    revision where the provider changed nothing would fill ``previous`` with a
    copy of ``current`` and destroy the only real comparison we had.  And the
    previous copy is written *before* the new current, so a crash between the
    two leaves ``previous == current == old`` -- a repeat, which the next cycle
    resolves -- instead of a new current beside a stale previous, which would
    silently lose the last readable baseline.
    """

    existing = _read_json(current_path)
    if existing is None:
        _write_json(current_path, artifact)
        return ROTATION_CREATED
    if existing.get("semantic_sha256") == artifact.get("semantic_sha256"):
        return ROTATION_UNCHANGED
    _write_json(previous_path, existing)
    _write_json(current_path, artifact)
    return ROTATION_ROTATED


def verify_state_root(root):
    """Everything knowable without the network, checked before the network.

    This is the same rule the shadow store settled on, for the same reason: a
    local failure that has already spent provider requests has burned somebody
    else's rate limit to discover something it could have known for free.
    """

    root = Path(root)
    if not root.is_absolute():
        raise WorkerError("state root must be absolute")
    try:
        status = root.lstat()
    except OSError as exc:
        raise WorkerError("state root is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise WorkerError("state root is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        raise WorkerError("state root mode is not 0700")
    return root


def verify_token_file(path):
    path = Path(path)
    if not path.is_absolute():
        raise WorkerError("token file must be absolute")
    try:
        status = path.lstat()
    except OSError as exc:
        raise WorkerError("token file is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise WorkerError("token file is not a regular file")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise WorkerError("token file is group or world accessible")
    return path


# --------------------------------------------------------------- measurement


def correlation_row(program_id, *, previous_scope, current_scope, signalled,
                    activity_to_version_ids, catalog_row_changed):
    """One line of the evidence table this whole phase exists to build."""

    row = state.change_signal_row(
        program_id,
        previous_scope=previous_scope,
        current_scope=current_scope,
        activity_signalled=signalled,
        catalog_row_changed=catalog_row_changed,
    )
    row["activity_to_version_ids"] = sorted(
        value for value in activity_to_version_ids if isinstance(value, str)
    )
    row["scope_version_id"] = current_scope["scope_version_id"]
    row["version_id_matches_activity"] = (
        current_scope["scope_version_id"] in row["activity_to_version_ids"]
        if row["activity_to_version_ids"] else None
    )
    return row


def append_correlation(root, rows):
    """Bounded evidence.  Old rows are dropped, never the newest ones."""

    path = root / "correlation.json"
    document = _read_json(path) or {"rows": [], "schema_version": WORKER_SCHEMA_VERSION}
    document["rows"] = (document["rows"] + rows)[-MAX_CORRELATION_ROWS:]
    document["schema_version"] = WORKER_SCHEMA_VERSION
    _write_json(path, document)
    return len(document["rows"])


# --------------------------------------------------------------------- cycle


def run_cycle(*, state_root, token_file, account_alias, scope_batch,
              budget_limit, bootstrap_lookback, transport=None, now=None):
    """One cycle.  Local checks, then requests, then state, cursor last."""

    root = verify_state_root(state_root)
    token_path = verify_token_file(token_file)
    if scope_batch < 0:
        raise WorkerError("scope batch cannot be negative")
    if not 1 <= budget_limit <= MAX_CYCLE_REQUESTS:
        raise WorkerError("cycle budget is outside its allowed range")

    catalog_dir = _directory(root, "catalog")
    activity_dir = _directory(root, "activities")
    rotation_dir = _directory(root, "rotation")
    scope_dir = _directory(root, "scope")
    scope_previous_dir = _directory(root, "scope-previous")
    measurement_dir = _directory(root, "measurement")
    runs_dir = _directory(root, "runs")

    previous_catalog = _read_json(catalog_dir / "current.json")
    cursor = _read_json(activity_dir / "cursor.json")
    verification = _read_json(rotation_dir / "state.json")
    bootstrap = previous_catalog is None

    stamp = int(now if now is not None else time.time())
    if cursor is None:
        cursor = state.initial_cursor(
            account_alias,
            bootstrap_created_since=max(0, stamp - bootstrap_lookback),
        )
    if verification is None:
        verification = state.initial_verification_state(account_alias)

    # Every local precondition is now satisfied; only from here do we spend a
    # provider request.
    token = api.load_token(str(token_path))
    budget = api.RequestBudget(limit=budget_limit)

    catalog = api.fetch_catalog(
        account_alias=account_alias, token=token, transport=transport,
        budget=budget,
    )
    activities = api.fetch_activities(
        account_alias=account_alias, token=token,
        created_since=state.query_created_since(cursor),
        transport=transport, budget=budget,
    )
    novel = state.novel_activities(cursor, activities)

    signalled_versions = {}
    for record in novel:
        if record["type_id"] != api.ACTIVITY_TYPE_DOMAINS_VERSION:
            continue
        payload = record["activity_payload"]
        target = payload.get("toVersionId") if isinstance(payload, dict) else None
        signalled_versions.setdefault(record["program_id"], []).append(target)

    plan = state.select_refresh_batch(
        catalog=catalog,
        previous_catalog=previous_catalog,
        activity_program_ids=sorted(signalled_versions),
        verification_state=verification,
        batch_size=scope_batch,
        budget=budget.remaining(),
    )

    changed_rows = set(plan["catalog_changed"])
    rotations = {ROTATION_CREATED: 0, ROTATION_ROTATED: 0,
                 ROTATION_UNCHANGED: 0}
    rows = []
    validated = []
    failures = []
    for program_id in plan["selected"]:
        if budget.remaining() <= 0:
            break
        try:
            scope = api.fetch_scope(
                program_id, account_alias=account_alias, token=token,
                transport=transport, budget=budget,
            )
        except api.IntigritiAccountError as exc:
            # One programme we could not read is one programme we could not
            # read.  It is never a removal and never empties a stored scope.
            failures.append({"program_id": program_id, "reason": exc.reason})
            continue
        path = scope_dir / f"{program_id}.json"
        previous_scope = _read_json(path)
        previous_path = scope_previous_dir / f"{program_id}.json"
        rows.append(
            correlation_row(
                program_id,
                previous_scope=previous_scope,
                current_scope=scope,
                signalled=program_id in signalled_versions,
                activity_to_version_ids=signalled_versions.get(program_id, []),
                catalog_row_changed=program_id in changed_rows,
            )
        )
        rotations[rotate_artifact(previous_path, path, scope)] += 1
        validated.append(program_id)

    # Durable in dependency order.  The cursor is last, so a crash costs a
    # repeated window rather than an activity nobody ever looked at.
    if rows:
        append_correlation(measurement_dir, rows)
    catalog_rotation = rotate_artifact(catalog_dir / "previous.json",
                                       catalog_dir / "current.json", catalog)
    reached = validated + [row["program_id"] for row in failures]
    if reached:
        # Everything the pass reached moves to the back of the queue; only what
        # we actually read is recorded as verified.
        verification = state.record_verification(
            verification, validated, attempted=reached
        )
    _write_json(rotation_dir / "state.json", verification)
    _write_json(activity_dir / "cursor.json",
                state.advance_cursor(cursor, activities, accepted=True))

    summary = {
        "account_alias": account_alias,
        "activities_in_window": activities["total_activity_count"],
        "activities_novel": len(novel),
        "bootstrap": bootstrap,
        "catalog_appeared": len(plan["appeared"]),
        "catalog_changed": len(plan["catalog_changed"]),
        "catalog_disappeared": len(plan["disappeared"]),
        "catalog_rotation": catalog_rotation,
        "correlation_rows_added": len(rows),
        "deferred_count": plan["deferred_count"],
        "deferred_by_reason": plan["deferred_by_reason"],
        "programs": catalog["total_program_count"],
        "requests_spent": budget.spent,
        "rotation_cycles_for_full_coverage":
            plan["rotation_cycles_for_full_coverage"],
        "rotation_pending": plan["rotation_pending"],
        "run_status": RUN_OK,
        "scope_failures": failures,
        "scope_retention": {k: rotations[k] for k in sorted(rotations)},
        "scope_validated": len(validated),
        "signalled_programs": len(signalled_versions),
        "telegram_messages": 0,
        "worker_schema_version": WORKER_SCHEMA_VERSION,
    }
    _write_json(runs_dir / "last.json", summary)
    return summary


def failure_summary(reason, *, requests_spent=0):
    return {
        "requests_spent": requests_spent,
        "run_status": RUN_FAILED,
        "run_status_reason": reason,
        "telegram_messages": 0,
        "worker_schema_version": WORKER_SCHEMA_VERSION,
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise WorkerError("worker arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--token-file", default=DEFAULT_TOKEN_PATH)
    parser.add_argument("--account-alias", default=DEFAULT_ACCOUNT_ALIAS)
    parser.add_argument("--scope-batch", type=int, default=DEFAULT_SCOPE_BATCH)
    parser.add_argument("--budget", type=int, default=MAX_CYCLE_REQUESTS)
    parser.add_argument("--bootstrap-lookback-seconds", type=int,
                        default=DEFAULT_BOOTSTRAP_LOOKBACK_SECONDS)
    return parser


def main(argv=None):
    """One cycle.  Prints a summary with no identities and no secrets."""

    try:
        args = build_parser().parse_args(argv)
    except WorkerError:
        print(f"INTIGRITI_ACCOUNT_SHADOW: {RUN_FAILED} (ARGUMENTS)",
              file=sys.stderr)
        return 2
    try:
        summary = run_cycle(
            state_root=args.state_root,
            token_file=args.token_file,
            account_alias=args.account_alias,
            scope_batch=args.scope_batch,
            budget_limit=args.budget,
            bootstrap_lookback=args.bootstrap_lookback_seconds,
        )
    except WorkerError as exc:
        # Local precondition: zero provider requests were spent.
        print(f"INTIGRITI_ACCOUNT_SHADOW: {RUN_FAILED} (LOCAL: {exc})",
              file=sys.stderr)
        return 3
    except api.IntigritiAccountError as exc:
        print(f"INTIGRITI_ACCOUNT_SHADOW: {RUN_FAILED} ({exc.reason})",
              file=sys.stderr)
        return 4
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
