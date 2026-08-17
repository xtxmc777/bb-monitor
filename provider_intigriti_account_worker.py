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
import provider_intigriti_alert as alert
import provider_intigriti_handoff as handoff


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

# Version 2 lives in its own file.  The old rows recorded a boolean called
# ``activity_signalled`` that meant "a domains-version activity was seen", and
# a ``scope_digest_changed`` that meant "the whole artifact moved".  Both are
# honest records of what was measured then; reinterpreting them as if
# asset-level history had existed would be rewriting evidence, so they are left
# exactly where they are and nothing new is appended to them.
CORRELATION_SCHEMA_VERSION = 2
CORRELATION_V1_FILE = "correlation.json"
CORRELATION_V2_FILE = "correlation-v2.json"

# Provider activity types observed so far.  Unknown ones are preserved and
# counted toward "any", never rejected.
ACTIVITY_DOMAINS = 1
ACTIVITY_RULES = 2
ACTIVITY_STATUS = 3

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


def correlation_row_v2(program_id, *, previous_scope, current_scope,
                       activity_type_ids, activity_to_version_ids,
                       catalog_row_changed, rotation_selected):
    """One line of the evidence table, with each claim separated from the rest.

    The previous row collapsed four different questions into two booleans, and
    the verdicts drawn from it therefore answered a question nobody had asked.
    Here the artifact moving, the targeting semantics moving, the programme
    metadata moving and each kind of provider activity are all recorded
    separately, so a later hypothesis can be evaluated on the observations that
    actually bear on it.
    """

    types = sorted(set(activity_type_ids or []))
    row = {
        "actionable_delta_count": 0,
        "any_activity": bool(types),
        "activity_to_version_ids": sorted(
            value for value in (activity_to_version_ids or [])
            if isinstance(value, str)),
        "activity_type_ids": types,
        "artifact_changed": None,
        "artifact_explanation": None,
        "catalog_row_changed": bool(catalog_row_changed),
        "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
        "descriptive_only_changed": None,
        "domains_activity": ACTIVITY_DOMAINS in types,
        "first_observation": previous_scope is None,
        "program_id": program_id,
        "program_metadata_changed": None,
        "program_status_changed": None,
        "rotation_selected": bool(rotation_selected),
        "rules_activity": ACTIVITY_RULES in types,
        "scope_version_id": current_scope["scope_version_id"],
        "status_activity": ACTIVITY_STATUS in types,
        "targeting_digest_changed": None,
        "version_changed": None,
    }
    if previous_scope is None:
        return row
    delta = alert.compute_delta(previous_scope, current_scope)
    metadata = [field for field in alert.ARTIFACT_METADATA_FIELDS
                if previous_scope.get(field) != current_scope.get(field)]
    row["actionable_delta_count"] = delta["targeting_change_count"]
    row["artifact_changed"] = delta["digest_changed"]
    row["artifact_explanation"] = alert.explain_artifact_change(
        previous_scope, current_scope, delta)
    row["descriptive_only_changed"] = (delta["descriptive_change_count"] > 0
                                       and delta["targeting_change_count"] == 0)
    row["program_metadata_changed"] = bool(metadata)
    row["program_status_changed"] = "status" in metadata
    row["targeting_digest_changed"] = alert.targeting_changed(previous_scope,
                                                              current_scope)
    row["version_changed"] = delta["version_changed"]
    return row


def correlation_row(program_id, *, previous_scope, current_scope, signalled,
                    activity_to_version_ids, catalog_row_changed):
    """Version 1.  Retained unchanged so historical rows keep their meaning."""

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


def append_correlation(root, rows, *, name=CORRELATION_V1_FILE):
    """Bounded evidence.  Old rows are dropped, never the newest ones."""

    path = root / name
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

    # Every observed activity type is recorded per programme, including types
    # we have never seen: an unfamiliar activity is evidence, not an error.
    activity_types = {}
    signalled_versions = {}
    for record in novel:
        activity_types.setdefault(record["program_id"], set()).add(
            record["type_id"])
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
    explanations = {name: 0 for name in alert.EXPLANATIONS}
    handoff_written = 0
    handoff_recovered = 0
    handoff_held = 0
    rows_by_id = {row["program_id"]: row for row in catalog["programs"]}
    rows = []
    rows_v2 = []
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
        row2 = correlation_row_v2(
            program_id,
            previous_scope=previous_scope,
            current_scope=scope,
            activity_type_ids=activity_types.get(program_id, ()),
            activity_to_version_ids=signalled_versions.get(program_id, []),
            catalog_row_changed=program_id in changed_rows,
            rotation_selected=(plan["reasons"].get(program_id)
                               == state.REASON_ROTATION),
        )
        rows_v2.append(row2)
        if row2["artifact_explanation"]:
            explanations[row2["artifact_explanation"]] += 1

        # The handoff is written BEFORE the rotation, and that order is the
        # whole correctness argument.  Rotating first and crashing would leave
        # the only evidence of an accepted targeting change overwritten by the
        # next status flip -- which a replay of the deployed code showed losing
        # a real asset addition entirely.  Writing first means a crash costs a
        # replay: the next cycle derives the same transition, finds the record
        # already there, and moves on.
        # Recovery first: finish any transition a previous cycle prepared but
        # did not commit, before this programme is allowed to rotate again and
        # overwrite the comparison that transition was derived from.
        handoff_recovered += handoff.recover(
            root, alert.canonical_program_key(program_id))

        prepared = None
        if previous_scope is not None:
            delta = alert.compute_delta(previous_scope, scope)
            try:
                prepared = handoff.record_transition(
                    root,
                    program_id=program_id,
                    program_key=alert.canonical_program_key(program_id),
                    account_alias=account_alias,
                    previous_scope=previous_scope,
                    current_scope=scope,
                    delta=delta,
                    program=rows_by_id.get(program_id, {}),
                    provenance={
                        "any_activity": row2["any_activity"],
                        "catalog_row_changed": row2["catalog_row_changed"],
                        "domains_activity": row2["domains_activity"],
                        "rotation_selected": row2["rotation_selected"],
                        "rules_activity": row2["rules_activity"],
                        "status_activity": row2["status_activity"],
                        "version_changed": row2["version_changed"],
                    },
                )
            except handoff.HandoffCapacityExhausted:
                # Holding the rotation too: rotating without recording would
                # overwrite the only comparison this transition exists in.
                handoff_held += 1
                continue
            if prepared is not None:
                handoff_written += 1
        rotations[rotate_artifact(previous_path, path, scope)] += 1
        # The rotation is durable, so the transition is now genuinely accepted
        # and may become visible to the consumer.
        if prepared is not None:
            handoff.commit(root, prepared["transition_id"])
        validated.append(program_id)

    # Durable in dependency order.  The cursor is last, so a crash costs a
    # repeated window rather than an activity nobody ever looked at.
    if rows:
        append_correlation(measurement_dir, rows)
    if rows_v2:
        append_correlation(measurement_dir, rows_v2, name=CORRELATION_V2_FILE)
    previous_catalog_stored = _read_json(catalog_dir / "current.json")
    catalog_rotation = rotate_artifact(catalog_dir / "previous.json",
                                       catalog_dir / "current.json", catalog)
    catalog_fields = {}
    if catalog_rotation == ROTATION_ROTATED and previous_catalog_stored:
        before_rows = {r["program_id"]: r
                       for r in previous_catalog_stored["programs"]}
        for row in catalog["programs"]:
            earlier = before_rows.get(row["program_id"])
            if earlier is None:
                continue
            for field in alert.program_metadata_delta(
                    earlier, row)["changed_fields"]:
                catalog_fields[field] = catalog_fields.get(field, 0) + 1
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
        "catalog_metadata_changes": {k: catalog_fields[k]
                                     for k in sorted(catalog_fields)},
        "catalog_rotation": catalog_rotation,
        "artifact_change_explanations": {k: explanations[k]
                                         for k in sorted(explanations)
                                         if explanations[k]},
        "correlation_rows_added": len(rows),
        "handoff_capacity_held": handoff_held,
        "handoff_records_committed": handoff.count(root),
        "handoff_records_recovered": handoff_recovered,
        "handoff_records_written": handoff_written,
        "handoff_prepared_orphans": len(handoff.read_prepared(root)),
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
