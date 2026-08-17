#!/usr/bin/env python3

"""Intigriti alert worker, dry run: everything except the send.

It walks the full path -- read the retained pair, derive the provider-native
delta, decide the durable occurrence, render what a human would read -- and
then stops and writes ``WOULD_SUBMIT`` into its own state instead of handing
anything to the shared delivery gate.  Nothing here sends a message, nothing
here writes to the Bugcrowd reconciliation state, and nothing here makes a
provider request: it consumes evidence the measurement worker already
collected.

The vocabulary is deliberately ``WOULD_SUBMIT`` and never SENT, PENDING or
DELIVERED.  Those words mean something specific in the shared gate, and a
dry-run record wearing them would eventually be read as a delivery that
happened.

Two authorities are kept apart, because conflating them is what this whole
correction sequence has been about.  The targeting digest detects that
targeting semantics moved; the **delta** decides what moved and whether it is
actionable.  No occurrence may exist without an actionable delta, and no
signal -- activity, versionId, catalog row -- can create one.  All three are
provenance.

What it refuses to do is as important as what it does.  A first readable scope
is a baseline and never a page of additions.  A programme answering 403 removes
nothing and keeps the last readable scope it gave us.  A denial is not a
disappearance -- that needs a healthy account catalog that positively lacks the
id.  And repeated access denials never reach the targeting channel: whether we
can read a source is an operational question with its own monitor.
"""

import argparse
import json
import os
import stat
import sys
import time
from pathlib import Path

import provider_intigriti_alert as alert


DRY_RUN_SCHEMA_VERSION = 1

# Never SENT/PENDING/DELIVERED.  This path does not deliver anything.
DECISION_WOULD_SUBMIT = "WOULD_SUBMIT"
DECISION_REPEATED = "TRANSITION_REPEATED"
DECISION_SUPPRESSED = "NOT_TARGETING"
DECISIONS = (DECISION_REPEATED, DECISION_SUPPRESSED, DECISION_WOULD_SUBMIT)

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 256 * 1024
MAX_RENDER_CHARS = 3000

CUTOVER_FILE = "cutover.json"
PROGRAM_DIRECTORY = "programs"
SUBJECT_DIRECTORY = "subjects"
OCCURRENCE_DIRECTORY = "occurrences"
RUNS_DIRECTORY = "runs"

# Presence context needs the anonymous first-party view, which the measurement
# worker does not persist and this worker may not fetch.  It is reported as
# unavailable rather than guessed.
PRESENCE_UNAVAILABLE = "PRESENCE_UNAVAILABLE"


class AlertWorkerError(ValueError):
    """A local precondition failed.  Nothing ambiguous becomes an occurrence."""


def _read_json(path):
    try:
        with open(path, "rb") as handle:
            payload = handle.read(MAX_STATE_BYTES + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AlertWorkerError(f"state file is unreadable: {path.name}") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise AlertWorkerError(f"state file exceeds its bound: {path.name}")
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise AlertWorkerError(f"state file is not strict JSON: {path.name}") from exc


def _read_large_json(path):
    """Scope artifacts are provider documents and legitimately large."""

    try:
        with open(path, "rb") as handle:
            payload = handle.read(32 * 1024 * 1024)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AlertWorkerError("scope artifact is unreadable") from exc
    try:
        return json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise AlertWorkerError("scope artifact is not strict JSON") from exc


def _write_json(path, document):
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


def _directory(root, *parts):
    path = root.joinpath(*parts)
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    return path


def verify_root(path, *, label, writable):
    path = Path(path)
    if not path.is_absolute():
        raise AlertWorkerError(f"{label} must be absolute")
    try:
        status = path.lstat()
    except OSError as exc:
        raise AlertWorkerError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise AlertWorkerError(f"{label} is not a directory")
    if writable and stat.S_IMODE(status.st_mode) != DIR_MODE:
        raise AlertWorkerError(f"{label} mode is not 0700")
    return path


# ----------------------------------------------------------------- occurrence


def initial_subject(subject_id):
    return {
        "last_transition_signature": None,
        "occurrence_seq": 0,
        "semantic_subject_id": subject_id,
    }


def admit(subject, transition):
    """Decide whether this transition opens a new durable occurrence.

    The rule the Bugcrowd work had to arrive at, implemented here rather than
    imported: identity is (subject, sequence, signature), so ADD -> REMOVE ->
    ADD opens three occurrences even though the first and third share a
    signature -- what makes the third new is that the last thing this subject
    did was leave.  Replaying the same transition finds the signature unchanged
    and opens nothing, so a retry costs a repeat rather than a duplicate.
    """

    signature = transition["transition_signature"]
    if subject["last_transition_signature"] == signature:
        return subject, DECISION_REPEATED
    moved = dict(subject)
    moved["occurrence_seq"] = subject["occurrence_seq"] + 1
    moved["last_transition_signature"] = signature
    return moved, DECISION_WOULD_SUBMIT


def occurrence_record(transition, *, occurrence_seq, program, provenance,
                      rendered):
    """Bounded dry-run evidence.  No scope bodies, no secrets, no identifiers
    that only mean something inside this process."""

    return {
        "asset_type": transition["asset_type"],
        "canonical_asset_value": transition["value"],
        "decision": DECISION_WOULD_SUBMIT,
        "dry_run_schema_version": DRY_RUN_SCHEMA_VERSION,
        "fact_type": transition["fact_type"],
        "new_scope_status": transition["new_status"],
        "occurrence_id": alert.occurrence_id(
            transition["semantic_subject_id"], occurrence_seq,
            transition["transition_signature"]),
        "occurrence_seq": occurrence_seq,
        "old_scope_status": transition["old_status"],
        "program_confidentiality_level": program.get("confidentiality_level"),
        "program_handle": program.get("handle"),
        "program_key": transition["program_key"],
        "program_name": program.get("name"),
        "presence_context": PRESENCE_UNAVAILABLE,
        "provenance": provenance,
        "provider": alert.PROVIDER,
        "rendered_preview": rendered,
        "semantic_subject_id": transition["semantic_subject_id"],
        "transition_signature": transition["transition_signature"],
    }


# --------------------------------------------------------------------- cutover


def read_cutover(root):
    return _read_json(root / CUTOVER_FILE)


def adopt_cutover(root, *, program_pairs, stamp):
    """Everything already retained is history, not news.

    The measurement worker has been keeping one revision back for a while, and
    those pairs describe changes that happened before anybody decided to alert
    on them.  Adopting them silently is the only honest cutover: emitting them
    would announce a backlog as if it had just occurred.
    """

    record = {
        "adopted_pairs": sorted(program_pairs),
        "cutover_schema_version": DRY_RUN_SCHEMA_VERSION,
        "cutover_at": stamp,
        "historical_pairs_adopted": len(program_pairs),
    }
    _write_json(root / CUTOVER_FILE, record)
    return record


# ----------------------------------------------------------------------- cycle


def _pair_fingerprint(previous_scope, current_scope):
    """What was compared.  Unchanged inputs must not produce a new decision."""

    return {
        "current": current_scope["semantic_sha256"],
        "previous": previous_scope["semantic_sha256"],
    }


def _catalog_rows(measurement_root):
    catalog = _read_large_json(measurement_root / "catalog" / "current.json")
    if not catalog:
        return {}
    return {row["program_id"]: row for row in catalog["programs"]}


def _correlation_rows(measurement_root):
    document = _read_json(measurement_root / "measurement" / "correlation-v2.json")
    rows = {}
    for row in (document or {}).get("rows", []):
        rows[row["program_id"]] = row
    return rows


def run_cycle(*, measurement_root, dry_run_root, now=None):
    """One dry-run pass over the retained pairs.  No network, no delivery."""

    measurement = verify_root(measurement_root, label="measurement root",
                              writable=False)
    root = verify_root(dry_run_root, label="dry-run root", writable=True)
    stamp = int(now if now is not None else time.time())

    scope_dir = measurement / "scope"
    previous_dir = measurement / "scope-previous"
    programs_dir = _directory(root, PROGRAM_DIRECTORY)
    subjects_dir = _directory(root, SUBJECT_DIRECTORY)
    occurrences_dir = _directory(root, OCCURRENCE_DIRECTORY)
    runs_dir = _directory(root, RUNS_DIRECTORY)

    pairs = {}
    if previous_dir.is_dir():
        for path in sorted(previous_dir.glob("*.json")):
            current = scope_dir / path.name
            if current.is_file():
                pairs[path.stem] = (path, current)

    cutover = read_cutover(root)
    adopting = cutover is None
    if adopting:
        cutover = adopt_cutover(root, program_pairs=pairs, stamp=stamp)

    catalog = _catalog_rows(measurement)
    correlation = _correlation_rows(measurement)
    adopted = set(cutover["adopted_pairs"])

    counters = {name: 0 for name in DECISIONS}
    counters["pairs_seen"] = len(pairs)
    counters["pairs_adopted_historical"] = 0
    counters["pairs_unchanged"] = 0
    counters["pairs_targeting"] = 0
    counters["pairs_non_targeting"] = 0
    previews = []

    for program_id, (previous_path, current_path) in sorted(pairs.items()):
        if program_id in adopted:
            # Retained before the cutover boundary: historical by definition.
            counters["pairs_adopted_historical"] += 1
            continue
        previous_scope = _read_large_json(previous_path)
        current_scope = _read_large_json(current_path)
        if previous_scope is None or current_scope is None:
            continue

        program_path = programs_dir / f"{program_id}.json"
        program_state = _read_json(program_path) or {
            "last_pair": None,
            "program_id": program_id,
            "would_submit_count": 0,
        }
        fingerprint = _pair_fingerprint(previous_scope, current_scope)
        if program_state["last_pair"] == fingerprint:
            # Same inputs as last time: a replay, not a new observation.
            counters["pairs_unchanged"] += 1
            continue

        delta = alert.compute_delta(previous_scope, current_scope)
        if not alert.is_actionable(delta):
            counters["pairs_non_targeting"] += 1
            counters[DECISION_SUPPRESSED] += 1
            program_state["last_pair"] = fingerprint
            _write_json(program_path, program_state)
            continue

        counters["pairs_targeting"] += 1
        program = catalog.get(program_id, {})
        row = correlation.get(program_id, {})
        provenance = alert.signal_provenance(
            activity_signalled=bool(row.get("domains_activity")),
            activity_to_version_ids=row.get("activity_to_version_ids") or [],
            version_changed=bool(row.get("version_changed")),
            catalog_row_changed=bool(row.get("catalog_row_changed")),
            rotation_selected=bool(row.get("rotation_selected")),
            previous_digest=previous_scope["semantic_sha256"],
            new_digest=current_scope["semantic_sha256"],
        )
        provenance["any_activity"] = bool(row.get("any_activity"))
        provenance["status_activity"] = bool(row.get("status_activity"))
        provenance["rules_activity"] = bool(row.get("rules_activity"))

        rendered = alert.render_alert(
            delta,
            program_name=program.get("name") or "(unnamed programme)",
            program_handle=program.get("handle"),
            confidentiality_level=program.get("confidentiality_level"),
            presence=None,
        )[:MAX_RENDER_CHARS]

        program_key = alert.canonical_program_key(program_id)
        for transition in alert.plan_occurrences(delta, program_key):
            subject_id = transition["semantic_subject_id"]
            subject_path = subjects_dir / f"{subject_id}.json"
            subject = _read_json(subject_path) or initial_subject(subject_id)
            moved, decision = admit(subject, transition)
            counters[decision] += 1
            if decision != DECISION_WOULD_SUBMIT:
                continue
            record = occurrence_record(
                transition, occurrence_seq=moved["occurrence_seq"],
                program=program, provenance=provenance, rendered=rendered)
            # Occurrence first, then the subject: a crash between them replays
            # into the same (subject, sequence) rather than a second one.
            _write_json(
                _directory(occurrences_dir, subject_id)
                / f"{moved['occurrence_seq']}.json", record)
            _write_json(subject_path, moved)
            program_state["would_submit_count"] += 1
            previews.append(record["rendered_preview"])

        program_state["last_pair"] = fingerprint
        _write_json(program_path, program_state)

    summary = {
        "cutover_at": cutover["cutover_at"],
        "cutover_adopted_this_run": adopting,
        "dry_run_schema_version": DRY_RUN_SCHEMA_VERSION,
        "historical_pairs_adopted": cutover["historical_pairs_adopted"],
        "live_delivery": "BLOCKED_DRY_RUN",
        "provider_requests": 0,
        "telegram_messages": 0,
        **{name: counters[name] for name in sorted(counters)},
    }
    _write_json(runs_dir / "last.json", summary)
    return summary, previews


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise AlertWorkerError("alert worker arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--measurement-root", required=True)
    parser.add_argument("--dry-run-root", required=True)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        summary, _ = run_cycle(measurement_root=args.measurement_root,
                               dry_run_root=args.dry_run_root)
    except AlertWorkerError as exc:
        print(f"INTIGRITI_ALERT_DRYRUN: FAILED ({exc})", file=sys.stderr)
        return 3
    except alert.IntigritiAlertError as exc:
        print(f"INTIGRITI_ALERT_DRYRUN: FAILED (SEMANTIC: {exc})",
              file=sys.stderr)
        return 4
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
