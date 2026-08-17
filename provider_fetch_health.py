#!/usr/bin/env python3

"""Consumer-fetch health: can *we* still read the public sources?

On 2026-08-17 the public cycle failed eleven times in a row over two hours and
nobody was told.  Everything else worked correctly -- every run failed closed,
accepted nothing, removed nothing -- and the freshness sentinel kept reporting
``GENERATOR_HEARTBEAT_RECENT``, which was true and beside the point.  The
sentinel asks whether the publisher is still publishing.  What broke was
whether we can still fetch, and no state anywhere represented that.

So this measures the second question, and the two are deliberately never
merged.  All four combinations are real: the publisher can be advancing while
we are locked out, and we can be fetching happily from a publisher that died
three days ago.  Collapsing them into one "source health" would have hidden
this incident just as effectively as having no state at all.

It makes no provider requests.  Every cycle already writes per-source evidence
carrying the transport status, the HTTP code and the endpoint, so this reads
what the cycle observed rather than asking the origin a second time.  That is
not only cheaper: the outage was an HTTP 429 with no Retry-After, and a health
monitor whose reaction to rate limiting is more requests is a health monitor
that deepens the outage it is reporting.

Alerting is latched and transition-based.  One message when an outage is
confirmed, silence while it continues, one message when it clears.  An outage
is confirmed only after two consecutive failed cycles, so a single blip at a
ten-minute cadence stays quiet; and a recovery is announced only if the outage
was announced, because "recovered" is meaningless to somebody who was never
told anything broke.
"""

import argparse
import json
import os
import re
import stat
import sys
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import source_health


FETCH_HEALTH_SCHEMA_VERSION = 1

# Resting states plus the one transition state, so a reader of the record can
# tell "still fine" from "just came back" without replaying history.
FETCH_HEALTHY = "FETCH_HEALTHY"
FETCH_FAILED = "FETCH_FAILED"
FETCH_RECOVERED = "FETCH_RECOVERED"
FETCH_STATUSES = (FETCH_FAILED, FETCH_HEALTHY, FETCH_RECOVERED)

# Two consecutive failed cycles at a ten-minute cadence: roughly twenty minutes
# of confirmed blindness before anybody is woken.  Deliberately a constant and
# not an adaptive threshold -- the incident needed a signal, not a model.
CONFIRM_AFTER_FAILED_CYCLES = 2

SHAPE_SHARED_ORIGIN = "SHARED_ORIGIN"
SHAPE_PARTIAL = "PARTIAL_SOURCES"
SHAPE_NONE = "NONE"

STATE_FILE_NAME = "public-consumer-fetch.json"
DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 64 * 1024
MAX_RUNS_PER_INVOCATION = 50
MAX_RUN_JSON_BYTES = 4 * 1024 * 1024

RUN_ID_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z$")
TRANSPORT_FETCHED = "FETCHED"

STATE_FIELDS = (
    "aggregate_status",
    "consecutive_failed_cycles",
    "fetch_health_schema_version",
    "first_failure_at",
    "first_failure_run_id",
    "last_alerted_status",
    "last_processed_run_id",
    "last_success_at",
    "last_success_run_id",
    "outage_cycle_count",
    "sources",
)

SOURCE_FIELDS = (
    "consecutive_failures",
    "first_failure_at",
    "last_http_code",
    "last_reason_code",
    "last_success_at",
    "origin",
    "status",
)


class FetchHealthError(ValueError):
    """One closed failure type.  Our own failure is never provider evidence."""


def utc_now(clock=None):
    moment = clock() if clock is not None else datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc)


def format_timestamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def run_started_at(run_id):
    """The run id is a timestamp; parsing it avoids trusting file mtimes."""

    if not RUN_ID_RE.match(run_id or ""):
        raise FetchHealthError("run id has an unsupported shape")
    return datetime.strptime(run_id, "%Y-%m-%dT%H-%M-%SZ").replace(
        tzinfo=timezone.utc)


# ------------------------------------------------------------------- evidence


def _origin(endpoint):
    if not isinstance(endpoint, str):
        return None
    host = urllib.parse.urlsplit(endpoint).hostname
    return host or None


def read_run(evidence_root, run_id):
    """One cycle's own record of what it managed to fetch.

    Read-only, and never a provider request: the cycle already paid for these
    observations.
    """

    directory = Path(evidence_root) / "v2" / "runs" / run_id
    manifest = directory / "run.json"
    try:
        payload = manifest.read_bytes()
    except OSError as exc:
        raise FetchHealthError("run manifest is unreadable") from exc
    if len(payload) > MAX_RUN_JSON_BYTES:
        raise FetchHealthError("run manifest exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise FetchHealthError("run manifest is not strict JSON") from exc
    rows = document.get("sources")
    if not isinstance(rows, list) or not rows:
        raise FetchHealthError("run manifest has no sources")

    sources = []
    for row in rows:
        if not isinstance(row, dict):
            raise FetchHealthError("run manifest source row is malformed")
        partition = row.get("partition")
        transport = row.get("transport_status")
        if not isinstance(partition, str) or not partition:
            raise FetchHealthError("run manifest source has no partition")
        if not isinstance(transport, str):
            raise FetchHealthError("run manifest source has no transport status")
        receipt = _read_receipt(directory, row)
        sources.append({
            "endpoint_origin": _origin(receipt.get("endpoint")),
            "fetched": transport == TRANSPORT_FETCHED,
            "http_code": receipt.get("http_code"),
            "partition": partition,
            "reason_code": row.get("reason_code"),
        })
    return {"run_id": document.get("run_id") or run_id, "sources": sources}


def _read_receipt(directory, row):
    """The receipt carries the HTTP code and the endpoint; absence is not fatal.

    A run that failed before writing a receipt still tells us the transport
    failed, which is the fact this monitor exists for.  Losing the HTTP code
    costs detail in a message, never the detection.
    """

    reference = row.get("evidence")
    if not isinstance(reference, str) or ".." in reference:
        return {}
    path = directory / reference
    try:
        payload = path.read_bytes()
    except OSError:
        return {}
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError):
        return {}
    return document if isinstance(document, dict) else {}


def list_new_runs(evidence_root, after_run_id, *, limit=MAX_RUNS_PER_INVOCATION):
    """Unprocessed runs, oldest first, bounded.

    Sorted lexically, which is chronological for these ids by construction.
    """

    directory = Path(evidence_root) / "v2" / "runs"
    try:
        names = [name for name in os.listdir(directory) if RUN_ID_RE.match(name)]
    except OSError as exc:
        raise FetchHealthError("evidence runs directory is unreadable") from exc
    names.sort()
    if after_run_id:
        names = [name for name in names if name > after_run_id]
    return names[-limit:]


# ---------------------------------------------------------------------- state


def initial_state():
    return {
        "aggregate_status": FETCH_HEALTHY,
        "consecutive_failed_cycles": 0,
        "fetch_health_schema_version": FETCH_HEALTH_SCHEMA_VERSION,
        "first_failure_at": None,
        "first_failure_run_id": None,
        "last_alerted_status": None,
        "last_processed_run_id": None,
        "last_success_at": None,
        "last_success_run_id": None,
        "outage_cycle_count": 0,
        "sources": {},
    }


def _validate(record):
    if not isinstance(record, dict) or set(record) != set(STATE_FIELDS):
        raise FetchHealthError("fetch health record schema mismatch")
    if record["fetch_health_schema_version"] != FETCH_HEALTH_SCHEMA_VERSION:
        raise FetchHealthError("fetch health record version mismatch")
    if record["aggregate_status"] not in FETCH_STATUSES:
        raise FetchHealthError("fetch health record status is unsupported")
    return record


def read_state(state_root):
    path = Path(state_root) / STATE_FILE_NAME
    try:
        if path.is_symlink():
            raise FetchHealthError("fetch health record is a symlink")
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FetchHealthError("fetch health record is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise FetchHealthError("fetch health record exceeds its bound")
    try:
        return _validate(json.loads(payload.decode("utf-8")))
    except (UnicodeError, ValueError) as exc:
        if isinstance(exc, FetchHealthError):
            raise
        raise FetchHealthError("fetch health record is not strict JSON") from exc


def write_state(state_root, record):
    _validate(record)
    directory = Path(state_root)
    if not directory.is_absolute():
        raise FetchHealthError("fetch health state root must be absolute")
    if directory.is_symlink():
        raise FetchHealthError("fetch health state root traverses a symlink")
    directory.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    if stat.S_IMODE(directory.stat().st_mode) != DIR_MODE:
        directory.chmod(DIR_MODE)
    payload = json.dumps(record, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_STATE_BYTES:
        raise FetchHealthError("fetch health record exceeds its bound")
    path = directory / STATE_FILE_NAME
    temporary = directory / f".{STATE_FILE_NAME}.tmp.{os.getpid()}"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, FILE_MODE)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)
    return path


# ------------------------------------------------------------------- folding


def failure_shape(run):
    """Was this one origin failing, or several sources failing separately?

    The incident took out all five sources at once because all five come from
    the same host.  That is one outage and deserves one message, not five
    identical ones -- but a genuinely source-local failure still has to be
    representable, so the shape is derived rather than assumed.
    """

    failed = [s for s in run["sources"] if not s["fetched"]]
    if not failed:
        return {"affected": [], "origin": None, "shape": SHAPE_NONE}
    origins = {s["endpoint_origin"] for s in failed}
    shared = None
    if len(origins) == 1:
        origin = next(iter(origins))
        if origin is not None:
            same_origin = [s for s in run["sources"]
                           if s["endpoint_origin"] == origin]
            if len(same_origin) == len(failed):
                shared = origin
    return {
        "affected": sorted(s["partition"] for s in failed),
        "origin": shared,
        "shape": SHAPE_SHARED_ORIGIN if shared else SHAPE_PARTIAL,
    }


def apply_run(record, run, *, now):
    """Fold one cycle's evidence into durable health.

    A cycle in which nothing was fetched is our blindness, not the provider's
    silence, and nothing here ever writes a conclusion about provider data.
    """

    moved = json.loads(json.dumps(record))
    stamp = format_timestamp(now)
    failed = [s for s in run["sources"] if not s["fetched"]]

    sources = moved["sources"]
    for source in run["sources"]:
        entry = sources.get(source["partition"]) or {
            "consecutive_failures": 0,
            "first_failure_at": None,
            "last_http_code": None,
            "last_reason_code": None,
            "last_success_at": None,
            "origin": None,
            "status": FETCH_HEALTHY,
        }
        entry["origin"] = source["endpoint_origin"] or entry["origin"]
        if source["fetched"]:
            entry["status"] = (FETCH_RECOVERED
                               if entry["status"] == FETCH_FAILED
                               else FETCH_HEALTHY)
            entry["consecutive_failures"] = 0
            entry["first_failure_at"] = None
            entry["last_success_at"] = stamp
        else:
            if entry["status"] != FETCH_FAILED:
                entry["first_failure_at"] = stamp
            entry["status"] = FETCH_FAILED
            entry["consecutive_failures"] += 1
            entry["last_http_code"] = source["http_code"]
            entry["last_reason_code"] = source["reason_code"]
        if set(entry) != set(SOURCE_FIELDS):
            raise FetchHealthError("fetch health source schema mismatch")
        sources[source["partition"]] = entry

    if failed:
        if moved["aggregate_status"] != FETCH_FAILED:
            moved["first_failure_at"] = stamp
            moved["first_failure_run_id"] = run["run_id"]
            moved["outage_cycle_count"] = 0
        moved["aggregate_status"] = FETCH_FAILED
        moved["consecutive_failed_cycles"] += 1
        moved["outage_cycle_count"] += 1
    else:
        moved["aggregate_status"] = (
            FETCH_RECOVERED if moved["aggregate_status"] == FETCH_FAILED
            else FETCH_HEALTHY)
        moved["consecutive_failed_cycles"] = 0
        moved["last_success_at"] = stamp
        moved["last_success_run_id"] = run["run_id"]
    moved["last_processed_run_id"] = run["run_id"]
    return _validate(moved)


def alert_decision(record, *, shape):
    """One message on confirmed outage, one on recovery, silence between.

    Recovery is announced only when the outage was announced.  Telling somebody
    a thing recovered when they were never told it broke is noise wearing the
    costume of information.
    """

    status = record["aggregate_status"]
    if status == FETCH_FAILED:
        if record["consecutive_failed_cycles"] < CONFIRM_AFTER_FAILED_CYCLES:
            return None
        if record["last_alerted_status"] == FETCH_FAILED:
            return None
        return FETCH_FAILED
    if status == FETCH_RECOVERED:
        if record["last_alerted_status"] != FETCH_FAILED:
            return None
        return FETCH_RECOVERED
    return None


# ------------------------------------------------------------------ messages


def _duration(record, *, now):
    started = record.get("first_failure_at")
    if not started:
        return None
    try:
        begin = datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None
    seconds = int((now - begin).total_seconds())
    if seconds < 0:
        return None
    hours, remainder = divmod(seconds, 3600)
    return f"{hours}h {remainder // 60:02d}m" if hours else f"{remainder // 60}m"


def format_outage(record, *, shape, total_sources):
    affected = shape["affected"]
    lines = ["bb-monitor: public source fetch degraded"]
    if shape["origin"]:
        lines.append(f"{len(affected)}/{total_sources} sources unavailable "
                     f"— shared origin {shape['origin']}")
    else:
        lines.append(f"{len(affected)}/{total_sources} sources unavailable")
    lines.append("affected: " + ", ".join(affected))
    codes = sorted({str(entry["last_http_code"])
                    for name, entry in record["sources"].items()
                    if name in affected and entry["last_http_code"] is not None})
    reasons = sorted({entry["last_reason_code"]
                      for name, entry in record["sources"].items()
                      if name in affected and entry["last_reason_code"]})
    if reasons:
        detail = ", ".join(reasons)
        if codes:
            detail += " (HTTP " + ", ".join(codes) + ")"
        lines.append("transport: " + detail)
    lines.append(f"first observed: {record['first_failure_at']} "
                 f"· {record['consecutive_failed_cycles']} consecutive cycles")
    lines.append("")
    lines.append("public accepted state preserved — no removals inferred")
    return "\n".join(lines)


def format_recovery(record, *, total_sources, now):
    lines = ["bb-monitor: public source fetch recovered",
             f"{total_sources}/{total_sources} sources healthy again"]
    window = _duration(record, now=now)
    span = f"{record['first_failure_at']} → {format_timestamp(now)}"
    if window:
        span += f" ({window})"
    lines.append("outage: " + span)
    lines.append(f"failed cycles: {record['outage_cycle_count']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------- check


def run_check(*, evidence_root, state_root, env_file, transport=None,
              clock=None, sender=None):
    """One bounded pass.  Reads evidence, folds health, alerts on transitions."""

    now = utc_now(clock)
    stored = read_state(state_root)
    priming = stored is None
    record = stored or initial_state()

    runs = list_new_runs(evidence_root, record["last_processed_run_id"])
    if priming:
        # First ever invocation.  There are hundreds of historical runs on
        # disk; folding them would invent consecutive-failure counters for
        # outages nobody is waiting to hear about, and replaying their
        # transitions would arrive as a burst of stale alerts.  Take the newest
        # run as the starting point and say nothing.
        runs = runs[-1:]

    emit = sender if sender is not None else source_health.send_message
    processed = 0
    sent = 0
    shape = {"affected": [], "origin": None, "shape": SHAPE_NONE}
    total_sources = 0
    for run_id in runs:
        run = read_run(evidence_root, run_id)
        # Each run is stamped with its own start time, not the invocation
        # clock.  Folding a backlog under one timestamp collapses the outage
        # window to zero and reports "0m" for a two-hour incident.
        moment = run_started_at(run_id)
        record = apply_run(record, run, now=moment)
        shape = failure_shape(run)
        total_sources = len(run["sources"])
        processed += 1
        if priming:
            continue
        # Decided per run, not once on the final state.  A batch -- the monitor
        # was down, or several cycles landed between invocations -- must emit
        # the same transitions the incremental path would.  Evaluating only the
        # end state silently swallows an outage that began and ended inside the
        # batch, which is precisely the failure this module exists to prevent.
        decision = alert_decision(record, shape=shape)
        if decision == FETCH_FAILED:
            message = format_outage(record, shape=shape,
                                    total_sources=total_sources)
        elif decision == FETCH_RECOVERED:
            message = format_recovery(record, total_sources=total_sources,
                                      now=moment)
        else:
            continue
        emit(message, env_file=env_file, transport=transport)
        record["last_alerted_status"] = decision
        sent += 1

    if processed:
        write_state(state_root, record)
    return {
        "aggregate_status": record["aggregate_status"],
        "alerts_sent": sent,
        "alert_sent": bool(sent),
        "consecutive_failed_cycles": record["consecutive_failed_cycles"],
        "failure_shape": shape["shape"],
        "last_processed_run_id": record["last_processed_run_id"],
        "primed": priming,
        "runs_processed": processed,
        "sources_affected": len(shape["affected"]),
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise FetchHealthError("fetch health arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--evidence-root", required=True, type=Path)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--env-file", required=True, type=Path)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        summary = run_check(evidence_root=args.evidence_root,
                            state_root=args.state_root, env_file=args.env_file)
    except (FetchHealthError, source_health.SourceHealthError, OSError) as exc:
        print(f"FETCH_HEALTH: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
