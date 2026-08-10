#!/usr/bin/env python3

"""Deterministic accepted-state deltas (slice 2A-2b.7l).

This compares exactly one thing: accepted view N against accepted view N+1 of
the *same* source.  Never observation against observation, never candidate
against candidate, never one provider against another.  Accepted views are the
only truth here; the raw provider payload is not consulted and cannot be.

A delta is a derived artifact, not a root.  Both accepted views are immutable
and content-addressed, so the answer can always be recomputed from them; making
it durable would add a namespace and a GC obligation for something that is
never the only copy of anything.  Nothing in this module writes.

Program identity is the provider's deterministic ``provider_program_key`` and
asset identity is the toolkit's ``record_id``.  Neither is guessed from a name,
and no heuristic ever matches two programs that do not share a key.

Held programs need no special case at all.  Acceptance already carries a held
program's previous version forward, so its two accepted views are identical and
it produces no delta -- a hold can never look like a removal.  A program only
appears as removed when it genuinely left the accepted state.

Provenance is deliberately excluded from the comparison: ``accepted_from`` says
which run a program's data came from, and a change there alone is not a change
to what is accepted.
"""

import argparse
import importlib
import importlib.util
import json
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
ACCEPT_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_accept.py"

DELTA_SCHEMA_VERSION = 1

# Bounded output.  The counts stay exact even when the enumerations do not.
MAX_DELTA_PROGRAMS = 512
MAX_DELTA_ASSETS = 256

ASSET_DISPLAY_FIELDS = ("asset_type", "canonical_value", "scope_status")
# Carried so an event can link to the program without inventing a URL.
PROGRAM_DISPLAY_FIELDS = (
    "platform",
    "program_name",
    "program_slug",
    "program_url",
)


class ObservationDeltaError(ValueError):
    """One closed failure type for every delta refusal."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationDeltaError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ObservationDeltaError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ObservationDeltaError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_accept = _load_repository_module(
    ACCEPT_MODULE_PATH, "provider_observation_accept_delta_private"
)
_store = _accept._store


def _asset_identity(row):
    """The toolkit's own record identity, never a name-based guess."""

    inner = row["record"] if isinstance(row, dict) and "record" in row else row
    if not isinstance(inner, dict):
        raise ObservationDeltaError("accepted record is not an object")
    identity = inner.get("record_id")
    if not isinstance(identity, str) or not identity:
        raise ObservationDeltaError("accepted record has no identity")
    return identity, inner


def _assets_by_identity(entry):
    assets = {}
    for row in entry["records"]:
        identity, inner = _asset_identity(row)
        if identity in assets:
            raise ObservationDeltaError("accepted program repeats a record")
        assets[identity] = inner
    return assets


def _asset_display(identity, inner):
    display = {"record_id": identity}
    for field in ASSET_DISPLAY_FIELDS:
        if field in inner:
            display[field] = inner[field]
    return display


def _program_display(key, entry):
    display = {"provider_program_key": key}
    program = entry.get("program")
    if isinstance(program, dict):
        for field in PROGRAM_DISPLAY_FIELDS:
            if field in program:
                display[field] = program[field]
    return display


def _accepted_state(entry):
    """What is accepted, without provenance.  Only this decides changed."""

    return {"program": entry["program"], "records": entry["records"]}


def _bounded(rows, maximum):
    return rows[:maximum], len(rows) > maximum


def build_delta(previous_view, current_view):
    """Compare two accepted views of one source and return the delta."""

    for view in (previous_view, current_view):
        _accept.validate_accepted_view(view)
    if previous_view["source_key"] != current_view["source_key"]:
        raise ObservationDeltaError("accepted views are of different sources")

    before = {
        entry["provider_program_key"]: entry
        for entry in previous_view["programs"]
    }
    after = {
        entry["provider_program_key"]: entry
        for entry in current_view["programs"]
    }

    added_keys = sorted(set(after) - set(before))
    removed_keys = sorted(set(before) - set(after))
    changed = []
    for key in sorted(set(before) & set(after)):
        if _accepted_state(before[key]) == _accepted_state(after[key]):
            continue
        old_assets = _assets_by_identity(before[key])
        new_assets = _assets_by_identity(after[key])
        assets_added = sorted(set(new_assets) - set(old_assets))
        assets_removed = sorted(set(old_assets) - set(new_assets))
        rows_added, added_truncated = _bounded(assets_added, MAX_DELTA_ASSETS)
        rows_removed, removed_truncated = _bounded(
            assets_removed, MAX_DELTA_ASSETS
        )
        changed.append(
            {
                **_program_display(key, after[key]),
                "assets_added": [
                    _asset_display(identity, new_assets[identity])
                    for identity in rows_added
                ],
                "assets_added_count": len(assets_added),
                "assets_added_truncated": added_truncated,
                "assets_removed": [
                    _asset_display(identity, old_assets[identity])
                    for identity in rows_removed
                ],
                "assets_removed_count": len(assets_removed),
                "assets_removed_truncated": removed_truncated,
            }
        )

    added_rows, added_truncated = _bounded(added_keys, MAX_DELTA_PROGRAMS)
    removed_rows, removed_truncated = _bounded(removed_keys, MAX_DELTA_PROGRAMS)
    changed_rows, changed_truncated = _bounded(changed, MAX_DELTA_PROGRAMS)
    return {
        "delta_schema_version": DELTA_SCHEMA_VERSION,
        # Identity of the two sides is stamped by delta_between_roots,
        # which is the only caller that knows which roots these views came from.
        "from_accepted_root_id": None,
        "from_generation": None,
        "program_added_count": len(added_keys),
        "program_changed_count": len(changed),
        "program_removed_count": len(removed_keys),
        "programs_added": [
            _program_display(key, after[key]) for key in added_rows
        ],
        "programs_added_truncated": added_truncated,
        "programs_changed": changed_rows,
        "programs_changed_truncated": changed_truncated,
        "programs_removed": [
            _program_display(key, before[key]) for key in removed_rows
        ],
        "programs_removed_truncated": removed_truncated,
        "source_key": current_view["source_key"],
        "to_accepted_root_id": None,
        "to_generation": None,
    }


def is_empty(delta):
    return (
        delta["program_added_count"] == 0
        and delta["program_removed_count"] == 0
        and delta["program_changed_count"] == 0
    )


def empty_delta(source_key, root):
    """The answer when both sides are the same accepted root."""

    return {
        "delta_schema_version": DELTA_SCHEMA_VERSION,
        "from_accepted_root_id": root["accepted_root_id"],
        "from_generation": root["generation"],
        "program_added_count": 0,
        "program_changed_count": 0,
        "program_removed_count": 0,
        "programs_added": [],
        "programs_added_truncated": False,
        "programs_changed": [],
        "programs_changed_truncated": False,
        "programs_removed": [],
        "programs_removed_truncated": False,
        "source_key": source_key,
        "to_accepted_root_id": root["accepted_root_id"],
        "to_generation": root["generation"],
    }


def delta_between_roots(store, previous_root, current_root):
    """Compare two accepted roots of one source, reading only their views."""

    if previous_root["source_key"] != current_root["source_key"]:
        raise ObservationDeltaError("accepted roots are of different sources")
    if current_root["generation"] < previous_root["generation"]:
        raise ObservationDeltaError("accepted roots are out of order")
    if previous_root["accepted_root_id"] == current_root["accepted_root_id"]:
        # Acceptance returned UNCHANGED and minted no new generation; the
        # honest answer is an empty delta, not an invented N+1.
        return empty_delta(current_root["source_key"], current_root)
    document = build_delta(
        _accept.read_accepted_view(store, previous_root["view"]),
        _accept.read_accepted_view(store, current_root["view"]),
    )
    document["from_accepted_root_id"] = previous_root["accepted_root_id"]
    document["from_generation"] = previous_root["generation"]
    document["to_accepted_root_id"] = current_root["accepted_root_id"]
    document["to_generation"] = current_root["generation"]
    return document


def delta_for_source(root_path, *, source_key, from_root_id, _store_factory=None):
    """Compare one recorded accepted root against the source's current one."""

    factory = (
        _store_factory
        if _store_factory is not None
        else _store.FilesystemObservationStore
    )
    try:
        store = factory(root_path)
        roots = _accept.read_accepted_roots(store)
        previous = [
            item for item in roots if item["accepted_root_id"] == from_root_id
        ]
        if len(previous) != 1:
            raise ObservationDeltaError("recorded accepted root is unknown")
        if previous[0]["source_key"] != source_key:
            raise ObservationDeltaError("recorded root is of another source")
        current = _accept.current_accepted_root(roots, source_key)
        if current is None:
            raise ObservationDeltaError("source has no accepted state")
        return delta_between_roots(store, previous[0], current)
    except _accept.ObservationAcceptError as exc:
        raise ObservationDeltaError("accepted state is not readable") from exc
    except _store.ObservationStoreError as exc:
        raise ObservationDeltaError("store is not readable") from exc
    except OSError as exc:
        raise ObservationDeltaError("accepted state cannot be read") from exc


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ObservationDeltaError("delta arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--store-root", required=True, type=Path)
    parser.add_argument("--source-key", required=True)
    parser.add_argument("--from-accepted-root-id", required=True)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        document = delta_for_source(
            args.store_root,
            source_key=args.source_key,
            from_root_id=args.from_accepted_root_id,
        )
    except (ObservationDeltaError, OSError):
        print("OBSERVATION_DELTA: FAILED", file=sys.stderr)
        return 3
    print(json.dumps(document, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
