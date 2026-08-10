#!/usr/bin/env python3

"""Accepted-delta notification events and their message text (slice 2A-2b.7m).

This layer turns an accepted delta into the events a human should actually be
told about, and renders one bounded message per event.  Everything here is a
pure function: no network, no transport, no token, no state.  Sending is a
separate concern and does not exist yet.

Not every difference deserves a notification.  A program that gained or lost
scope did something a hunter can act on; a program whose upstream provenance
metadata moved while its accepted asset set stayed identical did not.  The
first real production delta was exactly the second kind, so the filter is not
hypothetical: PROGRAM_CHANGED with no asset movement produces no event at all.

Held programs need no rule here either.  Acceptance carries a held program
forward unchanged, so it never reaches a delta, and therefore never reaches an
event.  A hold can never be announced as a removal.

Messages are bounded on purpose.  Telegram truncates, and a feed that adds a
thousand assets at once must still produce one readable message rather than an
unbounded payload, so asset lists are cut to a readable number and the exact
counts are always stated in full.
"""

import argparse
import importlib
import importlib.util
import json
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
DELTA_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_delta.py"

EVENT_SCHEMA_VERSION = 1

EVENT_PROGRAM_ADDED = "PROGRAM_ADDED"
EVENT_PROGRAM_REMOVED = "PROGRAM_REMOVED"
EVENT_SCOPE_CHANGED = "PROGRAM_CHANGED"
EVENT_TYPES = (
    EVENT_PROGRAM_ADDED,
    EVENT_PROGRAM_REMOVED,
    EVENT_SCOPE_CHANGED,
)

# One bounded message per event.  Telegram's own limit is 4096 characters.
MAX_ASSETS_SHOWN = 12
MAX_MESSAGE_CHARS = 3500
MAX_VALUE_CHARS = 160

EVENT_FIELDS = (
    "assets_added",
    "assets_added_count",
    "assets_removed",
    "assets_removed_count",
    "event_schema_version",
    "event_type",
    "platform",
    "program_name",
    "program_slug",
    "program_url",
    "provider_program_key",
    "source_key",
)

HEADINGS = {
    EVENT_PROGRAM_ADDED: "PROGRAM ADDED",
    EVENT_PROGRAM_REMOVED: "PROGRAM REMOVED",
    EVENT_SCOPE_CHANGED: "SCOPE CHANGED",
}


class ObservationEventError(ValueError):
    """One closed failure type for every event refusal."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationEventError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ObservationEventError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ObservationEventError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_delta = _load_repository_module(
    DELTA_MODULE_PATH, "provider_observation_delta_event_private"
)


def _display(row, field):
    """Carry a display value only when the delta actually has one."""

    value = row.get(field)
    return value if isinstance(value, str) and value else None


def _asset_rows(rows):
    assets = []
    for row in rows:
        value = _display(row, "canonical_value")
        assets.append(
            {
                "asset_type": _display(row, "asset_type"),
                "canonical_value": value,
                "record_id": row["record_id"],
            }
        )
    return assets


def _event_for(row, *, event_type, source_key, assets_added, assets_removed):
    return {
        "assets_added": _asset_rows(assets_added),
        "assets_added_count": len(assets_added),
        "assets_removed": _asset_rows(assets_removed),
        "assets_removed_count": len(assets_removed),
        "event_schema_version": EVENT_SCHEMA_VERSION,
        "event_type": event_type,
        "platform": _display(row, "platform"),
        "program_name": _display(row, "program_name"),
        "program_slug": _display(row, "program_slug"),
        "program_url": _display(row, "program_url"),
        "provider_program_key": row["provider_program_key"],
        "source_key": source_key,
    }


def build_events(delta):
    """Select the events worth telling a human about, in a stable order."""

    if not isinstance(delta, dict):
        raise ObservationEventError("delta is not an object")
    if delta.get("delta_schema_version") != _delta.DELTA_SCHEMA_VERSION:
        raise ObservationEventError("delta schema version is not supported")
    source_key = delta["source_key"]

    events = []
    for row in delta["programs_added"]:
        events.append(
            _event_for(
                row,
                event_type=EVENT_PROGRAM_ADDED,
                source_key=source_key,
                assets_added=[],
                assets_removed=[],
            )
        )
    for row in delta["programs_removed"]:
        events.append(
            _event_for(
                row,
                event_type=EVENT_PROGRAM_REMOVED,
                source_key=source_key,
                assets_added=[],
                assets_removed=[],
            )
        )
    for row in delta["programs_changed"]:
        if not row["assets_added_count"] and not row["assets_removed_count"]:
            # Metadata moved, the accepted asset set did not. Nothing to say.
            continue
        events.append(
            _event_for(
                row,
                event_type=EVENT_SCOPE_CHANGED,
                source_key=source_key,
                assets_added=row["assets_added"],
                assets_removed=row["assets_removed"],
            )
        )
    return sorted(
        events,
        key=lambda item: (item["event_type"], item["provider_program_key"]),
    )


def _truncate(value, limit=MAX_VALUE_CHARS):
    if not isinstance(value, str):
        return None
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _asset_lines(prefix, assets, total):
    lines = []
    for asset in assets[:MAX_ASSETS_SHOWN]:
        value = _truncate(asset.get("canonical_value")) or asset["record_id"][:16]
        kind = asset.get("asset_type")
        lines.append(f"{prefix} {value}" + (f"  [{kind}]" if kind else ""))
    hidden = total - min(len(assets), MAX_ASSETS_SHOWN)
    if hidden > 0:
        lines.append(f"… and {hidden} more")
    return lines


def format_telegram_message(event):
    """Render one bounded, phone-readable message.  Pure; sends nothing."""

    if not isinstance(event, dict) or event.get("event_type") not in EVENT_TYPES:
        raise ObservationEventError("event type is not supported")
    if event.get("event_schema_version") != EVENT_SCHEMA_VERSION:
        raise ObservationEventError("event schema version is not supported")

    name = event.get("program_name") or event["provider_program_key"]
    platform = event.get("platform")
    heading = HEADINGS[event["event_type"]]
    title = f"[{heading}] " + (f"{platform} — {name}" if platform else name)

    lines = [_truncate(title, 200), ""]
    if platform:
        lines.append(f"Platform: {platform}")
    if event.get("program_name"):
        lines.append(f"Program: {_truncate(event['program_name'])}")
    if event.get("program_slug"):
        lines.append(f"Slug: {_truncate(event['program_slug'])}")
    lines.append(
        "Assets: +%d / -%d"
        % (event["assets_added_count"], event["assets_removed_count"])
    )

    if event["assets_added"]:
        lines += ["", "Added:"]
        lines += _asset_lines("+", event["assets_added"], event["assets_added_count"])
    if event["assets_removed"]:
        lines += ["", "Removed:"]
        lines += _asset_lines(
            "-", event["assets_removed"], event["assets_removed_count"]
        )

    if event.get("program_url"):
        lines += ["", "Program:", _truncate(event["program_url"], 300)]
    # No brief link is emitted: this pipeline has no deterministic brief URL,
    # and an invented one would be worse than none.

    message = "\n".join(line for line in lines if line is not None)
    if len(message) > MAX_MESSAGE_CHARS:
        message = message[: MAX_MESSAGE_CHARS - 1] + "…"
    return message


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ObservationEventError("event arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--delta", required=True, type=Path)
    parser.add_argument("--render", action="store_true")
    return parser


def main(argv=None):
    """Read one delta document and print its events.  Never sends anything."""

    try:
        args = build_parser().parse_args(argv)
        delta = json.loads(args.delta.read_text(encoding="utf-8"))
        events = build_events(delta)
    except (ObservationEventError, OSError, ValueError):
        print("OBSERVATION_EVENT: FAILED", file=sys.stderr)
        return 3
    if args.render:
        for event in events:
            print(format_telegram_message(event))
            print("-" * 40)
    else:
        print(json.dumps(events, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
