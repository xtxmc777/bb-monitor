#!/usr/bin/env python3

"""Watching the public sources Source Intelligence already approved.

This is the runtime the K and L libraries were written for, and it is
deliberately a lane of its own.  It needs no provider identity, claims none,
and joins nothing to Bugcrowd or Intigriti: the label it carries is the Source
Intelligence programme label from the manifest, which is an onboarding
identity, and the record says so in a field rather than leaving a reader to
assume otherwise.

The shape of the corpus decided the shape of the loop.  Eleven manifests name
four canonical sources between them -- the same programme onboarded several
times -- so a row-by-row runtime would fetch one page three times and announce
it three times.  One canonical source is fetched once, remembered once, and
reported once per programme label that names it.

Ordering is the same one this project uses everywhere: observe, build what a
reader would be told, and only then remember.  Remembering first would leave
the stored snapshot already agreeing with the world, so a change nobody was
told about could never be recomputed.

Extraction never fetches.  L reads the blob K retained at the moment it
computed the hashes, which is the whole reason that blob exists: between
noticing a change and reading it, a source is free to move again.

What this lane does not do is as important.  It does not rediscover sources,
does not re-read provider or account state, does not invoke the correlation or
scoring libraries -- those stay dormant until a provider binding exists -- and
it builds no transport of its own.  It ends at a bounded event with a
deterministic identity, which is exactly where every other layer here ends.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

import provider_source_delta as technical
import provider_surface_extract as surface
import provider_technical_outbox as outbox


RADAR_SCHEMA_VERSION = 1
EVENT_SCHEMA_VERSION = 1

EVENT_SOURCE_CHANGED = "SOURCE_TECHNICAL_CHANGE"
EVENT_TYPES = (EVENT_SOURCE_CHANGED,)

# Said structurally rather than left to inference: this lane knows which source
# moved and does not know whose programme it is.
BINDING_UNKNOWN = "PROVIDER_BINDING_UNKNOWN"

MAX_SURFACES_SHOWN = 12
EVIDENCE_PREFIX_CHARS = 12
MAX_VALUE_CHARS = 160
MAX_MESSAGE_CHARS = 3500

# Kept as one constant so a reader -- and a test -- can tell the observation
# apart from the fixed sentence that refuses to interpret it.
DISCLAIMER = (
    "This is a mechanically observed change in a public source that Source "
    "Intelligence approved for monitoring. The label above is a Source "
    "Intelligence onboarding identity, not a bug bounty programme, and no "
    "provider programme is claimed. Nothing here says anything is in scope, "
    "testable or a security issue."
)

EVENT_FIELDS = (
    "canonical_url",
    "change_classes",
    "content_ref",
    "current_content_sha256",
    "event_id",
    "event_schema_version",
    "event_type",
    "fetch_mode",
    "previous_content_sha256",
    "provider_binding",
    "source_id",
    "source_intelligence_label",
    "source_key",
    "source_type",
    "surfaces_added",
    "surfaces_added_count",
    "surfaces_removed",
    "surfaces_removed_count",
    "surfaces_truncated",
)

CHANGE_TEXT = {
    technical.CHANGE_CONTENT: "the document changed",
    technical.CHANGE_STATUS: "the HTTP status changed",
    technical.CHANGE_REDIRECT: "the address it resolves to changed",
    technical.CHANGE_TITLE: "the page title changed",
}


class TechnicalRadarError(ValueError):
    """One closed failure type for the runtime itself."""


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _truncate(value, limit=MAX_VALUE_CHARS):
    if not isinstance(value, str) or not value:
        return None
    return value if len(value) <= limit else value[: limit - 1] + "…"


def read_manifests(manifest_root):
    """Every manifest already written by Source Intelligence, in a stable order.

    Read-only, and no discovery: this lane watches what somebody already
    approved and has no way to add to that list.
    """

    directory = Path(manifest_root)
    if not directory.is_absolute():
        raise TechnicalRadarError("manifest root must be absolute")
    if not directory.is_dir():
        raise TechnicalRadarError("manifest root is unavailable")
    manifests = []
    for path in sorted(directory.glob("*.json")):
        try:
            manifests.append(json.loads(path.read_bytes().decode("utf-8")))
        except (OSError, UnicodeError, ValueError) as exc:
            raise TechnicalRadarError("manifest is unreadable") from exc
    return manifests


def permitted(manifests):
    """The permission gate, checked before anything reaches the network.

    ``manifest_sources`` refuses a manifest that does not carry both flags, so
    this is the same rule stated where an operator can see it run.
    """

    rows = []
    for manifest in manifests:
        rows.extend(technical.manifest_sources(manifest))
    return rows


def event_id_for(document, *, added=None, removed=None):
    return hashlib.sha256(_canonical_bytes({
        "change_classes": document["change_classes"],
        "current_content_sha256": document["current_content_sha256"],
        "event_type": document["event_type"],
        "previous_content_sha256": document["previous_content_sha256"],
        "source_intelligence_label": document["source_intelligence_label"],
        "source_key": document["source_key"],
        "surfaces_added": (document["surfaces_added"]
                           if added is None else added),
        "surfaces_removed": (document["surfaces_removed"]
                             if removed is None else removed),
    })).hexdigest()


def build_event(delta, extraction):
    """One event per changed source observation, not per surface.

    A page that started mentioning nine addresses is one thing that happened;
    nine messages about it would be nine ways of saying the same sentence.
    """

    added, removed = _surfaces(extraction)
    document = {
        "canonical_url": _truncate(delta["canonical_url"]),
        "change_classes": sorted(delta["change_classes"]),
        "content_ref": delta["current"]["content_ref"],
        "current_content_sha256": delta["current"]["raw_sha256"],
        "event_id": None,
        "event_schema_version": EVENT_SCHEMA_VERSION,
        "event_type": EVENT_SOURCE_CHANGED,
        "fetch_mode": delta["fetch_mode"],
        "previous_content_sha256": delta["previous"]["raw_sha256"],
        # This lane resolves no provider programme and says so.
        "provider_binding": BINDING_UNKNOWN,
        "source_id": delta["source_id"],
        "source_intelligence_label": delta["program"],
        "source_key": delta["source_key"],
        "source_type": delta["source_type"],
        "surfaces_added": added[:MAX_SURFACES_SHOWN],
        # The true size of the change.  A reader who is shown twelve of forty
        # needs to know it was forty, or the bound becomes a quiet lie.
        "surfaces_added_count": len(added),
        "surfaces_removed": removed[:MAX_SURFACES_SHOWN],
        "surfaces_removed_count": len(removed),
        "surfaces_truncated": (len(added) > MAX_SURFACES_SHOWN
                               or len(removed) > MAX_SURFACES_SHOWN),
    }
    # Identity is taken over every surface, not the shown ones: changing how
    # much a message displays must never turn one event into a second one.
    document["event_id"] = event_id_for(document, added=added, removed=removed)
    if set(document) != set(EVENT_FIELDS):
        raise TechnicalRadarError("technical radar event schema mismatch")
    return document


def _surfaces(extraction):
    """Every surface delta, in full and in a stable order.  Bounding is later."""

    if extraction is None:
        return [], []
    added, removed = [], []
    for row in extraction["deltas"]:
        target = added if row["delta_type"] == surface.DELTA_ADDED else removed
        target.append({"surface_type": row["surface_type"],
                       "value": _truncate(row["value"])})

    def order(row):
        return (row["surface_type"], row["value"] or "")

    return sorted(added, key=order), sorted(removed, key=order)


def _prefix(digest):
    return digest[:EVIDENCE_PREFIX_CHARS] if isinstance(digest, str) else "?"


def render_event(event):
    """One bounded message.  Observed change, never consequence."""

    if not isinstance(event, dict) or set(event) != set(EVENT_FIELDS):
        raise TechnicalRadarError("technical radar event schema mismatch")
    lines = [
        f"[SOURCE CHANGED] {event['source_type']} — "
        f"{event['source_intelligence_label']}",
        "",
        f"Source: {event['canonical_url']}",
        "Observed: " + " · ".join(CHANGE_TEXT.get(name, name)
                                  for name in event["change_classes"]),
    ]
    if event["surfaces_added"]:
        lines.append("")
        lines.append(f"Newly mentioned ({event['surfaces_added_count']}):")
        for row in event["surfaces_added"]:
            lines.append(f"  + {row['value']} [{row['surface_type']}]")
    if event["surfaces_removed"]:
        lines.append("")
        lines.append(f"No longer mentioned ({event['surfaces_removed_count']}):")
        for row in event["surfaces_removed"]:
            lines.append(f"  - {row['value']} [{row['surface_type']}]")
    if event["surfaces_truncated"]:
        lines.append("  … more, bounded for this message")
    lines.append("")
    if event["previous_content_sha256"] != event["current_content_sha256"]:
        lines.append(
            f"Evidence: {_prefix(event['previous_content_sha256'])}"
            f" → {_prefix(event['current_content_sha256'])}")
    else:
        lines.append(f"Evidence: {_prefix(event['current_content_sha256'])}"
                     " (document unchanged)")
    lines.append(f"Provider binding: {event['provider_binding']}")
    observed = "\n".join(line for line in lines if line is not None)
    room = MAX_MESSAGE_CHARS - len(DISCLAIMER) - 2
    if len(observed) > room:
        observed = observed[: room - 1] + "…"
    # The disclaimer is never the part that gets trimmed away.
    return f"{observed}\n\n{DISCLAIMER}"


def run_cycle(*, manifests, state_root, fetcher=None,
              timeout=technical.TIMEOUT_SECONDS, sink=None, outbox_root=None):
    """One radar pass.  Observe, report, remember -- in that order.

    Returns the events a reader would be shown and a summary of everything
    else, including the baselines that deliberately announce nothing.
    """

    rows = permitted(manifests)
    deltas, observations, technical_summary = technical.evaluate(
        state_root, manifests, fetcher=fetcher, timeout=timeout)

    # Extraction is per canonical source, from the blob K just retained.
    extractions = {}
    surface_summary = {"baselines": 0, "already_extracted": 0, "extracted": 0,
                       "skipped": 0, "skipped_by_reason": {}}
    for snapshot in observations:
        key = snapshot["source_key"]
        try:
            body = technical.read_content(state_root, snapshot["raw_sha256"])
        except technical.SourceDeltaError:
            # Evidence that cannot be read is not evidence of nothing.  The
            # baseline stays where it is and the document stays retryable.
            body = None
        result = surface.extract(
            state_root, source_key=key,
            content_sha256=snapshot["raw_sha256"], body=body,
            content_type=snapshot["content_type"])
        extractions[key] = result
        outcome = result["outcome"]
        if outcome == "BASELINE":
            surface_summary["baselines"] += 1
        elif outcome == "EXTRACTED":
            surface_summary["extracted"] += 1
        elif outcome == "ALREADY_EXTRACTED":
            surface_summary["already_extracted"] += 1
        else:
            surface_summary["skipped"] += 1
            reason = result["reason"]
            surface_summary["skipped_by_reason"][reason] = (
                surface_summary["skipped_by_reason"].get(reason, 0) + 1)

    events = {}
    for delta in deltas:
        # One event per (label, source): the corpus names one page from several
        # manifests, and that is one thing happening, not several.
        identity = (delta["program"], delta["source_key"])
        if identity in events:
            continue
        events[identity] = build_event(delta,
                                       extractions.get(delta["source_key"]))
    ordered = sorted(events.values(), key=lambda item: item["event_id"])

    # Step four, and it has to be here.  Admission is what makes the change
    # somebody else's problem; K and L may only move afterwards, because they
    # are what makes it re-derivable if admission never happened.
    admitted = {"admitted": 0, "repeated": 0}
    if outbox_root is not None:
        for event in ordered:
            result = outbox.admit(outbox_root, event)
            admitted["repeated" if result["outcome"] == outbox.OUTCOME_REPEATED
                     else "admitted"] += 1

    if sink is not None:
        for event in ordered:
            sink(event)

    # Remembered last, and in this order for a reason.  The event is derived
    # from K's stored snapshot, so committing that first would make a crash
    # here silence the change permanently.  Committing L first can at worst
    # cost the surface detail of a re-derived event, and a thinner alert beats
    # no alert at all.
    for key, result in sorted(extractions.items()):
        if result["state"] is not None:
            surface.write_state(state_root, result["state"])
    technical.commit(state_root, observations)

    summary = {
        "admitted": admitted["admitted"],
        "events": len(ordered),
        "repeated": admitted["repeated"],
        "manifest_rows": len(rows),
        "radar_schema_version": RADAR_SCHEMA_VERSION,
        "surface": surface_summary,
        "technical": technical_summary,
    }
    return ordered, summary


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise TechnicalRadarError("technical radar arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--manifest-root", required=True)
    parser.add_argument("--state-root", required=True)
    parser.add_argument("--outbox-root")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        events, summary = run_cycle(
            manifests=read_manifests(args.manifest_root),
            state_root=args.state_root,
            outbox_root=args.outbox_root or args.state_root)
    except (TechnicalRadarError, technical.SourceDeltaError,
            surface.SurfaceExtractError, outbox.TechnicalOutboxError) as exc:
        print(f"TECHNICAL_RADAR: FAILED ({exc})", file=sys.stderr)
        return 3
    summary["event_ids"] = [event["event_id"] for event in events]
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
