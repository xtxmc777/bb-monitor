#!/usr/bin/env python3

"""Which independently observed facts concern the same programme, together.

Four families now produce change signals -- accepted scope movement, account
visibility, technical source deltas and extracted surfaces -- and each of them
already refuses to overstate its own evidence.  This joins them, and its whole
job is to be equally careful about the join itself.

Correlation here means exactly one thing: these facts concern the same
canonical programme and were observed in the same evaluation.  It does not mean
one caused another, it does not mean a changelog introduced a target, and it
does not mean anything is testable, exposed or vulnerable.  The class names are
chosen so nothing downstream can quote them as if it did.

Identity is the guard that matters most.  A programme is matched by its
canonical key and by nothing else -- never by display name, never by a slug
substring, never by a hostname that looks familiar.  Two providers may both
have an "acme" and they are two programmes; one programme may rename itself and
it is still one.  A signal whose programme cannot be canonicalised is excluded
by name rather than guessed into a join, and today that is not hypothetical:
the live Source Intelligence manifests carry ``platform: auto-onboarding`` and
a bare programme string, which is an onboarding label rather than a provider
identity, so source-side signals arrive unresolved until somebody supplies the
mapping.

Time is represented honestly by being absent.  Not one of the four families
carries a timestamp -- every one of them was built deterministic on purpose, so
that an identical observation stays byte-identical -- and inventing one here
would be inventing evidence.  The bounded window is therefore the evaluation
itself: signals correlate only with signals from the same cycle, which is a
real boundary the caller already has, and the temporal relationship inside it
is reported as unavailable rather than estimated.

Nothing here fetches, refetches or reads provider state.  It is a pure function
over records somebody else already accepted.
"""

import hashlib
import json

import provider_account_visibility as visibility


CORRELATION_SCHEMA_VERSION = 1

FAMILY_SCOPE = "accepted_scope"
FAMILY_VISIBILITY = "account_visibility"
FAMILY_SOURCE = "technical_source"
FAMILY_SURFACE = "extracted_surface"
FAMILIES = (FAMILY_SCOPE, FAMILY_SOURCE, FAMILY_SURFACE, FAMILY_VISIBILITY)

# What was observed together.  Every name says which two things moved and
# nothing about why or about consequence.
CLASS_SCOPE_SOURCE = "SCOPE_AND_SOURCE_CHANGE"
CLASS_SCOPE_SURFACE = "SCOPE_AND_SURFACE_CHANGE"
CLASS_VISIBILITY_SOURCE = "VISIBILITY_AND_SOURCE_CHANGE"
CLASS_VISIBILITY_SURFACE = "VISIBILITY_AND_SURFACE_CHANGE"
CLASS_SOURCE_SURFACE = "SOURCE_AND_SURFACE_CHANGE"
CLASS_SCOPE_VISIBILITY = "SCOPE_AND_VISIBILITY_CHANGE"
CLASS_MULTI = "MULTI_SIGNAL_CHANGE"
CORRELATION_CLASSES = (
    CLASS_MULTI,
    CLASS_SCOPE_SOURCE,
    CLASS_SCOPE_SURFACE,
    CLASS_SCOPE_VISIBILITY,
    CLASS_SOURCE_SURFACE,
    CLASS_VISIBILITY_SOURCE,
    CLASS_VISIBILITY_SURFACE,
)

# Which pair of families produces which class.  Three or more is MULTI.
_PAIR_CLASS = {
    frozenset({FAMILY_SCOPE, FAMILY_SOURCE}): CLASS_SCOPE_SOURCE,
    frozenset({FAMILY_SCOPE, FAMILY_SURFACE}): CLASS_SCOPE_SURFACE,
    frozenset({FAMILY_SCOPE, FAMILY_VISIBILITY}): CLASS_SCOPE_VISIBILITY,
    frozenset({FAMILY_SOURCE, FAMILY_SURFACE}): CLASS_SOURCE_SURFACE,
    frozenset({FAMILY_VISIBILITY, FAMILY_SOURCE}): CLASS_VISIBILITY_SOURCE,
    frozenset({FAMILY_VISIBILITY, FAMILY_SURFACE}): CLASS_VISIBILITY_SURFACE,
}

# A source one programme owns is not a source ten programmes share, and a
# shared page producing equivalent deltas everywhere is one page moving rather
# than ten independent facts.
SOURCE_PROGRAM_SPECIFIC = "PROGRAM_SPECIFIC_SOURCE"
SOURCE_SHARED = "SHARED_SOURCE"
SOURCE_FANOUT_UNKNOWN = "SOURCE_FANOUT_UNKNOWN"
SOURCE_SCOPES = (SOURCE_FANOUT_UNKNOWN, SOURCE_PROGRAM_SPECIFIC, SOURCE_SHARED)

# Why a signal took no part.  Closed, and never silent.
EXCLUDED_NO_PROGRAM = "PROGRAM_IDENTITY_UNRESOLVED"
EXCLUDED_UNRESOLVED_VISIBILITY = "VISIBILITY_UNRESOLVED"
EXCLUDED_REASONS = (EXCLUDED_NO_PROGRAM, EXCLUDED_UNRESOLVED_VISIBILITY)

# Temporal relationships are not available: no input family carries a clock.
TIME_UNAVAILABLE = "TIMESTAMPS_UNAVAILABLE"

SIGNAL_FIELDS = ("canonical_program_key", "family", "signal", "signal_id",
                 "source_key")

CORRELATION_FIELDS = (
    "canonical_program_key",
    "correlation_class",
    "correlation_id",
    "correlation_schema_version",
    "cycle",
    "families",
    "signal_ids",
    "signals",
    "source_fanout",
    "source_scope",
    "temporal_relationship",
)

MAX_SIGNALS = 500


class CorrelationError(ValueError):
    """One closed failure type.  An unjoinable signal is never joined anyway."""


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def signal_id(family, record):
    """The identity of one exact observation, derived from what it says.

    No family issues an id of its own, and a recurrence carries different
    content -- previous and current, or two content hashes -- so A -> B -> A
    produces three distinct ids rather than collapsing the third onto the
    first.
    """

    if family not in FAMILIES:
        raise CorrelationError("signal family is not in the reviewed registry")
    return hashlib.sha256(
        _canonical_bytes({"family": family, "record": record})).hexdigest()


def _envelope(family, record, canonical_program_key, source_key):
    envelope = {
        "canonical_program_key": canonical_program_key,
        "family": family,
        "signal": record,
        "signal_id": signal_id(family, record),
        "source_key": source_key,
    }
    if set(envelope) != set(SIGNAL_FIELDS):
        raise CorrelationError("signal envelope schema mismatch")
    return envelope


def _canonical_key(provider, key):
    """Only a reviewed provider may produce a canonical programme key.

    ``auto-onboarding`` is an onboarding label, not a provider, so a manifest
    carrying it yields no key at all rather than a plausible-looking one.
    """

    if provider not in visibility.PROVIDERS:
        return None
    if not isinstance(key, str) or not key:
        return None
    return visibility.subject_key(provider, key)


# ---------------------------------------------------------------- adapters


def from_observation_event(event):
    """An accepted scope/asset change, keyed by platform and programme key."""

    key = _canonical_key(event.get("platform"),
                         event.get("provider_program_key"))
    return _envelope(FAMILY_SCOPE, event, key, None)


def from_visibility_event(event):
    """A visibility change.  UNRESOLVED takes no part -- see ``correlate``."""

    return _envelope(FAMILY_VISIBILITY, event, event.get("subject_key"), None)


def from_source_delta(delta, *, canonical_program_key=None):
    """A technical source change.

    The manifest's own ``platform``/``program`` are an onboarding label today,
    so a caller that knows the provider mapping may supply the canonical key;
    without one the signal is carried unresolved rather than joined by
    resemblance.
    """

    key = canonical_program_key or _canonical_key(delta.get("platform"),
                                                  delta.get("program"))
    return _envelope(FAMILY_SOURCE, delta, key, delta.get("source_key"))


def from_surface_delta(delta, *, canonical_program_key=None):
    """An extracted surface change.

    Surfaces belong to a source, not to a programme, so this carries no key of
    its own.  It inherits one only from a technical source signal for the same
    ``source_key`` in the same cycle, which is a join on a 64-hex content
    address rather than on anything that merely looks alike.
    """

    return _envelope(FAMILY_SURFACE, delta, canonical_program_key,
                     delta.get("source_key"))


# -------------------------------------------------------------- correlation


def source_scope(source_key, fanout):
    """How many programmes name this source, if anybody has said."""

    if not source_key or not isinstance(fanout, dict) or source_key not in fanout:
        return SOURCE_FANOUT_UNKNOWN, None
    count = fanout[source_key]
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise CorrelationError("source fanout is not a count")
    return (SOURCE_PROGRAM_SPECIFIC if count == 1 else SOURCE_SHARED), count


def correlation_class(families):
    if len(families) < 2:
        raise CorrelationError("a correlation needs two families")
    if len(families) > 2:
        return CLASS_MULTI
    name = _PAIR_CLASS.get(frozenset(families))
    if name is None:
        raise CorrelationError("family pair has no reviewed class")
    return name


def correlate(signals, *, cycle, fanout=None):
    """Every correlation this evaluation supports, and nothing beyond it.

    The window is the cycle: the caller's own evaluation boundary, used because
    no family carries a clock and an invented timestamp would be invented
    evidence.  Signals from another cycle are simply not present here.
    """

    if not isinstance(cycle, str) or not cycle:
        raise CorrelationError("cycle identifier is not text")
    if not isinstance(signals, list) or len(signals) > MAX_SIGNALS:
        raise CorrelationError("signal set is unusable")

    excluded = {name: 0 for name in EXCLUDED_REASONS}
    usable = []
    inherited = {}
    for envelope in signals:
        if set(envelope) != set(SIGNAL_FIELDS):
            raise CorrelationError("signal envelope schema mismatch")
        if envelope["family"] == FAMILY_SOURCE and envelope["source_key"]:
            if envelope["canonical_program_key"]:
                # Every programme that names this source, not the first one
                # seen.  A shared page belongs to all of them, and picking one
                # would attribute a surface to whichever signal happened to be
                # ordered first.
                inherited.setdefault(envelope["source_key"], set()).add(
                    envelope["canonical_program_key"])

    for envelope in signals:
        family = envelope["family"]
        if family == FAMILY_VISIBILITY:
            record = envelope["signal"]
            if record.get("new_observation") == visibility.OBSERVED_UNRESOLVED:
                # A hold, a failed source or a failed join is our own gap.  It
                # is never positive evidence about a programme.
                excluded[EXCLUDED_UNRESOLVED_VISIBILITY] += 1
                continue
        key = envelope["canonical_program_key"]
        if key is None and family == FAMILY_SURFACE:
            owners = sorted(inherited.get(envelope["source_key"], ()))
            if owners:
                # One observation, attributed to every programme it concerns.
                # The fanout travels with each record so that N records are
                # readable as one page moving rather than N independent facts.
                for owner in owners:
                    usable.append(dict(envelope,
                                       canonical_program_key=owner))
                continue
        if key is None:
            excluded[EXCLUDED_NO_PROGRAM] += 1
            continue
        usable.append(envelope)

    grouped = {}
    for envelope in usable:
        # Keyed by signal id, so one observation is cited once however many
        # times it reached this programme -- a surface attributed to several
        # owners must not appear twice in any one of their records.
        grouped.setdefault(envelope["canonical_program_key"], {})[
            envelope["signal_id"]] = envelope

    records = []
    for key in sorted(grouped):
        members = sorted(grouped[key].values(),
                         key=lambda item: item["signal_id"])
        families = sorted({item["family"] for item in members})
        if len(families) < 2:
            continue
        keys = sorted({item["source_key"] for item in members
                       if item["source_key"]})
        scope, count = (source_scope(keys[0], fanout) if len(keys) == 1
                        else (SOURCE_FANOUT_UNKNOWN, None))
        name = correlation_class(families)
        identity = hashlib.sha256(_canonical_bytes({
            "canonical_program_key": key,
            "correlation_class": name,
            "cycle": cycle,
            "signal_ids": [item["signal_id"] for item in members],
        })).hexdigest()
        record = {
            "canonical_program_key": key,
            "correlation_class": name,
            "correlation_id": identity,
            "correlation_schema_version": CORRELATION_SCHEMA_VERSION,
            "cycle": cycle,
            "families": families,
            "signal_ids": [item["signal_id"] for item in members],
            # The whole underlying records travel with it: a reviewer has to be
            # able to reconstruct why this exists without another lookup.
            "signals": [item["signal"] for item in members],
            "source_fanout": count,
            "source_scope": scope,
            "temporal_relationship": TIME_UNAVAILABLE,
        }
        if set(record) != set(CORRELATION_FIELDS):
            raise CorrelationError("correlation schema mismatch")
        records.append(record)

    summary = {
        "correlations": len(records),
        "cycle": cycle,
        "excluded_by_reason": {name: excluded[name] for name in sorted(excluded)
                               if excluded[name]},
        "signals_excluded": sum(excluded.values()),
        "signals_seen": len(signals),
        "signals_usable": len(usable),
    }
    return sorted(records, key=lambda item: item["correlation_id"]), summary
