#!/usr/bin/env python3

"""What to look at first, and exactly why -- over correlated change evidence.

This ranks attention.  It is not severity, not exploitability, not a
probability that a bug exists and not a guess at a payout; none of those can be
derived from "a programme's scope moved and its changelog moved too", which is
the entire input.  The vocabulary is chosen so nothing downstream can quote a
band as if it were a finding.

The model is small, additive and integer on purpose.  Every point is attached
to a named component, the components sum to the total with nothing hidden, and
a reader who disagrees with the ranking can see precisely which sentence to
argue with.  Fractional weights would imply a precision this evidence does not
have.

The one idea worth stating carefully is **lineage**.  Two signals are not two
witnesses merely by being two records.  A source whose content changed and a
surface extracted *from that same content* are one observation seen at two
resolutions -- the surface says more exactly what moved, and says nothing
independent about whether it moved.  So convergence is scored across lineages,
never across signal count: provider-side movement plus public-source movement
is two independent witnesses, while source plus surface is one witness told in
more detail.

Shared sources are weighted down rather than counted up.  A generic page named
by thirty programmes produces thirty records when it moves once, and reading
that as thirty facts -- or as a stronger fact -- would be the clearest possible
way to invent intelligence out of a fan-out.  Fan-out size is deliberately not
read: three references and thirty references weigh the same, because both mean
"this page is not about one programme".

There is no recency component.  Phase M reports TIMESTAMPS_UNAVAILABLE because
not one input family carries a clock, and treating a cycle label as freshness
would be pretending otherwise.
"""

import hashlib
import json

import provider_account_visibility as visibility
import provider_signal_correlate as correlate


SCORE_SCHEMA_VERSION = 1

SCORE_MIN = 0
SCORE_MAX = 13

BAND_LOW = "LOW"
BAND_MEDIUM = "MEDIUM"
BAND_HIGH = "HIGH"
PRIORITY_BANDS = (BAND_HIGH, BAND_LOW, BAND_MEDIUM)
BAND_THRESHOLDS = ((8, BAND_HIGH), (4, BAND_MEDIUM), (0, BAND_LOW))

# Where a fact came from.  Two families of the same lineage are one witness.
LINEAGE_PROVIDER = "PROVIDER_LINEAGE"
LINEAGE_PUBLIC_SOURCE = "PUBLIC_SOURCE_LINEAGE"
LINEAGES = (LINEAGE_PROVIDER, LINEAGE_PUBLIC_SOURCE)

FAMILY_LINEAGE = {
    correlate.FAMILY_SCOPE: LINEAGE_PROVIDER,
    correlate.FAMILY_VISIBILITY: LINEAGE_PROVIDER,
    correlate.FAMILY_SOURCE: LINEAGE_PUBLIC_SOURCE,
    correlate.FAMILY_SURFACE: LINEAGE_PUBLIC_SOURCE,
}

# Every point this model can award, and what it is called when it does.
COMPONENT_SCOPE_MOVEMENT = "PROVIDER_SCOPE_MOVEMENT"
COMPONENT_VISIBILITY_INCREASE = "PROVIDER_VISIBILITY_COVERAGE_INCREASE"
COMPONENT_SOURCE_MOVEMENT = "PUBLIC_SOURCE_CONTENT_MOVEMENT"
COMPONENT_SOURCE_TITLE_ONLY = "PUBLIC_SOURCE_TITLE_ONLY"
COMPONENT_SURFACE_SPECIFICITY = "SURFACE_ADDED_SPECIFICITY"
COMPONENT_CONVERGENCE = "INDEPENDENT_LINEAGE_CONVERGENCE"
COMPONENT_PROGRAM_SPECIFIC = "PROGRAM_SPECIFIC_SOURCE"

# Recorded, weighed at nothing, and named so the zero is visible.
COMPONENT_SURFACE_REMOVED_CONTEXT = "SURFACE_REMOVED_CONTEXT"
COMPONENT_ACCESS_CLAIM_CONTEXT = "PROVIDER_ACCESS_CLAIM_CONTEXT"
COMPONENT_FANOUT_UNKNOWN = "SOURCE_FANOUT_UNKNOWN_NO_BONUS"
COMPONENT_SHARED_SOURCE = "SHARED_SOURCE_REDUCED_WEIGHT"
COMPONENT_VISIBILITY_UNRESOLVED = "VISIBILITY_UNRESOLVED_NO_CONTRIBUTION"

COMPONENT_CODES = (
    COMPONENT_ACCESS_CLAIM_CONTEXT,
    COMPONENT_CONVERGENCE,
    COMPONENT_FANOUT_UNKNOWN,
    COMPONENT_PROGRAM_SPECIFIC,
    COMPONENT_SCOPE_MOVEMENT,
    COMPONENT_SHARED_SOURCE,
    COMPONENT_SOURCE_MOVEMENT,
    COMPONENT_SOURCE_TITLE_ONLY,
    COMPONENT_SURFACE_REMOVED_CONTEXT,
    COMPONENT_SURFACE_SPECIFICITY,
    COMPONENT_VISIBILITY_INCREASE,
    COMPONENT_VISIBILITY_UNRESOLVED,
)

POINTS_SCOPE_MOVEMENT = 3
POINTS_VISIBILITY_INCREASE = 2
POINTS_SOURCE_MOVEMENT = 2
POINTS_SOURCE_MOVEMENT_SHARED = 1
POINTS_SOURCE_TITLE_ONLY = 1
POINTS_SURFACE_SPECIFICITY = 2
POINTS_CONVERGENCE = 3
POINTS_PROGRAM_SPECIFIC = 1

# Coverage answers that mean our two streams now see more than one of them did.
_COVERAGE_RANK = {
    visibility.OBSERVED_PUBLIC_ONLY: 1,
    visibility.OBSERVED_ACCOUNT_ONLY: 1,
    visibility.OBSERVED_BOTH: 2,
}

CONCRETE_SOURCE_CLASSES = ("CONTENT_CHANGED", "REDIRECT_CHANGED",
                           "STATUS_CHANGED")
TITLE_CLASS = "TITLE_CHANGED"

SCORE_FIELDS = (
    "canonical_program_key",
    "correlation_class",
    "correlation_id",
    "evidence_lineages",
    "priority_band",
    "priority_score",
    "score_components",
    "score_id",
    "score_schema_version",
    "source_scope",
)

COMPONENT_FIELDS = ("code", "detail", "points")

MAX_DETAIL_CHARS = 200


class OpportunityScoreError(ValueError):
    """One closed failure type.  An unexplainable score is not produced."""


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _component(code, points, detail):
    if code not in COMPONENT_CODES:
        raise OpportunityScoreError("score component is not reviewed")
    if not isinstance(points, int) or isinstance(points, bool):
        raise OpportunityScoreError("score component points are not an integer")
    row = {"code": code, "detail": detail[:MAX_DETAIL_CHARS], "points": points}
    if set(row) != set(COMPONENT_FIELDS):
        raise OpportunityScoreError("score component schema mismatch")
    return row


def band_for(score):
    for threshold, name in BAND_THRESHOLDS:
        if score >= threshold:
            return name
    raise OpportunityScoreError("score is below every band")


def _by_family(record):
    grouped = {name: [] for name in correlate.FAMILIES}
    for signal in record["signals"]:
        family = _family_of(signal)
        if family is None:
            raise OpportunityScoreError("correlated signal is unrecognised")
        grouped[family].append(signal)
    return grouped


def _family_of(signal):
    if "assets_added_count" in signal:
        return correlate.FAMILY_SCOPE
    if "new_observation" in signal:
        return correlate.FAMILY_VISIBILITY
    if "change_classes" in signal:
        return correlate.FAMILY_SOURCE
    if "surface_type" in signal:
        return correlate.FAMILY_SURFACE
    return None


def score(record):
    """One correlation, one explainable ranking.  Pure; reads nothing."""

    if not isinstance(record, dict) or set(record) != set(
            correlate.CORRELATION_FIELDS):
        raise OpportunityScoreError("correlation schema mismatch")
    grouped = _by_family(record)
    shared = record["source_scope"] == correlate.SOURCE_SHARED
    components = []

    scope_moved = [s for s in grouped[correlate.FAMILY_SCOPE]
                   if s.get("assets_added_count") or s.get("assets_removed_count")]
    if scope_moved:
        components.append(_component(
            COMPONENT_SCOPE_MOVEMENT, POINTS_SCOPE_MOVEMENT,
            "the provider's accepted asset set moved"))

    increases = [s for s in grouped[correlate.FAMILY_VISIBILITY]
                 if _coverage_increased(s)]
    unresolved = [s for s in grouped[correlate.FAMILY_VISIBILITY]
                  if s.get("new_observation") == visibility.OBSERVED_UNRESOLVED]
    if increases:
        components.append(_component(
            COMPONENT_VISIBILITY_INCREASE, POINTS_VISIBILITY_INCREASE,
            "both streams now see this programme where one did not"))
    if unresolved:
        components.append(_component(
            COMPONENT_VISIBILITY_UNRESOLVED, 0,
            "a hold or an unusable source is our gap, not the provider's"))
    claims = [s for s in grouped[correlate.FAMILY_VISIBILITY]
              if s.get("new_access_claim") not in (None,
                                                   visibility.ACCESS_UNDETERMINED)]
    if claims:
        components.append(_component(
            COMPONENT_ACCESS_CLAIM_CONTEXT, 0,
            "the provider states an access class; context, not opportunity"))

    concrete = [s for s in grouped[correlate.FAMILY_SOURCE]
                if any(name in CONCRETE_SOURCE_CLASSES
                       for name in s.get("change_classes", ()))]
    title_only = [s for s in grouped[correlate.FAMILY_SOURCE]
                  if list(s.get("change_classes", ())) == [TITLE_CLASS]]
    if concrete:
        components.append(_component(
            COMPONENT_SOURCE_MOVEMENT,
            POINTS_SOURCE_MOVEMENT_SHARED if shared else POINTS_SOURCE_MOVEMENT,
            "an approved public source moved"))
    elif title_only:
        components.append(_component(
            COMPONENT_SOURCE_TITLE_ONLY, POINTS_SOURCE_TITLE_ONLY,
            "only the source title moved"))

    added = [s for s in grouped[correlate.FAMILY_SURFACE]
             if s.get("delta_type") == "SURFACE_ADDED"]
    removed = [s for s in grouped[correlate.FAMILY_SURFACE]
               if s.get("delta_type") == "SURFACE_REMOVED"]
    if added:
        # Specificity, never a second witness: this was extracted from the very
        # content the source signal is about.
        components.append(_component(
            COMPONENT_SURFACE_SPECIFICITY, POINTS_SURFACE_SPECIFICITY,
            "the changed content mentions something it did not mention before"))
    if removed:
        components.append(_component(
            COMPONENT_SURFACE_REMOVED_CONTEXT, 0,
            "the content stopped mentioning something; context only"))

    lineages = sorted({FAMILY_LINEAGE[name] for name in correlate.FAMILIES
                       if grouped[name]})
    if len(lineages) > 1:
        components.append(_component(
            COMPONENT_CONVERGENCE, POINTS_CONVERGENCE,
            "provider-side and public-source evidence agree independently"))

    if record["source_scope"] == correlate.SOURCE_PROGRAM_SPECIFIC:
        components.append(_component(
            COMPONENT_PROGRAM_SPECIFIC, POINTS_PROGRAM_SPECIFIC,
            "the source belongs to this programme alone"))
    elif shared:
        # Weighed down above, and named here so the reduction is visible.  The
        # fan-out size is deliberately not read.
        components.append(_component(
            COMPONENT_SHARED_SOURCE, 0,
            "the source is shared; its movement is not about one programme"))
    elif record["source_scope"] == correlate.SOURCE_FANOUT_UNKNOWN and (
            grouped[correlate.FAMILY_SOURCE] or grouped[correlate.FAMILY_SURFACE]):
        components.append(_component(
            COMPONENT_FANOUT_UNKNOWN, 0,
            "nobody has said how many programmes name this source"))

    components.sort(key=lambda item: item["code"])
    total = sum(item["points"] for item in components)
    if not SCORE_MIN <= total <= SCORE_MAX:
        raise OpportunityScoreError("score left its declared range")
    document = {
        "canonical_program_key": record["canonical_program_key"],
        "correlation_class": record["correlation_class"],
        "correlation_id": record["correlation_id"],
        "evidence_lineages": lineages,
        "priority_band": band_for(total),
        "priority_score": total,
        "score_components": components,
        "score_id": hashlib.sha256(_canonical_bytes({
            "components": components,
            "correlation_id": record["correlation_id"],
            "priority_score": total,
        })).hexdigest(),
        "score_schema_version": SCORE_SCHEMA_VERSION,
        "source_scope": record["source_scope"],
    }
    if set(document) != set(SCORE_FIELDS):
        raise OpportunityScoreError("score schema mismatch")
    return document


def _coverage_increased(signal):
    before = _COVERAGE_RANK.get(signal.get("previous_observation"))
    after = _COVERAGE_RANK.get(signal.get("new_observation"))
    if before is None or after is None:
        return False
    return after > before


def score_all(records):
    """Every correlation ranked, highest attention first, ties by identity."""

    if not isinstance(records, list):
        raise OpportunityScoreError("correlation records are not a list")
    scored = [score(record) for record in records]
    return sorted(scored, key=lambda item: (-item["priority_score"],
                                            item["correlation_id"]))


def explain(document):
    """The total, rebuilt from its parts.  If it does not add up, it is wrong."""

    if set(document) != set(SCORE_FIELDS):
        raise OpportunityScoreError("score schema mismatch")
    total = sum(item["points"] for item in document["score_components"])
    if total != document["priority_score"]:
        raise OpportunityScoreError("score does not equal its explanation")
    return {"components": [(item["code"], item["points"])
                           for item in document["score_components"]],
            "priority_band": document["priority_band"],
            "total": total}
