#!/usr/bin/env python3

"""One bounded event family for account visibility, and its message.

A sibling of ``provider_observation_event`` rather than an addition to it, and
the reason is its input.  That module turns an *accepted delta* into asset
movement: it is fed by ``provider_observation_delta``, which compares accepted
view N against N+1 of the same source and says so in its own docstring --
"never one provider against another".  Visibility is the opposite shape: a
comparison across two streams, sometimes across two providers, carrying no
assets at all.  Widening that module's twelve asset-shaped fields to hold
observation classes and provider claims would leave three of its four event
types carrying fields that mean nothing to them.

So the conventions are followed and the contract is not.  Schema version, a
closed field tuple, one pure function, a bounded message, no transport, no
state, no clock -- exactly the shape of every other event and renderer in this
project, each of which already belongs to one semantic concern rather than to
a universal event module.

One family, ``PROGRAM_VISIBILITY_CHANGED``, carrying both sides of the move.
Splitting it per value would multiply types without adding meaning, and the
consumer has to read both states anyway to know what happened.

The rendering rule that matters: an access claim is what the provider said,
and the text says so every time.  ACCOUNT_ONLY is a statement about our two
streams and never about policy, so nothing here may render it as private,
restricted, or confirmed anything.
"""

import provider_account_visibility as semantics
import provider_visibility_state as state


EVENT_SCHEMA_VERSION = 1

EVENT_VISIBILITY_CHANGED = "PROGRAM_VISIBILITY_CHANGED"
EVENT_TYPES = (EVENT_VISIBILITY_CHANGED,)

# One bounded message per event, on the same budget the observation events use.
MAX_MESSAGE_CHARS = 3500
MAX_VALUE_CHARS = 160

EVENT_FIELDS = (
    "access_evidence_field",
    "canonical_program_key",
    "event_schema_version",
    "event_type",
    "new_access_claim",
    "new_access_evidence",
    "new_observation",
    "new_unresolved_reason",
    "previous_access_claim",
    "previous_access_evidence",
    "previous_observation",
    "previous_unresolved_reason",
    "provider",
    "subject_key",
)

# What each side of the move means to a reader.  Observation words describe our
# coverage; claim words describe the provider's own statement, and the two
# vocabularies are deliberately not interchangeable.
OBSERVATION_TEXT = {
    semantics.OBSERVED_BOTH: "seen by both the public and the account view",
    semantics.OBSERVED_PUBLIC_ONLY: "seen only by the public view",
    semantics.OBSERVED_ACCOUNT_ONLY: "seen only by the account view",
    semantics.OBSERVED_UNRESOLVED: "not comparable",
}

REASON_TEXT = {
    semantics.UNRESOLVED_PUBLIC_LOCAL_HOLD:
        "our own normalizer held the public row",
    semantics.UNRESOLVED_PUBLIC_UNHEALTHY: "the public source was unusable",
    semantics.UNRESOLVED_ACCOUNT_UNHEALTHY: "the account source was unusable",
    semantics.UNRESOLVED_BOTH_UNHEALTHY: "neither source was usable",
    semantics.UNRESOLVED_JOIN_FAILED: "the canonical join failed",
}

CLAIM_TEXT = {
    semantics.ACCESS_PUBLIC: "public",
    semantics.ACCESS_PRIVATE: "private",
    semantics.ACCESS_INVITE_ONLY: "invite only",
    semantics.ACCESS_APPLICATION: "application required",
    semantics.ACCESS_REGISTERED: "registration required",
    semantics.ACCESS_UNDETERMINED: None,
}


class VisibilityEventError(ValueError):
    """One closed failure type for every event refusal."""


def _truncate(value, limit=MAX_VALUE_CHARS):
    if value is None:
        return None
    text = value if isinstance(value, str) else json_safe(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def json_safe(value):
    """Evidence is provider-controlled; render it as text, never as code."""

    return str(value)


def build_events(transitions):
    """One event per genuine move, in a stable order.  Pure; stores nothing."""

    if not isinstance(transitions, list):
        raise VisibilityEventError("transitions are not a list")
    events = []
    for move in transitions:
        if not isinstance(move, dict) or "current" not in move:
            raise VisibilityEventError("transition is malformed")
        current = move["current"]
        previous = move["previous"]
        if previous is None:
            # A first sighting is a baseline, not a change.  The state layer
            # already declines to report one; refusing here too means no
            # caller can turn a first run into a flood of announcements.
            raise VisibilityEventError("a baseline is not a visibility change")
        if set(current) != set(state.STATE_FIELDS):
            raise VisibilityEventError("transition state schema mismatch")
        event = {
            "access_evidence_field": current["access_evidence_field"],
            "canonical_program_key": current["canonical_program_key"],
            "event_schema_version": EVENT_SCHEMA_VERSION,
            "event_type": EVENT_VISIBILITY_CHANGED,
            "new_access_claim": current["access_claim"],
            "new_access_evidence": _truncate(current["access_evidence"]),
            "new_observation": current["observation"],
            "new_unresolved_reason": current["unresolved_reason"],
            "previous_access_claim": previous["access_claim"],
            "previous_access_evidence": _truncate(previous["access_evidence"]),
            "previous_observation": previous["observation"],
            "previous_unresolved_reason": previous["unresolved_reason"],
            "provider": current["provider"],
            "subject_key": current["subject_key"],
        }
        if set(event) != set(EVENT_FIELDS):
            raise VisibilityEventError("visibility event schema mismatch")
        events.append(event)
    return sorted(events, key=lambda item: item["subject_key"])


def _observation_line(observation, reason):
    text = OBSERVATION_TEXT.get(observation)
    if text is None:
        raise VisibilityEventError("observation class is unreviewed")
    if observation != semantics.OBSERVED_UNRESOLVED:
        return text
    explanation = REASON_TEXT.get(reason)
    if explanation is None:
        raise VisibilityEventError("unresolved reason is unreviewed")
    return f"{text} — {explanation}"


def _claim_line(claim, evidence, field):
    """Always attributed, never asserted.

    The provider said it, we wrote it down, and the sentence keeps saying so.
    """

    if claim not in semantics.ACCESS_CLAIMS:
        raise VisibilityEventError("access claim is unreviewed")
    if claim == semantics.ACCESS_UNDETERMINED:
        return "the provider states no access class"
    return (f"the provider states {CLAIM_TEXT[claim]} "
            f"({field}={_truncate(evidence)})")


def render_event(event):
    """One bounded message.  No secrets, no credentials, no claim of proof."""

    if not isinstance(event, dict) or set(event) != set(EVENT_FIELDS):
        raise VisibilityEventError("visibility event schema mismatch")
    if event["event_type"] not in EVENT_TYPES:
        raise VisibilityEventError("event type is unsupported")
    lines = [
        f"[VISIBILITY CHANGED] {event['provider']} — "
        f"{_truncate(event['canonical_program_key'])}",
        "",
        "Coverage: "
        + _observation_line(event["previous_observation"],
                            event["previous_unresolved_reason"])
        + " → "
        + _observation_line(event["new_observation"],
                            event["new_unresolved_reason"]),
    ]
    if event["previous_access_claim"] != event["new_access_claim"]:
        lines.append(
            "Access: "
            + _claim_line(event["previous_access_claim"],
                          event["previous_access_evidence"],
                          event["access_evidence_field"])
            + " → "
            + _claim_line(event["new_access_claim"],
                          event["new_access_evidence"],
                          event["access_evidence_field"]))
    else:
        lines.append("Access: " + _claim_line(event["new_access_claim"],
                                              event["new_access_evidence"],
                                              event["access_evidence_field"]))
    lines.append("")
    lines.append("Coverage describes which of our streams saw this programme. "
                 "It is not a statement about who may take part.")
    message = "\n".join(lines)
    if len(message) > MAX_MESSAGE_CHARS:
        message = message[: MAX_MESSAGE_CHARS - 1] + "…"
    return message
