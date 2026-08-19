#!/usr/bin/env python3

"""Intigriti semantic scope change: observability, delta, occurrence.

The soak settled the argument this layer had to be designed around.  Over 320
comparable observations, six scope changes happened; the activity feed reported
two of them, the scope ``versionId`` moved for two, and the other four were
found by nothing except fetching the scope again and comparing it.  All three
provider signals are falsified as complete oracles, which fixes the shape of
this file:

    signals choose WHEN to inspect.  Semantic comparison decides WHAT changed.

A signal is provenance attached to a fact.  It is never the fact.  Nothing here
can turn an activity, a version bump or a catalog edit into a scope change, and
nothing here can conclude "unchanged" from their silence -- four times out of
six that silence was wrong.

There is a second layer of the same idea, forced by the evidence we could not
get.  The scope digest is computed over the whole provider artifact, and half
of all assets carry a free-text description, so a digest change may be nothing
but prose churn.  We cannot measure how often, because the shadow overwrites
each scope in place and no historical revision survives -- so the six observed
changes cannot be classified after the fact.  Rather than guess, or split the
digest speculatively, the digest is demoted to exactly what it can honestly be:
a cheap trigger saying "something in this artifact moved".  The delta below is
the authority on whether anything *actionable* moved, and it separates
targeting semantics from descriptive text so a reworded paragraph cannot
become an alert.

Observability is modelled explicitly rather than collapsed into presence.  A
programme whose scope we have never read is not a programme with no assets; a
programme that answers 403 today has not removed anything; and a 403 is not a
disappearance.  Thirty-one programmes answered access-denied during the soak
and the honest description of them is exactly that -- access denied under the
current account and API context during the cycles we observed.  Whether that is
permanent, and why, is not something we have evidence for, so no state name
here claims it.
"""

import hashlib
import json
import re

import provider_delivery_gate as gate


ALERT_SCHEMA_VERSION = 1

PROVIDER = "intigriti"

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

# --------------------------------------------------------------- observability

# How much we can currently see of a programme's scope.  Deliberately separate
# from the provider's confidentiality class and from presence: a programme can
# be Public and denied, or ACCOUNT_ONLY and perfectly readable.
ACCESS_NEVER_OBSERVED = "NEVER_OBSERVED"
ACCESS_READABLE = "READABLE"
ACCESS_DENIED = "CURRENTLY_DENIED"
ACCESS_SOURCE_FAILED = "SOURCE_FAILED"
ACCESS_STATES = (
    ACCESS_DENIED,
    ACCESS_NEVER_OBSERVED,
    ACCESS_READABLE,
    ACCESS_SOURCE_FAILED,
)

# Observability movement is its own fact class.  It is recorded, and it is not
# an asset change: a programme becoming readable did not add its assets to the
# internet, and one becoming unreadable did not remove them.
OBS_BASELINED = "SCOPE_BASELINED"
OBS_DENIED = "SCOPE_ACCESS_DENIED"
OBS_REGAINED = "SCOPE_ACCESS_REGAINED"
OBS_UNCHANGED = "SCOPE_OBSERVABILITY_UNCHANGED"
OBSERVABILITY_EVENTS = (OBS_BASELINED, OBS_DENIED, OBS_REGAINED, OBS_UNCHANGED)

# What a single observation attempt returned.
OUTCOME_READABLE = "READABLE"
OUTCOME_DENIED = "ACCESS_DENIED"
OUTCOME_FAILED = "SOURCE_FAILED"
OUTCOMES = (OUTCOME_DENIED, OUTCOME_FAILED, OUTCOME_READABLE)

# ---------------------------------------------------------------------- delta

# Targeting semantics: what an asset *is* and whether it is in play.
DELTA_ADDED = "ASSET_ADDED"
DELTA_REMOVED = "ASSET_REMOVED"
DELTA_STATUS_CHANGED = "ASSET_SCOPE_STATUS_CHANGED"
DELTA_TYPE_CHANGED = "ASSET_TYPE_CHANGED"
DELTA_VALUE_CHANGED = "ASSET_VALUE_CHANGED"
DELTA_TIER_CHANGED = "ASSET_TIER_CHANGED"

# A tier move where one side is a tier whose meaning the provider has never
# published.  It is a real provider change and it is *not* a statement that the
# target entered or left scope -- saying either would be inventing the meaning
# of Tier 4 and Tier 5.  It stays actionable, because the alternative is
# silently swallowing what might be a removal.
DELTA_TIER_UNRESOLVED = "ASSET_TIER_CHANGED_SEMANTICS_UNRESOLVED"

# Statuses we can reason about.  Anything else is a tier we cannot interpret.
SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"
KNOWN_SCOPE_STATUSES = (SCOPE_IN, SCOPE_OUT)

# What one transition did to the in/out answer for its target.  The delta
# already decides this and used to throw it away at the occurrence boundary:
# an interpretable tier move and an uninterpretable one both arrived as a tier
# fact carrying two tier strings, so the only honest thing a reader could be
# told was "unknown" -- including for moves the comparison had positively
# resolved.  Carrying the answer is the whole point of this field, and it
# exists so nothing downstream ever has to guess scope from a tier name.
SCOPE_EFFECT_ENTERED = "entered_scope"
SCOPE_EFFECT_LEFT = "left_scope"
SCOPE_EFFECT_UNCHANGED = "unchanged"
SCOPE_EFFECT_UNRESOLVED = "unresolved"
# A record appearing or vanishing is not a movement of an answer: there was no
# previous answer, or there is no current one.  Saying "unchanged" there would
# be a claim; saying nothing at all would leave the field's absence to mean two
# different things.
SCOPE_EFFECT_NOT_APPLICABLE = "not_applicable"
SCOPE_EFFECTS = (
    SCOPE_EFFECT_ENTERED,
    SCOPE_EFFECT_LEFT,
    SCOPE_EFFECT_NOT_APPLICABLE,
    SCOPE_EFFECT_UNCHANGED,
    SCOPE_EFFECT_UNRESOLVED,
)

TARGETING_DELTAS = (
    DELTA_ADDED,
    DELTA_REMOVED,
    DELTA_STATUS_CHANGED,
    DELTA_TIER_CHANGED,
    DELTA_TIER_UNRESOLVED,
    DELTA_TYPE_CHANGED,
    DELTA_VALUE_CHANGED,
)

# Descriptive text: real provider content, carried and diffed, but never on its
# own a reason to wake somebody up.  Fifty per cent of observed assets carry a
# description, so treating prose as a scope change would be the loudest and
# least useful signal we could build.
DELTA_DESCRIPTION_CHANGED = "ASSET_DESCRIPTION_CHANGED"
DELTA_SKILLS_CHANGED = "ASSET_REQUIRED_SKILLS_CHANGED"
DESCRIPTIVE_DELTAS = (DELTA_DESCRIPTION_CHANGED, DELTA_SKILLS_CHANGED)

DELTA_CLASSES = tuple(sorted(TARGETING_DELTAS + DESCRIPTIVE_DELTAS))

# Provider asset ids are unique inside every snapshot we hold -- 2564 assets,
# 2564 distinct ids, none shared between programmes -- which makes them look
# like the obvious identity.  They are not used as one: no two revisions of a
# programme have ever been compared, so "the id survives an edit" is untested,
# and an identity resting on an untested assumption turns a re-issued id into a
# phantom removal.  The id is kept as evidence instead: ``id_reissue_suspected``
# counts targets that stayed put while their id moved, which is the measurement
# that would settle the question.

# ----------------------------------------------------------------- occurrence

FACT_ASSET_ADDED = "ASSET_ADDED"
FACT_ASSET_REMOVED = "ASSET_REMOVED"
FACT_ASSET_STATUS_CHANGED = "ASSET_SCOPE_STATUS_CHANGED"
# A tier move is durable too: it is the only way a change touching an
# uninterpretable tier can reach the delivery gate and be deduplicated instead
# of being re-alerted on every rotation pass.
FACT_ASSET_TIER_CHANGED = "ASSET_TIER_CHANGED"
FACT_TYPES = (FACT_ASSET_ADDED, FACT_ASSET_REMOVED, FACT_ASSET_STATUS_CHANGED,
              FACT_ASSET_TIER_CHANGED)

# Programme presence is a different subject class entirely and needs a healthy
# account catalog to move at all.
FACT_PROGRAM_DISAPPEARED = "PROGRAM_PRESENCE_REMOVAL_CANDIDATE"

MAX_LISTED_ASSETS = 15


class IntigritiAlertError(ValueError):
    """One closed failure type.  Nothing ambiguous becomes a fact."""


def _canonical(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(document):
    return hashlib.sha256(_canonical(document)).hexdigest()


def canonical_program_key(program_id):
    if not isinstance(program_id, str) or not UUID_RE.match(program_id):
        raise IntigritiAlertError("program identity is malformed")
    return f"{PROVIDER}:{program_id}"


# --------------------------------------------------------------- observability


def initial_program_state(program_id):
    """A programme we are account-visible on and have never read."""

    return {
        "access_state": ACCESS_NEVER_OBSERVED,
        "last_readable_digest": None,
        "last_readable_version_id": None,
        "program_key": canonical_program_key(program_id),
        "readable_observations": 0,
    }


def apply_observation(state, outcome, *, scope=None):
    """Fold one observation into a programme's observability state.

    Four rules, each of which exists because its opposite would invent a fact:

    * a first readable scope is a BASELINE, never a set of additions -- the
      assets were there before we could see them and nobody added them;
    * a denial preserves the last readable scope untouched, because "we were
      refused" is not "the targets are gone";
    * a denial never becomes a disappearance, which requires the catalog;
    * a source failure changes nothing at all, since our own outage is not an
      observation of the provider.
    """

    if outcome not in OUTCOMES:
        raise IntigritiAlertError("observation outcome is unsupported")
    if state["access_state"] not in ACCESS_STATES:
        raise IntigritiAlertError("access state is unsupported")
    moved = dict(state)

    if outcome == OUTCOME_FAILED:
        # Our failure is not the provider's answer.  Record it without
        # disturbing anything we previously learned.
        moved["access_state"] = (
            ACCESS_SOURCE_FAILED if state["access_state"] == ACCESS_NEVER_OBSERVED
            else state["access_state"]
        )
        return moved, OBS_UNCHANGED

    if outcome == OUTCOME_DENIED:
        previous = state["access_state"]
        moved["access_state"] = ACCESS_DENIED
        # Whatever we last read stays exactly where it is.
        if previous == ACCESS_READABLE:
            return moved, OBS_DENIED
        return moved, OBS_UNCHANGED

    if scope is None:
        raise IntigritiAlertError("a readable observation needs a scope")
    previous = state["access_state"]
    had_readable = state["last_readable_digest"] is not None
    moved["access_state"] = ACCESS_READABLE
    moved["last_readable_digest"] = scope["semantic_sha256"]
    moved["last_readable_version_id"] = scope["scope_version_id"]
    moved["readable_observations"] = state["readable_observations"] + 1
    if not had_readable:
        # First readable scope ever: baseline, no additions.
        return moved, OBS_BASELINED
    if previous == ACCESS_DENIED:
        # Readable again.  The caller must now compare against the last
        # readable scope: real changes can have happened while we were locked
        # out, and they are changes, not a baseline.
        return moved, OBS_REGAINED
    return moved, OBS_UNCHANGED


def program_presence_removal_candidate(*, was_account_visible, catalog_healthy,
                                       present_in_catalog):
    """Disappearance needs a healthy catalog that positively lacks the id.

    A 403 from a programme's detail endpoint is not this.  An account source
    failure is not this.  The mirror not carrying the programme is certainly not
    this -- the mirror is missing 85 of 218 by construction.
    """

    if not was_account_visible:
        return False
    if not catalog_healthy:
        return False
    return not present_in_catalog


# ---------------------------------------------------------------------- delta


def asset_semantic_key(asset):
    """What makes an asset the same target: its type and its value.

    Chosen over the provider's asset id on purpose.  The ids are unique inside
    every snapshot we hold and never shared between programmes, which makes
    them attractive -- but no two revisions of one programme have ever been
    compared, so "the id survives an edit" is untested.  Identity that depends
    on an untested assumption would turn a re-issued id into a phantom
    removal-plus-addition of a target that never moved.  The id is still used,
    below, to *recognise* an edited asset; it is not what makes it the same one.
    """

    return (asset["provider_asset_type"], asset["raw_value"])


def _subject_map(scope):
    """Targets, not rows.  A programme listing one target twice has one target.

    The real corpus forced this: across 2564 stored assets, 12 share a
    ``(programme, type, value)`` key with another row of the same programme.
    The collector allows that -- it only refuses rows that disagree about
    in/out -- so a row-by-row diff would report ``ASSET_REMOVED`` when one of a
    pair of identical rows disappears, for a target that is still fully in
    scope.  Folding rows into targets first makes that impossible, and it is
    the same unit the occurrence layer keys on.
    """

    subjects = {}
    for asset in scope["assets"]:
        key = asset_semantic_key(asset)
        entry = subjects.get(key)
        if entry is None:
            entry = subjects[key] = {
                "descriptions": set(),
                "ids": set(),
                "rows": 0,
                "skills": set(),
                "status": asset["scope_status_provisional"],
                "tiers": set(),
            }
        elif entry["status"] != asset["scope_status_provisional"]:
            # The collector already refuses a programme whose rows disagree
            # about in/out, so this cannot arrive from a valid artifact.  It is
            # enforced here too rather than assumed: taking whichever row came
            # first would silently decide whether a target is in scope.
            raise IntigritiAlertError(
                "duplicate rows disagree about in/out for one target")
        entry["descriptions"].add(asset["description"])
        entry["ids"].add(asset["provider_asset_id"])
        entry["rows"] += 1
        entry["skills"].add(tuple(asset["required_skills"]))
        # The complete targeting state, not a representative row: four of the
        # eight duplicate groups in the real corpus carry three different tiers
        # for one target, so a single value would discard provider semantics.
        entry["tiers"].add(asset["provider_tier"])
    return subjects


TARGETING_DIGEST_VERSION = 1


def targeting_digest(scope):
    """Deterministic digest of targeting semantics, and nothing else.

    The stored artifact's ``semantic_sha256`` covers the whole provider
    document, which makes it a faithful storage-change detector and a bad
    scope-change oracle: every one of the seven genuinely retained revision
    pairs changed it, and every one of them was a programme flipping between
    Suspended and Open with byte-identical assets.  Programmes oscillate --
    five went to Open, two to Suspended -- so that noise is not a one-off.

    This carries only what can change what is worth testing: the target set,
    each target's effective in/out answer, and its complete tier set.  Programme
    status, confidentiality, handle, descriptions, required skills, the
    provider's revision id and timestamp, and the provider asset ids are all
    excluded -- the ids because they are evidence about identity stability, not
    identity itself.

    It is built from ``_subject_map``, the same aggregation the delta uses, so
    there is one implementation of semantic truth rather than two that can
    drift apart.
    """

    subjects = _subject_map(scope)
    body = []
    for key in sorted(subjects):
        entry = subjects[key]
        body.append({
            "asset_type": key[0],
            # The literal provider tiers, whole: Tier 4 -> Tier 5 is a real
            # provider change even though neither side means anything to us.
            "provider_tiers": sorted(entry["tiers"],
                                     key=lambda tier: (tier is None, tier or "")),
            "scope_status_provisional": entry["status"],
            "value": key[1],
        })
    return _digest({
        "provider": PROVIDER,
        "subjects": body,
        "targeting_digest_version": TARGETING_DIGEST_VERSION,
    })


def targeting_changed(previous_scope, current_scope):
    return targeting_digest(previous_scope) != targeting_digest(current_scope)


# How a changed artifact is accounted for.  The last one matters most: an
# artifact that moved for a reason no comparator can name is the signal that
# something is being carried that nobody is comparing.
EXPLAINED_TARGETING = "artifact_changed_targeting_explained"
EXPLAINED_DESCRIPTIVE = "artifact_changed_descriptive_only"
EXPLAINED_METADATA = "artifact_changed_program_metadata_only"
EXPLAINED_MIXED = "artifact_changed_mixed"
EXPLAINED_UNEXPLAINED = "artifact_changed_unexplained"
EXPLANATIONS = (
    EXPLAINED_DESCRIPTIVE,
    EXPLAINED_METADATA,
    EXPLAINED_MIXED,
    EXPLAINED_TARGETING,
    EXPLAINED_UNEXPLAINED,
)

# Programme-level fields the scope artifact carries beside its assets.
ARTIFACT_METADATA_FIELDS = ("confidentiality_level", "handle", "status")


def explain_artifact_change(previous_scope, current_scope, delta=None):
    """Name what moved in a changed artifact, or admit that nothing does."""

    delta = delta if delta is not None else compute_delta(previous_scope,
                                                          current_scope)
    if not delta["digest_changed"]:
        return None
    targeting = delta["targeting_change_count"] > 0
    descriptive = delta["descriptive_change_count"] > 0
    metadata = [field for field in ARTIFACT_METADATA_FIELDS
                if previous_scope.get(field) != current_scope.get(field)]
    if targeting and (descriptive or metadata):
        return EXPLAINED_MIXED
    if targeting:
        return EXPLAINED_TARGETING
    if descriptive and metadata:
        return EXPLAINED_MIXED
    if descriptive:
        return EXPLAINED_DESCRIPTIVE
    if metadata:
        return EXPLAINED_METADATA
    return EXPLAINED_UNEXPLAINED


def consistency(previous_scope, current_scope):
    """The targeting digest and the delta must agree, or something is wrong.

    They are computed from the same subject map by design, so a disagreement
    is not a tuning problem -- it means one of them is lying about semantics,
    and the delta stays the alert authority either way.
    """

    delta = compute_delta(previous_scope, current_scope)
    digest_moved = targeting_changed(previous_scope, current_scope)
    actionable = is_actionable(delta)
    return {
        "actionable_delta": actionable,
        "agree": digest_moved == actionable,
        "artifact_changed": delta["digest_changed"],
        "explanation": explain_artifact_change(previous_scope, current_scope,
                                               delta),
        "targeting_digest_changed": digest_moved,
    }


def compute_delta(previous_scope, current_scope):
    """Exactly what changed between two readable provider-native scopes.

    The digest only says the artifact moved.  This says whether anything that
    can change what is worth testing moved, and keeps that strictly apart from
    descriptive prose.
    """

    for scope in (previous_scope, current_scope):
        if not isinstance(scope, dict) or "assets" not in scope:
            raise IntigritiAlertError("scope artifact is malformed")
    if previous_scope["program_id"] != current_scope["program_id"]:
        raise IntigritiAlertError("scopes describe different programmes")

    before = _subject_map(previous_scope)
    after = _subject_map(current_scope)
    gone = sorted(set(before) - set(after))
    arrived = sorted(set(after) - set(before))
    common = sorted(set(before) & set(after))

    # A target that left and one that arrived sharing a provider asset id is
    # one target that was edited, not two events -- worth saying so in the
    # alert text.  The durable facts still decompose into the old subject
    # leaving and the new one arriving, because the subject *is* type+value.
    owner = {}
    for key in gone:
        for identity in before[key]["ids"]:
            owner.setdefault(identity, key)
    edited = {}
    for key in arrived:
        for identity in after[key]["ids"]:
            if identity in owner and owner[identity] not in edited.values():
                edited[key] = owner[identity]
                break

    changes = []
    for key in arrived:
        if key in edited:
            old_key = edited[key]
            klass = (DELTA_TYPE_CHANGED if old_key[0] != key[0]
                     else DELTA_VALUE_CHANGED)
            changes.append(_change(klass, old_key, before[old_key], key,
                                   after[key]))
        else:
            changes.append(_change(DELTA_ADDED, None, None, key, after[key]))
    for key in gone:
        if key in edited.values():
            continue
        changes.append(_change(DELTA_REMOVED, key, before[key], None, None))

    id_reissued = 0
    for key in common:
        old, new = before[key], after[key]
        if old["ids"] != new["ids"]:
            id_reissued += 1
        if old["status"] != new["status"]:
            both_known = all(status in KNOWN_SCOPE_STATUSES
                             for status in (old["status"], new["status"]))
            # Only claim a scope entry or exit when both sides mean something.
            # Tier 4 and Tier 5 exist in the corpus (119 and 50 assets) and the
            # provider publishes no meaning for them, so a move touching one is
            # reported as a tier change whose consequence is unknown.
            changes.append(_change(
                DELTA_STATUS_CHANGED if both_known else DELTA_TIER_UNRESOLVED,
                key, old, key, new))
        elif old["tiers"] != new["tiers"]:
            # Same in/out answer, different tier.  If that answer is one we can
            # interpret, the bounty moved and the target did not leave.  If it
            # is not -- Tier 4 to Tier 5, where both sides mean nothing to us --
            # then "the status did not change" is an artefact of both sides
            # being unreadable, not evidence that the scope effect is nil.
            interpretable = all(status in KNOWN_SCOPE_STATUSES
                                for status in (old["status"], new["status"]))
            changes.append(_change(
                DELTA_TIER_CHANGED if interpretable else DELTA_TIER_UNRESOLVED,
                key, old, key, new))
        if old["descriptions"] != new["descriptions"]:
            changes.append(_change(DELTA_DESCRIPTION_CHANGED, key, old, key, new))
        if old["skills"] != new["skills"]:
            changes.append(_change(DELTA_SKILLS_CHANGED, key, old, key, new))

    targeting = [c for c in changes if c["delta_class"] in TARGETING_DELTAS]
    descriptive = [c for c in changes if c["delta_class"] in DESCRIPTIVE_DELTAS]
    counts = {}
    for change in changes:
        counts[change["delta_class"]] = counts.get(change["delta_class"], 0) + 1
    return {
        "changes": sorted(changes, key=lambda c: (c["delta_class"],
                                                  c["asset_type"] or "",
                                                  c["value"] or "")),
        "counts": {k: counts[k] for k in sorted(counts)},
        "descriptive_change_count": len(descriptive),
        "digest_changed": (previous_scope["semantic_sha256"]
                           != current_scope["semantic_sha256"]),
        "duplicate_rows_folded": (
            sum(entry["rows"] - 1 for entry in after.values())
        ),
        "id_reissue_suspected": id_reissued,
        "program_id": current_scope["program_id"],
        "targeting_change_count": len(targeting),
        "version_changed": (previous_scope["scope_version_id"]
                            != current_scope["scope_version_id"]),
    }


def _tier(entry):
    """One tier string for display; targets with two rows can carry two."""

    if entry is None:
        return None
    tiers = sorted(t for t in entry["tiers"] if t is not None)
    return tiers[0] if len(tiers) == 1 else (", ".join(tiers) or None)


def _change(delta_class, old_key, old, new_key, new):
    key = new_key if new_key is not None else old_key
    return {
        "asset_type": key[0],
        "delta_class": delta_class,
        "new_status": new["status"] if new else None,
        "new_tier": _tier(new),
        "old_status": old["status"] if old else None,
        "old_tier": _tier(old),
        # The old type is carried as well as the old value.  Both halves of the
        # subject can move, and reusing the new type for the departing subject
        # collapses a type change onto a single subject that then both arrives
        # and leaves -- which is not a thing that can happen.
        "previous_asset_type": old_key[0] if old_key is not None else None,
        "previous_value": old_key[1] if old_key is not None else None,
        "value": key[1],
    }


def is_actionable(delta):
    """Only targeting semantics wake anybody up.

    A digest change with zero targeting changes is a real provider edit and a
    real thing to store; it is prose, a skill tag, or an id churn, and it is
    not a scope change.  Whether that case is common is unmeasured -- the
    shadow keeps no historical revisions, so the six observed changes cannot be
    classified after the fact -- which is exactly why the decision is taken on
    the delta rather than on the digest.
    """

    return delta["targeting_change_count"] > 0


# ----------------------------------------------------------------- occurrence


# The alert layer's fact names are its own; the gate's are shared.  One
# mapping, used by identity here and by the submission adapter next door, so
# the two can never drift into disagreeing about what an Intigriti fact is.
GATE_FACT_TYPES = {
    FACT_ASSET_ADDED: gate.FACT_ASSET_ADDED,
    FACT_ASSET_REMOVED: gate.FACT_ASSET_REMOVED,
    FACT_ASSET_STATUS_CHANGED: gate.FACT_ASSET_STATUS_CHANGED,
    FACT_ASSET_TIER_CHANGED: gate.FACT_ASSET_TIER_CHANGED,
}

# A transition the shared vocabulary cannot express.  The only case the corpus
# produces is a tier move where one side has no tier at all: ``_tier`` returns
# None for a target carrying none, and the gate refuses a change whose two
# states are not both present.  There is no honest sentinel for "no tier", so
# the transition is kept as evidence and never becomes a deliverable fact.
IDENTITY_TIER_STATE_UNREPRESENTABLE = "IDENTITY_TIER_STATE_UNREPRESENTABLE"
UNREPRESENTABLE_REASONS = (IDENTITY_TIER_STATE_UNREPRESENTABLE,)


def gate_fact(program_key, asset_type, value, fact_type, old_state, new_state):
    """One Intigriti fact in the shared shape.  Raises if it cannot be said."""

    mapped = GATE_FACT_TYPES.get(fact_type)
    if mapped is None:
        raise IntigritiAlertError("fact type is unsupported")
    try:
        return gate.fact(provider=gate.PROVIDER_INTIGRITI,
                         canonical_program_key=program_key,
                         asset_type=asset_type, canonical_value=value,
                         fact_type=mapped, old_state=old_state,
                         new_state=new_state)
    except gate.GateError as exc:
        raise IntigritiAlertError(str(exc)) from exc


def semantic_subject_id(program_key, asset_type, value):
    """One target of one programme, in the provider-neutral core's terms.

    Delegated rather than computed here, and deliberately **not** compared
    against the algorithm below.  Bugcrowd's bridge asserts legacy == generic
    because its live ledger was written under the legacy one; Intigriti's was
    not, so here the two provably differ and equality would be the wrong test.
    Which algorithm produced a durable record is declared by that record's
    schema version, not inferred by matching hashes.
    """

    if not program_key.startswith(f"{PROVIDER}:"):
        raise IntigritiAlertError("program key is not an Intigriti key")
    return gate.semantic_subject_id({
        "asset_type": asset_type,
        "canonical_asset_value": value,
        "canonical_program_key": program_key,
        "provider": PROVIDER,
    })


def transition_signature(program_key, asset_type, value, fact_type, old_state,
                         new_state):
    """The *kind* of transition, from the shared core.

    Takes the fact's own fields rather than a subject id: the generic
    signature hashes the subject alongside the transition, so it needs what
    the subject was built from.
    """

    return gate.transition_signature(
        gate_fact(program_key, asset_type, value, fact_type, old_state,
                  new_state))


def occurrence_id(subject_id, occurrence_seq, signature):
    """Sequence is what makes ADD -> REMOVE -> ADD three durable facts.

    The shape Bugcrowd had to learn: identity built from the transition alone
    collapses the third event into the first and silently drops a real change.
    A retry replays the same (subject, sequence, signature) and therefore the
    same occurrence, so a crash costs a repeat rather than a duplicate.
    """

    try:
        return gate.occurrence_id(subject_id, occurrence_seq, signature)
    except gate.GateError as exc:
        raise IntigritiAlertError(str(exc)) from exc


# --------------------------------------------------------- historical identity

# The algorithm every occurrence written before the v2 cutover was keyed on.
# Kept so those records stay verifiable by recomputation for as long as they
# exist, and for nothing else: no write path may reach these, and a structural
# test enforces that.  Dry-run schema version 1 means "these"; version 2 means
# the generic core above.


def _legacy_semantic_subject_id(program_key, asset_type, value):
    if not program_key.startswith(f"{PROVIDER}:"):
        raise IntigritiAlertError("program key is not an Intigriti key")
    return _digest({
        "asset_type": asset_type,
        "program_key": program_key,
        "provider": PROVIDER,
        "value": value,
    })


def _legacy_transition_signature(subject_id, fact_type, old_state, new_state):
    if fact_type not in FACT_TYPES:
        raise IntigritiAlertError("fact type is unsupported")
    return _digest({
        "fact_type": fact_type,
        "new_state": new_state,
        "old_state": old_state,
        "subject_id": subject_id,
    })


def _legacy_occurrence_id(subject_id, occurrence_seq, signature):
    if not isinstance(occurrence_seq, int) or occurrence_seq < 1:
        raise IntigritiAlertError("occurrence sequence must be a positive int")
    return _digest({
        "occurrence_seq": occurrence_seq,
        "subject_id": subject_id,
        "transition_signature": signature,
    })


def plan_occurrences(delta, program_key):
    """The subject-level transitions a delta implies.

    A value or type change moves the target itself, so it decomposes into the
    old subject leaving and the new one arriving -- the subject *is* the type
    and the value.  The alert text can still say "changed"; the durable facts
    stay one-target-one-subject, which is what keeps recurrence honest.
    """

    planned = []
    for change in delta["changes"]:
        klass = change["delta_class"]
        if klass in DESCRIPTIVE_DELTAS:
            continue
        if klass in (DELTA_TIER_CHANGED, DELTA_TIER_UNRESOLVED):
            # ``DELTA_TIER_CHANGED`` is only produced when both sides of the
            # comparison carried an in/out answer we can read *and* those
            # answers agreed; anything else already arrived as unresolved.  So
            # the distinction is decided here, once, by the comparison that
            # made it -- never later from the tier strings.
            planned.append(_transition(
                program_key, change["asset_type"], change["value"],
                FACT_ASSET_TIER_CHANGED, change["old_tier"],
                change["new_tier"],
                SCOPE_EFFECT_UNCHANGED if klass == DELTA_TIER_CHANGED
                else SCOPE_EFFECT_UNRESOLVED))
            continue
        if klass == DELTA_ADDED:
            planned.append(_transition(program_key, change["asset_type"],
                                       change["value"], FACT_ASSET_ADDED,
                                       None, change["new_status"],
                                       SCOPE_EFFECT_NOT_APPLICABLE))
        elif klass == DELTA_REMOVED:
            planned.append(_transition(program_key, change["asset_type"],
                                       change["value"], FACT_ASSET_REMOVED,
                                       change["old_status"], None,
                                       SCOPE_EFFECT_NOT_APPLICABLE))
        elif klass == DELTA_STATUS_CHANGED:
            planned.append(_transition(program_key, change["asset_type"],
                                       change["value"],
                                       FACT_ASSET_STATUS_CHANGED,
                                       change["old_status"],
                                       change["new_status"],
                                       _status_scope_effect(
                                           change["old_status"],
                                           change["new_status"])))
        elif klass in (DELTA_VALUE_CHANGED, DELTA_TYPE_CHANGED):
            # There is no stable single subject under a type or value change.
            # The subject *is* (type, value), so moving either half means one
            # subject left and a different one arrived -- two durable facts.
            # The alert text may still summarise the correlated pair as
            # "changed"; the occurrences stay honest.
            planned.append(_transition(program_key,
                                       change["previous_asset_type"],
                                       change["previous_value"],
                                       FACT_ASSET_REMOVED,
                                       change["old_status"], None,
                                       SCOPE_EFFECT_NOT_APPLICABLE))
            planned.append(_transition(program_key, change["asset_type"],
                                       change["value"], FACT_ASSET_ADDED,
                                       None, change["new_status"],
                                       SCOPE_EFFECT_NOT_APPLICABLE))
    unique = {}
    for item in planned:
        # Deliverable transitions are identified by what they assert; the rest
        # have no identity at all, so they are folded by what they describe.
        # The leading tag keeps the two key shapes from ever being compared
        # element-wise against each other.
        if item["deliverable"]:
            key = ("d", item["semantic_subject_id"],
                   item["transition_signature"])
        else:
            key = ("u", item["reason"], item["fact_type"],
                   item["asset_type"] or "", item["value"] or "")
        unique[key] = item
    return [unique[key] for key in sorted(unique)]


def _status_scope_effect(old, new):
    """Only a comparison of two readable answers may name entry or exit."""

    if old == SCOPE_OUT and new == SCOPE_IN:
        return SCOPE_EFFECT_ENTERED
    if old == SCOPE_IN and new == SCOPE_OUT:
        return SCOPE_EFFECT_LEFT
    raise IntigritiAlertError("status change is not an interpretable scope move")


def _transition(program_key, asset_type, value, fact_type, old, new,
                scope_effect):
    """One durable fact, or one bounded admission that it cannot be said.

    The gate is asked once and its answer decides which.  A refusal is caught
    here, at the narrowest possible boundary, so one target the shared
    vocabulary cannot express costs exactly itself: every other transition of
    the same programme, and every other programme in the sweep, is unaffected.

    ``scope_effect`` is carried, never derived here: what a change did to the
    in/out answer is the comparison's finding, and this layer only writes it
    down.  It is outside every identity on purpose -- see ``_transition``'s
    caller for how it is decided, and note that adding it moves no subject,
    signature or occurrence id.
    """

    if scope_effect not in SCOPE_EFFECTS:
        raise IntigritiAlertError("scope effect is not a reviewed value")
    common = {
        "asset_type": asset_type,
        "fact_type": fact_type,
        "new_status": new,
        "old_status": old,
        "program_key": program_key,
        "provider": PROVIDER,
        "scope_effect": scope_effect,
        "value": value,
    }
    try:
        fact = gate_fact(program_key, asset_type, value, fact_type, old, new)
    except IntigritiAlertError:
        return dict(common, deliverable=False,
                    reason=IDENTITY_TIER_STATE_UNREPRESENTABLE)
    return dict(common, deliverable=True,
                semantic_subject_id=gate.semantic_subject_id(fact),
                transition_signature=gate.transition_signature(fact))


# Programme metadata is a different fact class from scope.  A programme going
# Suspended, or changing confidentiality class, or moving its bounty range, is
# worth knowing and is not an asset delta -- mixing them would make "scope
# changed" mean four different things.
METADATA_FIELDS = ("confidentiality_level", "max_bounty", "min_bounty",
                   "name", "status")
FACT_PROGRAM_METADATA_CHANGED = "PROGRAM_METADATA_CHANGED"


def program_metadata_delta(previous_row, current_row):
    """Field-level change of a catalog row.

    Note for the record: this cannot be applied retroactively to the five
    catalog-row changes seen during the soak.  The shadow keeps only
    ``catalog/current.json`` and overwrites it every cycle, so no previous row
    survives and which fields moved is unrecoverable.  Reconstructing it from
    the change counters would be guessing, so it is simply reported as
    unavailable.
    """

    if previous_row is None:
        return {"changed_fields": [], "first_observation": True,
                "program_id": current_row["program_id"]}
    if previous_row["program_id"] != current_row["program_id"]:
        raise IntigritiAlertError("rows describe different programmes")
    changed = [field for field in METADATA_FIELDS
               if previous_row.get(field) != current_row.get(field)]
    return {
        "changed_fields": sorted(changed),
        "first_observation": False,
        "new": {field: current_row.get(field) for field in changed},
        "previous": {field: previous_row.get(field) for field in changed},
        "program_id": current_row["program_id"],
    }


def signal_provenance(*, activity_signalled, activity_to_version_ids,
                      version_changed, catalog_row_changed, rotation_selected,
                      previous_digest, new_digest):
    """Evidence attached to a fact, never the reason it is a fact."""

    return {
        "activity_to_version_ids": sorted(activity_to_version_ids or []),
        "catalog_row_changed": bool(catalog_row_changed),
        "detected_by_activity": bool(activity_signalled),
        "new_scope_digest": new_digest,
        "previous_scope_digest": previous_digest,
        "rotation_selected": bool(rotation_selected),
        "version_changed": bool(version_changed),
    }


# ---------------------------------------------------------------------- alert


def render_alert(delta, *, program_name, program_handle, confidentiality_level,
                 presence, maximum=MAX_LISTED_ASSETS):
    """Human-facing text.  Useful, bounded, and free of our internals.

    No programme UUID, no digests, no version ids, no cursor, no state paths:
    they identify our machinery rather than the change, and a reader cannot act
    on any of them.
    """

    if not is_actionable(delta):
        raise IntigritiAlertError("delta carries no targeting change")
    lines = [f"Intigriti — {program_name}"]
    detail = []
    if program_handle:
        detail.append(program_handle)
    if confidentiality_level:
        detail.append(confidentiality_level)
    if presence:
        detail.append(presence)
    if detail:
        lines.append(" · ".join(detail))

    targeting = [c for c in delta["changes"]
                 if c["delta_class"] in TARGETING_DELTAS]
    counts = {}
    for change in targeting:
        counts[change["delta_class"]] = counts.get(change["delta_class"], 0) + 1
    lines.append("")
    lines.append(" · ".join(
        f"{_label(k)} {counts[k]}" for k in sorted(counts)
    ))
    for change in targeting[:maximum]:
        lines.append(f"  {_line(change)}")
    if len(targeting) > maximum:
        lines.append(f"  … and {len(targeting) - maximum} more "
                     f"({len(targeting)} total)")
    if delta["descriptive_change_count"]:
        lines.append("")
        lines.append(f"(also {delta['descriptive_change_count']} descriptive "
                     f"edits, not scope changes)")
    return "\n".join(lines)


def _label(delta_class):
    return {
        DELTA_ADDED: "added",
        DELTA_REMOVED: "removed",
        DELTA_STATUS_CHANGED: "in/out changed",
        DELTA_TIER_CHANGED: "tier changed",
        DELTA_TIER_UNRESOLVED: "tier changed (scope effect unknown)",
        DELTA_TYPE_CHANGED: "type changed",
        DELTA_VALUE_CHANGED: "value changed",
    }[delta_class]


def _line(change):
    klass = change["delta_class"]
    value = change["value"]
    kind = change["asset_type"] or "unknown type"
    if klass == DELTA_ADDED:
        return f"+ {value} [{kind}, {change['new_status']}]"
    if klass == DELTA_REMOVED:
        return f"- {value} [{kind}, was {change['old_status']}]"
    if klass == DELTA_STATUS_CHANGED:
        return (f"~ {value} [{kind}] {change['old_status']} -> "
                f"{change['new_status']}")
    if klass == DELTA_TIER_CHANGED:
        return (f"~ {value} [{kind}] tier {change['old_tier']} -> "
                f"{change['new_tier']}")
    if klass == DELTA_TIER_UNRESOLVED:
        # Deliberately never "entered scope" or "left scope".
        return (f"~ {value} [{kind}] tier {change['old_tier']} -> "
                f"{change['new_tier']} — provider publishes no meaning for "
                f"this tier, scope effect unknown")
    if klass == DELTA_TYPE_CHANGED:
        return f"~ {value} type changed -> {kind}"
    return f"~ {change['previous_value']} -> {value} [{kind}]"


# ------------------------------------------------------- occurrence rendering

# One occurrence is one durable fact about one target, and every layer that
# persists or delivers has always keyed on exactly that: the subject file, the
# occurrence id, the delivery record.  Rendering the whole handoff instead was
# a category error with a visible symptom in the real corpus -- a record
# carrying two removals produced two occurrences wearing one identical message
# that named both targets, so a reader could not tell which fact they were
# being told about.
#
# The labels below are the entire vocabulary this layer may use, and they are
# deliberately asymmetric.  An explicit tier move is the provider saying a
# target entered or left scope, and may be reported as such.  A record simply
# vanishing from the document is only a fact about the document: the provider's
# own vocabulary contains an explicit out-of-scope tier, so deleting a row is a
# *different* action whose meaning has never been established here.  Collapsing
# the two would be inventing provider policy.
OCC_ADDED_IN_SCOPE = "TARGET_RECORD_ADDED_IN_SCOPE"
OCC_ADDED_OUT_OF_SCOPE = "TARGET_RECORD_ADDED_OUT_OF_SCOPE"
OCC_ADDED_UNRESOLVED = "TARGET_RECORD_ADDED_SCOPE_UNRESOLVED"
OCC_ABSENT_WAS_IN_SCOPE = "IN_SCOPE_TARGET_RECORD_ABSENT_FROM_DOCUMENT"
OCC_ABSENT_WAS_OUT_OF_SCOPE = "OUT_OF_SCOPE_TARGET_RECORD_ABSENT_FROM_DOCUMENT"
OCC_ABSENT_UNRESOLVED = "TARGET_RECORD_ABSENT_FROM_DOCUMENT_SCOPE_UNRESOLVED"
OCC_ENTERED_SCOPE = "TARGET_ENTERED_SCOPE"
OCC_LEFT_SCOPE = "TARGET_LEFT_SCOPE"
OCC_TIER_UNRESOLVED = "TARGET_TIER_CHANGED_SCOPE_EFFECT_UNRESOLVED"
OCC_TIER_SCOPE_UNCHANGED = "TARGET_TIER_CHANGED_SCOPE_UNCHANGED"

OCCURRENCE_LABELS = (
    OCC_ABSENT_UNRESOLVED,
    OCC_ABSENT_WAS_IN_SCOPE,
    OCC_ABSENT_WAS_OUT_OF_SCOPE,
    OCC_ADDED_IN_SCOPE,
    OCC_ADDED_OUT_OF_SCOPE,
    OCC_ADDED_UNRESOLVED,
    OCC_ENTERED_SCOPE,
    OCC_LEFT_SCOPE,
    OCC_TIER_SCOPE_UNCHANGED,
    OCC_TIER_UNRESOLVED,
)


def occurrence_label(transition):
    """Which of the reviewed meanings this one occurrence carries.

    Separate from the text so a test, a reviewer and a future delivery layer
    can agree on the meaning without parsing prose.
    """

    fact = transition["fact_type"]
    if fact not in FACT_TYPES:
        raise IntigritiAlertError("fact type is unsupported")
    old, new = transition["old_status"], transition["new_status"]
    if fact == FACT_ASSET_TIER_CHANGED:
        # Read, not inferred.  The comparison decided whether this tier move
        # left the in/out answer readable and unchanged, and that decision
        # travels on the transition; reading the tier names to guess it is
        # exactly what this layer refuses to do.  An unreviewed or missing
        # answer is refused rather than defaulted, because defaulting either
        # way is a claim.
        effect = transition.get("scope_effect")
        if effect == SCOPE_EFFECT_UNCHANGED:
            return OCC_TIER_SCOPE_UNCHANGED
        if effect == SCOPE_EFFECT_UNRESOLVED:
            return OCC_TIER_UNRESOLVED
        raise IntigritiAlertError("tier transition carries no reviewed scope "
                                  "effect")
    if fact == FACT_ASSET_ADDED:
        return {SCOPE_IN: OCC_ADDED_IN_SCOPE,
                SCOPE_OUT: OCC_ADDED_OUT_OF_SCOPE}.get(new, OCC_ADDED_UNRESOLVED)
    if fact == FACT_ASSET_REMOVED:
        return {SCOPE_IN: OCC_ABSENT_WAS_IN_SCOPE,
                SCOPE_OUT: OCC_ABSENT_WAS_OUT_OF_SCOPE}.get(
                    old, OCC_ABSENT_UNRESOLVED)
    # A status change reaches here only when both sides were interpretable --
    # ``compute_delta`` sends anything else down the tier path -- so this is the
    # one place entry and exit may be named.
    if old == SCOPE_OUT and new == SCOPE_IN:
        return OCC_ENTERED_SCOPE
    if old == SCOPE_IN and new == SCOPE_OUT:
        return OCC_LEFT_SCOPE
    raise IntigritiAlertError("status change is not an interpretable scope move")


def _occurrence_meaning(label, transition):
    """What the reader is allowed to conclude, in one sentence."""

    if label == OCC_ADDED_IN_SCOPE:
        return "Newly observed target record, listed with an in-scope tier."
    if label == OCC_ADDED_OUT_OF_SCOPE:
        return ("The provider lists this record with its out-of-scope tier. "
                "It is not testable surface.")
    if label == OCC_ADDED_UNRESOLVED:
        return ("Target record appeared carrying a provider tier with no "
                "published meaning — scope effect unknown.")
    if label == OCC_ABSENT_WAS_IN_SCOPE:
        return ("A target record we tracked with an in-scope tier is not "
                "present in the current readable scope document. This is a "
                "fact about the document: the provider's own vocabulary has an "
                "explicit out-of-scope tier, which this record did not "
                "receive, so the reason for its absence is not established.")
    if label == OCC_ABSENT_WAS_OUT_OF_SCOPE:
        return ("A target record we tracked with an out-of-scope tier is not "
                "present in the current readable scope document. This is a "
                "fact about the document; the reason is not established.")
    if label == OCC_ABSENT_UNRESOLVED:
        return ("A target record we tracked is not present in the current "
                "readable scope document, and its previous tier had no "
                "published meaning — scope effect unknown.")
    if label == OCC_ENTERED_SCOPE:
        return ("The provider moved this target from an out-of-scope tier to "
                "an in-scope tier: this is entry into scope.")
    if label == OCC_LEFT_SCOPE:
        return ("The provider moved this target from an in-scope tier to an "
                "out-of-scope tier: this is movement out of scope.")
    old = transition["old_status"] or "(no tier)"
    new = transition["new_status"] or "(no tier)"
    if label == OCC_TIER_SCOPE_UNCHANGED:
        return (f"Provider tier changed from {old} to {new}. The provider's "
                f"in/out answer for this target is unchanged; only the tier "
                f"moved.")
    return (f"Provider tier changed from {old} to {new}. This occurrence "
            f"carries no in/out answer — scope effect unknown.")


def render_occurrence(transition, *, program_name, program_handle,
                      confidentiality_level, presence=None):
    """Human-facing text for ONE occurrence: one fact about one target.

    Everything it needs comes from the transition the occurrence was opened
    from, so a record carrying several transitions cannot smear one message
    across all of them.  The delta is deliberately not a parameter: taking it
    would let the record's other facts back into a message that is about one.
    """

    label = occurrence_label(transition)
    lines = [f"Intigriti — {program_name}"]
    detail = [item for item in (program_handle, confidentiality_level, presence)
              if item]
    if detail:
        lines.append(" · ".join(detail))
    lines.append("")
    lines.append(f"[{label}]")
    kind = transition["asset_type"] or "unknown type"
    lines.append(f"{transition['value']} [{kind}]")
    lines.append(_occurrence_meaning(label, transition))
    return "\n".join(lines)
