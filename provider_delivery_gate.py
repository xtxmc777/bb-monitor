#!/usr/bin/env python3

"""Provider-neutral core of the durable delivery gate.

The gate owns delivery.  It does not own what a scope change means.

That split is the whole point of this module.  Bugcrowd decides what
``in_scope`` means for Bugcrowd and which of its two sources saw a thing;
Intigriti decides what a tier set is and when a transition is a targeting
change at all.  Both then hand the gate a durable fact in one shared shape,
and the gate answers one question: is this a new occurrence of this subject,
or one it has already opened?

Identity here is byte-compatible with the Bugcrowd ledger that is live right
now, and that is a hard constraint rather than an aspiration.  Thirteen
occurrences exist on disk; the generalisation must still reproduce all
thirteen from their stored fields.  Two consequences follow.

The canonical dictionaries keep their original key names -- including
``old_scope_status`` and ``new_scope_status`` -- even though a tier fact
carries a tier there rather than an in/out answer.  Renaming them to something
tidier would change the hashed bytes and therefore every occurrence id in a
live ledger, which is not a cosmetic change; it is a migration of delivery
history, and there is no reason to pay it.

And ``provider`` was already inside the subject key before any of this, so
namespacing costs nothing and cannot be skipped: two providers naming the same
host are different subjects, provably.

Provenance is deliberately absent from identity.  Which source noticed a
change, which account, and when, are all metadata -- two sources witnessing one
happening have to agree on what it is, or the reconciliation the gate exists
for cannot work.
"""

import hashlib
import json


GATE_FACT_SCHEMA_VERSION = 1
# Part of the hashed occurrence identity in the live ledger.  It is carried
# here for exactly that reason: dropping it produced different occurrence ids
# for identical facts, which a check against the live ledger caught.
OCCURRENCE_SCHEMA_VERSION = 1

# A reviewed registry, not an open string.  Adding a provider is a decision
# somebody makes on purpose, which is exactly the point at which its fact and
# state vocabulary gets reviewed too.
PROVIDER_BUGCROWD = "bugcrowd"
PROVIDER_INTIGRITI = "intigriti"
PROVIDERS = (PROVIDER_BUGCROWD, PROVIDER_INTIGRITI)

FACT_ASSET_ADDED = "SCOPE_ASSET_ADDED"
FACT_ASSET_REMOVED = "SCOPE_ASSET_REMOVED"
FACT_ASSET_STATUS_CHANGED = "SCOPE_ASSET_STATUS_CHANGED"
FACT_ASSET_TIER_CHANGED = "SCOPE_ASSET_TIER_CHANGED"
GATE_FACT_TYPES = (
    FACT_ASSET_ADDED,
    FACT_ASSET_REMOVED,
    FACT_ASSET_STATUS_CHANGED,
    FACT_ASSET_TIER_CHANGED,
)

SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"
SCOPE_UNDETERMINED = "undetermined"

MAX_STATE_CHARS = 200

# What each provider is allowed to assert.  Generalising the gate must not make
# Bugcrowd able to submit a tier event it has no concept of, nor make Intigriti
# claim an in/out answer for a tier whose meaning the provider never published.
PROVIDER_CAPABILITIES = {
    PROVIDER_BUGCROWD: {
        "fact_types": (FACT_ASSET_ADDED, FACT_ASSET_REMOVED,
                       FACT_ASSET_STATUS_CHANGED),
        "scope_states": (SCOPE_IN, SCOPE_OUT),
        "free_state_facts": (),
    },
    PROVIDER_INTIGRITI: {
        "fact_types": (FACT_ASSET_ADDED, FACT_ASSET_REMOVED,
                       FACT_ASSET_STATUS_CHANGED, FACT_ASSET_TIER_CHANGED),
        # ``undetermined`` is a real answer for Intigriti: Tier 4 and Tier 5
        # exist and the provider publishes no meaning for them.
        "scope_states": (SCOPE_IN, SCOPE_OUT, SCOPE_UNDETERMINED),
        # A tier fact carries provider tier strings rather than an in/out
        # answer, so its states are validated as bounded text instead.
        "free_state_facts": (FACT_ASSET_TIER_CHANGED,),
    },
}

# The historical names.  Kept because the live ledger's identities are hashed
# over these exact keys -- see the module docstring.
SUBJECT_KEY_FIELDS = (
    "asset_type",
    "canonical_asset_value",
    "canonical_program_key",
    "provider",
)
SIGNATURE_KEY_FIELDS = (
    "fact_schema_version",
    "fact_type",
    "new_scope_status",
    "old_scope_status",
)
FACT_KEY_FIELDS = SUBJECT_KEY_FIELDS + SIGNATURE_KEY_FIELDS


class GateError(ValueError):
    """One closed failure type.  Nothing ambiguous becomes a durable fact."""


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def capabilities(provider):
    if provider not in PROVIDER_CAPABILITIES:
        raise GateError("provider is not in the reviewed registry")
    return PROVIDER_CAPABILITIES[provider]


def validate(provider, *, fact_type, old_state, new_state):
    """What this provider may assert, decided by the provider's own contract."""

    allowed = capabilities(provider)
    if fact_type not in allowed["fact_types"]:
        raise GateError("fact type is not permitted for this provider")
    free = fact_type in allowed["free_state_facts"]
    for state in (old_state, new_state):
        if state is None:
            continue
        if not isinstance(state, str) or not state:
            raise GateError("state is not text")
        if free:
            if len(state) > MAX_STATE_CHARS:
                raise GateError("state exceeds its bound")
        elif state not in allowed["scope_states"]:
            raise GateError("state is not permitted for this provider")
    if fact_type in (FACT_ASSET_STATUS_CHANGED, FACT_ASSET_TIER_CHANGED) and (
        old_state is None or new_state is None or old_state == new_state
    ):
        raise GateError("a change needs two different states")
    return True


def fact(*, provider, canonical_program_key, asset_type, canonical_value,
         fact_type, old_state=None, new_state=None):
    """One durable fact in the shared shape.  No provenance, no clock.

    The provider adapter has already decided this is real; the gate only checks
    that it is something this provider is allowed to say.
    """

    validate(provider, fact_type=fact_type, old_state=old_state,
             new_state=new_state)
    for value in (canonical_program_key, asset_type, canonical_value):
        if not isinstance(value, str) or not value:
            raise GateError("fact identity field is missing")
    if not canonical_program_key.startswith(f"{provider}:"):
        raise GateError("program key does not belong to this provider")
    return {
        "asset_type": asset_type,
        "canonical_asset_value": canonical_value,
        "canonical_program_key": canonical_program_key,
        "fact_schema_version": GATE_FACT_SCHEMA_VERSION,
        "fact_type": fact_type,
        "new_scope_status": new_state,
        "old_scope_status": old_state,
        "provider": provider,
    }


def semantic_subject(item):
    """What the fact is about: one asset of one programme of one provider."""

    if not isinstance(item, dict):
        raise GateError("fact is not an object")
    missing = set(SUBJECT_KEY_FIELDS) - set(item)
    if missing:
        raise GateError("fact is missing subject fields")
    return {field: item[field] for field in SUBJECT_KEY_FIELDS}


def semantic_subject_id(item):
    return hashlib.sha256(_canonical_bytes(semantic_subject(item))).hexdigest()


def transition_signature(item):
    """The *kind* of transition, not one happening of it."""

    missing = set(SIGNATURE_KEY_FIELDS) - set(item)
    if missing:
        raise GateError("fact is missing transition fields")
    if item["fact_type"] not in GATE_FACT_TYPES:
        raise GateError("fact type is unsupported")
    key = {field: item[field] for field in SIGNATURE_KEY_FIELDS}
    key["semantic_subject_id"] = semantic_subject_id(item)
    return hashlib.sha256(_canonical_bytes(key)).hexdigest()


def occurrence_id(subject_id, occurrence_seq, signature):
    """One concrete happening of one transition of one subject."""

    if not isinstance(occurrence_seq, int) or isinstance(occurrence_seq, bool):
        raise GateError("occurrence sequence is not an integer")
    if occurrence_seq < 1:
        raise GateError("occurrence sequence starts at one")
    return hashlib.sha256(
        _canonical_bytes({
            "occurrence_schema_version": OCCURRENCE_SCHEMA_VERSION,
            "occurrence_seq": occurrence_seq,
            "semantic_subject_id": subject_id,
            "transition_signature": signature,
        })
    ).hexdigest()


def cross_provider_collision(program_key_a, program_key_b, *, asset_type,
                             value):
    """Two providers naming the same host are different subjects.  Provably."""

    first = semantic_subject_id({
        "asset_type": asset_type, "canonical_asset_value": value,
        "canonical_program_key": program_key_a,
        "provider": program_key_a.split(":", 1)[0]})
    second = semantic_subject_id({
        "asset_type": asset_type, "canonical_asset_value": value,
        "canonical_program_key": program_key_b,
        "provider": program_key_b.split(":", 1)[0]})
    return first == second
