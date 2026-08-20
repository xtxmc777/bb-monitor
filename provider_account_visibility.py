#!/usr/bin/env python3

"""What account-aware monitoring actually proves, across providers.

Two providers now run an authenticated view beside a public one, and both
arrived at the same shape independently: Bugcrowd reconciles a public mirror
against an account catalog, Intigriti compares an anonymous first-party view
against an account one.  They disagree only about words -- "auth" against
"account", "public" against "anonymous" -- so this is the shared vocabulary,
not a third opinion.  Nothing here fetches, stores or delivers: it is a pure
derivation over evidence somebody else already collected.

The whole module exists to keep two questions apart.

**Observation** is which streams contained a programme.  It is answered by set
membership and by source health, and by nothing else.  Its negative rule is the
one that matters: a source that is stale, failed, or whose rows our own
normalizer held back cannot prove that anything is absent.  Absence only means
something between two views that were both healthy at the same time, which is
why UNRESOLVED is the default rather than the exception, and why a local hold
resolves to UNRESOLVED rather than to a discovery.

**Interpretation** is what the provider says about access.  It is computed from
explicit provider evidence and from that alone -- never from the observation.
ACCOUNT_ONLY is not private, not invite-only, and not restricted; it is a
statement about two of our streams, and upgrading it into a statement about the
provider's policy would be inventing intelligence out of our own coverage.  The
field is called a *claim* on purpose: Bugcrowd's ``isPrivate`` and Intigriti's
``confidentialityLevel`` are provider-controlled inputs, recorded here beside
the evidence that produced them, and never promoted to reconciled conclusions.

The two never mix.  An observation may be UNRESOLVED while the claim is
explicit, and a claim may be undetermined while the observation is certain;
neither is allowed to fill in the other.
"""

import hashlib
import json


VISIBILITY_SCHEMA_VERSION = 1

# Providers whose evidence has actually been reviewed.  A closed registry, so
# adding one is a decision somebody makes on purpose -- which is the moment its
# access vocabulary gets read rather than guessed.
PROVIDER_BUGCROWD = "bugcrowd"
PROVIDER_INTIGRITI = "intigriti"
PROVIDERS = (PROVIDER_BUGCROWD, PROVIDER_INTIGRITI)

# ------------------------------------------------------------- observation

OBSERVED_BOTH = "PUBLIC_AND_ACCOUNT"
OBSERVED_PUBLIC_ONLY = "PUBLIC_ONLY"
OBSERVED_ACCOUNT_ONLY = "ACCOUNT_ONLY"
OBSERVED_UNRESOLVED = "UNRESOLVED"
OBSERVATION_CLASSES = (
    OBSERVED_ACCOUNT_ONLY,
    OBSERVED_BOTH,
    OBSERVED_PUBLIC_ONLY,
    OBSERVED_UNRESOLVED,
)

HEALTH_OK = "HEALTHY"
HEALTH_UNUSABLE = "UNUSABLE"
HEALTH_STATES = (HEALTH_OK, HEALTH_UNUSABLE)

# Why a programme could not be classified.  Closed, and carried only by an
# UNRESOLVED row: a resolved programme has nothing to explain.
UNRESOLVED_PUBLIC_LOCAL_HOLD = "PUBLIC_LOCAL_HOLD"
UNRESOLVED_PUBLIC_UNHEALTHY = "PUBLIC_SOURCE_UNHEALTHY"
UNRESOLVED_ACCOUNT_UNHEALTHY = "ACCOUNT_SOURCE_UNHEALTHY"
UNRESOLVED_BOTH_UNHEALTHY = "BOTH_SOURCES_UNHEALTHY"
UNRESOLVED_JOIN_FAILED = "CANONICAL_JOIN_FAILED"
UNRESOLVED_REASONS = (
    UNRESOLVED_ACCOUNT_UNHEALTHY,
    UNRESOLVED_BOTH_UNHEALTHY,
    UNRESOLVED_JOIN_FAILED,
    UNRESOLVED_PUBLIC_LOCAL_HOLD,
    UNRESOLVED_PUBLIC_UNHEALTHY,
)

# ----------------------------------------------------------- interpretation

# What the provider says about who may take part.  Never derived from the
# observation, and undetermined is the honest default rather than a gap.
ACCESS_PUBLIC = "ACCESS_PUBLIC"
ACCESS_PRIVATE = "ACCESS_PRIVATE"
ACCESS_INVITE_ONLY = "ACCESS_INVITE_ONLY"
ACCESS_APPLICATION = "ACCESS_APPLICATION"
ACCESS_REGISTERED = "ACCESS_REGISTERED"
ACCESS_UNDETERMINED = "ACCESS_UNDETERMINED"
ACCESS_CLAIMS = (
    ACCESS_APPLICATION,
    ACCESS_INVITE_ONLY,
    ACCESS_PRIVATE,
    ACCESS_PUBLIC,
    ACCESS_REGISTERED,
    ACCESS_UNDETERMINED,
)

# The reviewed reading of each provider's own field, and the field it is read
# from.  A value outside the map is undetermined rather than guessed: the
# providers are free to add one, and we are not free to assume what it means.
PROVIDER_ACCESS_EVIDENCE = {
    PROVIDER_BUGCROWD: {
        "field": "isPrivate",
        "values": {True: ACCESS_PRIVATE, False: ACCESS_PUBLIC},
    },
    PROVIDER_INTIGRITI: {
        "field": "confidentiality_level",
        "values": {
            "Application": ACCESS_APPLICATION,
            "InviteOnly": ACCESS_INVITE_ONLY,
            "Public": ACCESS_PUBLIC,
            "Registered": ACCESS_REGISTERED,
        },
    },
}

MAX_KEYS = 20000
MAX_KEY_CHARS = 256

ROW_FIELDS = (
    "access_claim",
    "access_evidence",
    "access_evidence_field",
    "account_present",
    "canonical_program_key",
    "observation",
    "public_held",
    "public_present",
    "subject_key",
    "unresolved_reason",
)


class AccountVisibilityError(ValueError):
    """One closed failure type.  Nothing ambiguous becomes a conclusion."""


def _bounded_keys(keys, *, label):
    if isinstance(keys, (str, bytes)) or not hasattr(keys, "__iter__"):
        raise AccountVisibilityError(f"{label} keys are not a collection")
    bounded = set()
    for key in keys:
        if not isinstance(key, str) or not key:
            raise AccountVisibilityError(f"{label} key is not text")
        if len(key) > MAX_KEY_CHARS:
            raise AccountVisibilityError(f"{label} key exceeds its bound")
        bounded.add(key)
    if len(bounded) > MAX_KEYS:
        raise AccountVisibilityError(f"{label} key set exceeds its bound")
    return bounded


def subject_key(provider, canonical_program_key):
    """One programme of one provider.  Idempotent under an existing prefix.

    Intigriti already namespaces its keys and Bugcrowd does not, so prefixing
    unconditionally would produce ``intigriti:intigriti:...`` for one provider
    and a bare slug for the other.  The join has to be the same shape for both.
    """

    if provider not in PROVIDERS:
        raise AccountVisibilityError("provider is not in the reviewed registry")
    if not isinstance(canonical_program_key, str) or not canonical_program_key:
        raise AccountVisibilityError("canonical program key is not text")
    prefix = f"{provider}:"
    if canonical_program_key.startswith(prefix):
        return canonical_program_key
    return prefix + canonical_program_key


# ---------------------------------------------------------------- observation


def classify(key, *, public_keys, account_keys, public_health, account_health,
             public_held_keys=frozenset()):
    """One programme, one closed verdict.  Absence needs a healthy witness.

    ``public_keys`` is what the public side *accepted*, which is a different
    question from what it *saw*.  A programme the public source served but our
    own normalizer held is missing from the accepted view for a reason that
    says nothing about the provider, so it is UNRESOLVED rather than a
    discovery -- reading our own failure as a visibility difference is exactly
    how a monitor invents an intelligence signal.
    """

    for health in (public_health, account_health):
        if health not in HEALTH_STATES:
            raise AccountVisibilityError("source health is unsupported")
    in_public = key in public_keys
    in_account = key in account_keys
    held = key in public_held_keys
    if in_public and held:
        raise AccountVisibilityError(
            "programme is both accepted and held by the public side")
    public_usable = public_health == HEALTH_OK
    account_usable = account_health == HEALTH_OK

    if in_public and in_account:
        # Agreement needs no health argument: both sides positively saw it.
        return OBSERVED_BOTH, None
    if in_public:
        # Only a healthy account view may be quoted as saying "not here".
        if account_usable:
            return OBSERVED_PUBLIC_ONLY, None
        return OBSERVED_UNRESOLVED, UNRESOLVED_ACCOUNT_UNHEALTHY
    if in_account:
        if held:
            return OBSERVED_UNRESOLVED, UNRESOLVED_PUBLIC_LOCAL_HOLD
        if not public_usable:
            return OBSERVED_UNRESOLVED, UNRESOLVED_PUBLIC_UNHEALTHY
        return OBSERVED_ACCOUNT_ONLY, None
    if held:
        if not account_usable:
            return OBSERVED_UNRESOLVED, UNRESOLVED_BOTH_UNHEALTHY
        return OBSERVED_UNRESOLVED, UNRESOLVED_PUBLIC_LOCAL_HOLD
    raise AccountVisibilityError("programme belongs to neither view")


# ------------------------------------------------------------ interpretation


def access_claim(provider, evidence):
    """What the provider says, read from the one field reviewed for it.

    Takes no observation and cannot be given one.  That is the guarantee: no
    argument here carries which streams saw the programme, so no amount of
    coverage can move the answer.
    """

    if provider not in PROVIDERS:
        raise AccountVisibilityError("provider is not in the reviewed registry")
    reviewed = PROVIDER_ACCESS_EVIDENCE[provider]
    field = reviewed["field"]
    if not isinstance(evidence, dict) or field not in evidence:
        return ACCESS_UNDETERMINED, None
    value = evidence[field]
    try:
        claim = reviewed["values"].get(value, ACCESS_UNDETERMINED)
    except TypeError:
        # Unhashable, and therefore not one of the reviewed values.
        return ACCESS_UNDETERMINED, None
    if isinstance(value, str) and len(value) > MAX_KEY_CHARS:
        raise AccountVisibilityError("access evidence exceeds its bound")
    return claim, value


# ----------------------------------------------------------------- artifact


def visibility(provider, *, public_keys, account_keys, public_health,
               account_health, public_held_keys=frozenset(),
               join_failed_keys=frozenset(), evidence_by_key=None):
    """The whole cross-provider artifact.  Pure; reads and writes nothing.

    ``join_failed_keys`` are programmes one side reported that could not be
    joined to a canonical identity at all.  They are UNRESOLVED by definition:
    a comparison that could not be made is not a comparison that came out
    empty.
    """

    if provider not in PROVIDERS:
        raise AccountVisibilityError("provider is not in the reviewed registry")
    public_keys = _bounded_keys(public_keys, label="public")
    account_keys = _bounded_keys(account_keys, label="account")
    public_held_keys = _bounded_keys(public_held_keys, label="public held")
    join_failed_keys = _bounded_keys(join_failed_keys, label="join failed")
    if public_keys & public_held_keys:
        raise AccountVisibilityError(
            "public side both accepted and held a programme")
    evidence_by_key = evidence_by_key or {}

    rows = []
    counts = {name: 0 for name in OBSERVATION_CLASSES}
    claims = {name: 0 for name in ACCESS_CLAIMS}
    for key in sorted(public_keys | account_keys | public_held_keys
                      | join_failed_keys):
        if key in join_failed_keys:
            observation, reason = OBSERVED_UNRESOLVED, UNRESOLVED_JOIN_FAILED
        else:
            observation, reason = classify(
                key, public_keys=public_keys, account_keys=account_keys,
                public_health=public_health, account_health=account_health,
                public_held_keys=public_held_keys)
        if observation != OBSERVED_UNRESOLVED and reason is not None:
            raise AccountVisibilityError(
                "a resolved programme cannot carry a reason")
        if observation == OBSERVED_UNRESOLVED and reason not in UNRESOLVED_REASONS:
            raise AccountVisibilityError("unresolved reason is unsupported")
        claim, value = access_claim(provider, evidence_by_key.get(key))
        counts[observation] += 1
        claims[claim] += 1
        rows.append({
            "access_claim": claim,
            "access_evidence": value,
            "access_evidence_field": PROVIDER_ACCESS_EVIDENCE[provider]["field"],
            "account_present": key in account_keys,
            "canonical_program_key": key,
            "observation": observation,
            "public_held": key in public_held_keys,
            "public_present": key in public_keys,
            "subject_key": subject_key(provider, key),
            "unresolved_reason": reason,
        })
        if set(rows[-1]) != set(ROW_FIELDS):
            raise AccountVisibilityError("visibility row schema mismatch")

    return {
        "access_claim_counts": claims,
        "account_health": account_health,
        "account_program_count": len(account_keys),
        "counts": counts,
        "programs": rows,
        "provider": provider,
        "public_health": public_health,
        "public_held_count": len(public_held_keys),
        "public_program_count": len(public_keys),
        "visibility_schema_version": VISIBILITY_SCHEMA_VERSION,
    }


def digest(artifact):
    """Deterministic content identity, so a repeat is recognisable as one."""

    return hashlib.sha256(json.dumps(artifact, sort_keys=True,
                                     separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")
                          ).hexdigest()


# ------------------------------------------------------------- translation

# Bugcrowd reached this contract first and its live artifact is the proof that
# it works; the only difference is vocabulary.  Translating rather than
# re-deriving is what keeps its existing rows meaning exactly what they meant.
_BUGCROWD_OBSERVATION = {
    "PUBLIC_AND_AUTH": OBSERVED_BOTH,
    "PUBLIC_ONLY": OBSERVED_PUBLIC_ONLY,
    "AUTH_ONLY": OBSERVED_ACCOUNT_ONLY,
    "UNRESOLVED": OBSERVED_UNRESOLVED,
}
_BUGCROWD_REASON = {
    "PUBLIC_LOCAL_HOLD": UNRESOLVED_PUBLIC_LOCAL_HOLD,
    "PUBLIC_SOURCE_UNHEALTHY": UNRESOLVED_PUBLIC_UNHEALTHY,
    "AUTH_SOURCE_UNHEALTHY": UNRESOLVED_ACCOUNT_UNHEALTHY,
    "BOTH_SOURCES_UNHEALTHY": UNRESOLVED_BOTH_UNHEALTHY,
    None: None,
}


def from_bugcrowd_presence(artifact, *, evidence_by_key=None):
    """Read an existing Bugcrowd presence artifact in the shared vocabulary."""

    if not isinstance(artifact, dict) or "programs" not in artifact:
        raise AccountVisibilityError("presence artifact is malformed")
    evidence_by_key = evidence_by_key or {}
    rows = []
    counts = {name: 0 for name in OBSERVATION_CLASSES}
    claims = {name: 0 for name in ACCESS_CLAIMS}
    for row in artifact["programs"]:
        observation = _BUGCROWD_OBSERVATION.get(row.get("visibility"))
        if observation is None:
            raise AccountVisibilityError("presence visibility is unsupported")
        if row.get("unresolved_reason") not in _BUGCROWD_REASON:
            raise AccountVisibilityError("presence reason is unsupported")
        reason = _BUGCROWD_REASON[row.get("unresolved_reason")]
        key = row["canonical_program_key"]
        claim, value = access_claim(PROVIDER_BUGCROWD, evidence_by_key.get(key))
        counts[observation] += 1
        claims[claim] += 1
        rows.append({
            "access_claim": claim,
            "access_evidence": value,
            "access_evidence_field":
                PROVIDER_ACCESS_EVIDENCE[PROVIDER_BUGCROWD]["field"],
            "account_present": bool(row.get("auth_present")),
            "canonical_program_key": key,
            "observation": observation,
            # The presence artifact does not carry the held flag per row; the
            # hold survives as the unresolved reason, which is what a reader
            # acts on.
            "public_held": reason == UNRESOLVED_PUBLIC_LOCAL_HOLD,
            "public_present": bool(row.get("public_present")),
            "subject_key": subject_key(PROVIDER_BUGCROWD, key),
            "unresolved_reason": reason,
        })
    return {
        "access_claim_counts": claims,
        "account_health": artifact.get("auth_health"),
        "account_program_count": artifact.get("auth_program_count"),
        "counts": counts,
        "programs": rows,
        "provider": PROVIDER_BUGCROWD,
        "public_health": artifact.get("public_health"),
        "public_held_count": sum(1 for row in rows if row["public_held"]),
        "public_program_count": artifact.get("public_program_count"),
        "visibility_schema_version": VISIBILITY_SCHEMA_VERSION,
    }


# ------------------------------------------------------------- transitions


def transitions(previous, current):
    """Where the shared meaning genuinely moved, and nowhere else.

    Keyed on the cross-provider subject, so a programme appearing, vanishing
    and returning is three transitions rather than one confusing diff.  A
    repeated identical artifact yields nothing at all.
    """

    def indexed(artifact):
        if artifact is None:
            return {}
        if not isinstance(artifact, dict) or "programs" not in artifact:
            raise AccountVisibilityError("visibility artifact is malformed")
        return {row["subject_key"]: row for row in artifact["programs"]}

    before, after = indexed(previous), indexed(current)
    moved = []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        was = (old["observation"], old["access_claim"]) if old else (None, None)
        now = (new["observation"], new["access_claim"]) if new else (None, None)
        if was == now:
            continue
        moved.append({
            "new_access_claim": now[1],
            "new_observation": now[0],
            "previous_access_claim": was[1],
            "previous_observation": was[0],
            "subject_key": key,
            "unresolved_reason": (new or {}).get("unresolved_reason"),
        })
    return moved
