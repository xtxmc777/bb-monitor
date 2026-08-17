#!/usr/bin/env python3

"""Bugcrowd public/auth presence reconciliation and semantic facts (2A-2d.1).

Two independent views of one provider now run side by side: the public mirror
and the authenticated account view.  Neither is a superset of the other and
neither is authoritative on its own, so this module answers the two questions
that follow from that -- which programs each side can see, and when two alerts
from the two streams are describing the same thing that happened at Bugcrowd.

Nothing here sends, suppresses or intercepts anything.  It derives; delivery
policy is a later slice and is deliberately not wired in.

Presence is deliberately not visibility.  A program the account sees and the
public mirror does not is AUTH_ONLY and nothing more -- not private, not
invite-only.  Those words require evidence this layer does not have, and the
catalog's own ``isPrivate`` flag is provider-controlled input rather than a
reconciled conclusion, so it is recorded and not believed.

The rule that matters most is negative: a source that is stale, failed or
unavailable cannot prove that anything is absent.  Absence is only meaningful
between two views that were both healthy at the same time, which is why
UNRESOLVED exists and why it is the default rather than the exception.

Our own failures count as unavailability too, and that turned out to matter on
the first real data.  The public accepted view holds 234 programs while the
public source served 250 and our normalizer held 16 -- read naively, those 16
look like programs only the account can see, which would have been a fabricated
intelligence signal produced entirely by our own normalizer.  So the held set is
a third input, and a program missing from the accepted view because we could not
normalize it is UNRESOLVED, never AUTH_ONLY.

Semantic facts are keyed on what the provider did, not on who noticed, and that
takes three identities rather than one.  The *subject* is an asset of a program.
The *transition signature* is the kind of change -- and it is deliberately not a
delivery identity, because an asset added, removed and added again produces the
same signature twice and those are two different things that both deserve an
alert.  The *occurrence* is one concrete happening, numbered per subject, and it
is the only identity a cross-source dedupe may ever suppress on.  None of the
three carries the source, the account or a clock: two streams witnessing one
happening must agree, so who noticed travels beside the fact as provenance.
Existing public and auth event ids keep their own identities and are never
rewritten.

The join is the canonical (case-folded) Bugcrowd slug rather than the toolkit's
``record_id``.  Both sides happen to derive record ids the same way today, but
that identity is a function of the provider's own case-preserving engagement
URL, and a monitoring join must not break the day one side reports a different
spelling of the same program.  Whether the two sides agree on the derived ids is
measured as corroboration, never assumed as the mechanism.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


RECONCILIATION_SCHEMA_VERSION = 1
FACT_SCHEMA_VERSION = 1

PROVIDER = "bugcrowd"

SOURCE_PUBLIC = "public"
SOURCE_AUTH = "auth"
SOURCES = (SOURCE_AUTH, SOURCE_PUBLIC)

VISIBILITY_BOTH = "PUBLIC_AND_AUTH"
VISIBILITY_PUBLIC_ONLY = "PUBLIC_ONLY"
VISIBILITY_AUTH_ONLY = "AUTH_ONLY"
VISIBILITY_UNRESOLVED = "UNRESOLVED"
VISIBILITIES = (
    VISIBILITY_AUTH_ONLY,
    VISIBILITY_BOTH,
    VISIBILITY_PUBLIC_ONLY,
    VISIBILITY_UNRESOLVED,
)

HEALTH_OK = "HEALTHY"
HEALTH_UNUSABLE = "UNUSABLE"
HEALTH_STATES = (HEALTH_OK, HEALTH_UNUSABLE)

FACT_SCOPE_ADDED = "SCOPE_ASSET_ADDED"
FACT_SCOPE_REMOVED = "SCOPE_ASSET_REMOVED"
FACT_SCOPE_STATUS_CHANGED = "SCOPE_ASSET_STATUS_CHANGED"
FACT_TYPES = (
    FACT_SCOPE_ADDED,
    FACT_SCOPE_REMOVED,
    FACT_SCOPE_STATUS_CHANGED,
)

# Only these two can be expressed by both sides today.  A status change is
# representable by the authenticated stream alone, so it is never a dedupe
# candidate -- see ``dedupe_candidate``.
SYMMETRIC_FACT_TYPES = (FACT_SCOPE_ADDED, FACT_SCOPE_REMOVED)

SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"
SCOPE_STATUSES = (SCOPE_IN, SCOPE_OUT)

RECORD_SCOPE = "scope"

PROGRAM_FIELDS = (
    "auth_present",
    "canonical_program_key",
    "public_present",
    "unresolved_reason",
    "visibility",
)

# Why a program could not be classified.  Closed, and carried only by an
# UNRESOLVED row: a resolved program has nothing to explain.
UNRESOLVED_PUBLIC_LOCAL_HOLD = "PUBLIC_LOCAL_HOLD"
UNRESOLVED_PUBLIC_UNHEALTHY = "PUBLIC_SOURCE_UNHEALTHY"
UNRESOLVED_AUTH_UNHEALTHY = "AUTH_SOURCE_UNHEALTHY"
UNRESOLVED_BOTH_UNHEALTHY = "BOTH_SOURCES_UNHEALTHY"
UNRESOLVED_REASONS = (
    UNRESOLVED_AUTH_UNHEALTHY,
    UNRESOLVED_BOTH_UNHEALTHY,
    UNRESOLVED_PUBLIC_LOCAL_HOLD,
    UNRESOLVED_PUBLIC_UNHEALTHY,
)

OCCURRENCE_SCHEMA_VERSION = 1
SUBJECT_STATE_SCHEMA_VERSION = 1

# What the fact is about.  No transition, no source, no clock.
SUBJECT_KEY_FIELDS = (
    "asset_type",
    "canonical_asset_value",
    "canonical_program_key",
    "provider",
)

# What kind of change it is.  Shared by every recurrence of that change.
SIGNATURE_KEY_FIELDS = (
    "fact_schema_version",
    "fact_type",
    "new_scope_status",
    "old_scope_status",
)

FACT_KEY_FIELDS = SUBJECT_KEY_FIELDS + SIGNATURE_KEY_FIELDS

FACT_FIELDS = FACT_KEY_FIELDS + ("provenance",)

# Reconciled presence of one subject, as far as we have proven it.
SUBJECT_UNKNOWN = "UNKNOWN"
SUBJECT_PRESENT = "PRESENT"
SUBJECT_ABSENT = "ABSENT"
SUBJECT_STATES = (SUBJECT_ABSENT, SUBJECT_PRESENT, SUBJECT_UNKNOWN)

SUBJECT_STATE_FIELDS = (
    "occurrence_id",
    "occurrence_seq",
    "semantic_subject_id",
    "state",
    "subject_state_schema_version",
    "transition_signature",
    "witnessed_accounts",
    "witnessed_sources",
)

OUTCOME_OPENED = "OCCURRENCE_OPENED"
OUTCOME_WITNESSED = "OCCURRENCE_WITNESSED"
OUTCOME_REPEATED = "WITNESS_REPEATED"
OUTCOME_NOT_SYMMETRIC = "NOT_SYMMETRIC"
OUTCOMES = (
    OUTCOME_NOT_SYMMETRIC,
    OUTCOME_OPENED,
    OUTCOME_REPEATED,
    OUTCOME_WITNESSED,
)

# Correctness never depends on how long old occurrences are kept: the current
# per-subject state and sequence carry everything needed to tell a duplicate
# witness from a later recurrence.  How much *history* to keep for diagnostics
# is a storage question, and it is deliberately still open.
HISTORICAL_OCCURRENCE_RETENTION_DAYS = None

PROVENANCE_FIELDS = ("account_alias", "source", "source_event_id")

ARTIFACT_FIELDS = (
    "auth_account_alias",
    "auth_catalog_digest",
    "auth_health",
    "auth_program_count",
    "counts",
    "programs",
    "provider",
    "public_accepted_root_id",
    "public_generation",
    "public_health",
    "public_held_count",
    "public_program_count",
    "reconciliation_schema_version",
    "semantic_sha256",
)

MAX_PROGRAMS = 20000
MAX_KEY_CHARS = 300
MAX_VALUE_CHARS = 1000
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ENGAGEMENT_RE = re.compile(
    r"^bugcrowd:https://bugcrowd\.com/engagements/(?P<slug>[A-Za-z0-9._-]{1,100})$"
)


import provider_delivery_gate as _gate


class ReconcileError(ValueError):
    """One closed failure type for every refusal in this layer."""


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


# ------------------------------------------------------------ join identity


def canonical_program_key(provider_program_key):
    """Case-folded Bugcrowd program identity, derived from the provider key.

    The provider key embeds the engagement URL with the provider's own spelling
    preserved, which is right for addressing and wrong for joining: two sides
    that disagree about capitalisation are still looking at one program.
    """

    if not isinstance(provider_program_key, str) or not provider_program_key:
        raise ReconcileError("provider program key is missing")
    if len(provider_program_key) > MAX_KEY_CHARS:
        raise ReconcileError("provider program key exceeds its bound")
    matched = ENGAGEMENT_RE.match(provider_program_key)
    if matched is None:
        raise ReconcileError("provider program key is not a bugcrowd engagement")
    return f"{PROVIDER}:{matched.group('slug').lower()}"


def canonical_program_key_from_slug(slug):
    """The same identity, for inputs that carry a slug rather than a full key."""

    if not isinstance(slug, str) or not slug:
        raise ReconcileError("program slug is missing")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", slug):
        raise ReconcileError("program slug is invalid")
    return f"{PROVIDER}:{slug.lower()}"


# --------------------------------------------------------------- presence


def _bounded_keys(keys, *, label):
    unique = set()
    for key in keys:
        if not isinstance(key, str) or not key:
            raise ReconcileError(f"{label} key is malformed")
        unique.add(key)
    if len(unique) > MAX_PROGRAMS:
        raise ReconcileError(f"{label} program set exceeds its bound")
    return unique


def classify_presence(key, *, public_keys, auth_keys, public_health, auth_health,
                      public_held_keys=frozenset()):
    """One program, one closed verdict.  Absence needs a healthy witness.

    ``public_keys`` is what the public side *accepted*, and that is not the same
    question as what the public side *saw*.  A program the public source served
    but our own normalizer held is missing from the accepted view for a reason
    that says nothing about Bugcrowd, so it is UNRESOLVED rather than AUTH_ONLY.
    Reading a local hold as a visibility difference is exactly how a monitor
    invents an intelligence signal out of its own failure.
    """

    for health in (public_health, auth_health):
        if health not in HEALTH_STATES:
            raise ReconcileError("source health is unsupported")
    in_public = key in public_keys
    in_auth = key in auth_keys
    public_held = key in public_held_keys
    if in_public and public_held:
        raise ReconcileError("program is both accepted and held by the public side")
    public_usable = public_health == HEALTH_OK
    auth_usable = auth_health == HEALTH_OK

    if in_public and in_auth:
        # Agreement needs no health argument: both sides positively saw it.
        return VISIBILITY_BOTH, None
    if in_public and not in_auth:
        # Only a healthy auth view may be quoted as saying "not here".
        if auth_usable:
            return VISIBILITY_PUBLIC_ONLY, None
        return VISIBILITY_UNRESOLVED, UNRESOLVED_AUTH_UNHEALTHY
    if in_auth and not in_public:
        if public_held:
            return VISIBILITY_UNRESOLVED, UNRESOLVED_PUBLIC_LOCAL_HOLD
        if not public_usable:
            return VISIBILITY_UNRESOLVED, UNRESOLVED_PUBLIC_UNHEALTHY
        return VISIBILITY_AUTH_ONLY, None
    if public_held:
        # Held on the public side and absent from the account view: neither
        # side is in a position to answer.
        if not auth_usable:
            return VISIBILITY_UNRESOLVED, UNRESOLVED_BOTH_UNHEALTHY
        return VISIBILITY_UNRESOLVED, UNRESOLVED_PUBLIC_LOCAL_HOLD
    raise ReconcileError("program belongs to neither view")


def reconcile_presence(
    *,
    public_keys,
    auth_keys,
    public_health,
    auth_health,
    account_alias,
    public_held_keys=frozenset(),
    public_generation=None,
    public_accepted_root_id=None,
    auth_catalog_digest=None,
):
    """Build the whole presence artifact.  Pure; reads and writes nothing."""

    if not ALIAS_RE.fullmatch(account_alias or ""):
        raise ReconcileError("account alias is invalid")
    public_keys = _bounded_keys(public_keys, label="public")
    auth_keys = _bounded_keys(auth_keys, label="auth")
    public_held_keys = _bounded_keys(public_held_keys, label="public held")
    if public_keys & public_held_keys:
        raise ReconcileError("public side both accepted and held a program")

    programs = []
    counts = {name: 0 for name in VISIBILITIES}
    for key in sorted(public_keys | auth_keys | public_held_keys):
        visibility, reason = classify_presence(
            key,
            public_keys=public_keys,
            auth_keys=auth_keys,
            public_health=public_health,
            auth_health=auth_health,
            public_held_keys=public_held_keys,
        )
        if visibility != VISIBILITY_UNRESOLVED and reason is not None:
            raise ReconcileError("a resolved program cannot carry a reason")
        if visibility == VISIBILITY_UNRESOLVED and reason not in UNRESOLVED_REASONS:
            raise ReconcileError("unresolved reason is unsupported")
        counts[visibility] += 1
        programs.append(
            {
                "auth_present": key in auth_keys,
                "canonical_program_key": key,
                "public_present": key in public_keys,
                # Null unless the row is UNRESOLVED: a resolved program has
                # nothing to explain, and an empty explanation is not a value.
                "unresolved_reason": reason,
                "visibility": visibility,
            }
        )

    artifact = {
        "auth_account_alias": account_alias,
        "auth_catalog_digest": auth_catalog_digest,
        "auth_health": auth_health,
        "auth_program_count": len(auth_keys),
        "counts": counts,
        "programs": programs,
        "provider": PROVIDER,
        "public_accepted_root_id": public_accepted_root_id,
        "public_generation": public_generation,
        "public_health": public_health,
        "public_held_count": len(public_held_keys),
        "public_program_count": len(public_keys),
        "reconciliation_schema_version": RECONCILIATION_SCHEMA_VERSION,
        # Stamped last: the digest covers everything above it.
        "semantic_sha256": None,
    }
    body = {key: value for key, value in artifact.items() if key != "semantic_sha256"}
    artifact["semantic_sha256"] = hashlib.sha256(_canonical_bytes(body)).hexdigest()
    if set(artifact) != set(ARTIFACT_FIELDS):
        raise ReconcileError("reconciliation artifact schema mismatch")
    return artifact


def validate_artifact(artifact):
    """Check an artifact the way a reader must, not the way a writer hopes."""

    if not isinstance(artifact, dict) or set(artifact) != set(ARTIFACT_FIELDS):
        raise ReconcileError("reconciliation artifact schema mismatch")
    if artifact["reconciliation_schema_version"] != RECONCILIATION_SCHEMA_VERSION:
        raise ReconcileError("reconciliation artifact version mismatch")
    body = {key: value for key, value in artifact.items() if key != "semantic_sha256"}
    if artifact["semantic_sha256"] != hashlib.sha256(
        _canonical_bytes(body)
    ).hexdigest():
        raise ReconcileError("reconciliation artifact digest does not match")
    total = sum(artifact["counts"].values())
    if total != len(artifact["programs"]):
        raise ReconcileError("reconciliation counts do not match its programs")
    for row in artifact["programs"]:
        if set(row) != set(PROGRAM_FIELDS):
            raise ReconcileError("reconciliation program row schema mismatch")
        if row["visibility"] not in VISIBILITIES:
            raise ReconcileError("reconciliation visibility is unsupported")
        if row["visibility"] == VISIBILITY_UNRESOLVED:
            if row["unresolved_reason"] not in UNRESOLVED_REASONS:
                raise ReconcileError("unresolved reason is unsupported")
        elif row["unresolved_reason"] is not None:
            raise ReconcileError("a resolved program cannot carry a reason")
    return artifact


# --------------------------------------------------------- semantic facts


def _asset_index(records):
    """Index scope records by their canonical, source-independent identity."""

    rows = {}
    for record in records or []:
        inner = record["record"] if isinstance(record, dict) and "record" in record else record
        if not isinstance(inner, dict):
            raise ReconcileError("scope record is not an object")
        if inner.get("record_kind") != RECORD_SCOPE:
            continue
        asset_type = inner.get("asset_type")
        value = inner.get("canonical_value")
        status = inner.get("scope_status")
        if not isinstance(asset_type, str) or not asset_type:
            raise ReconcileError("scope record has no asset type")
        if not isinstance(value, str) or not value:
            raise ReconcileError("scope record has no canonical value")
        if len(value) > MAX_VALUE_CHARS:
            raise ReconcileError("scope record canonical value exceeds its bound")
        if status not in SCOPE_STATUSES:
            raise ReconcileError("scope record status is unsupported")
        identity = (asset_type, value)
        if identity in rows:
            raise ReconcileError("program repeats a canonical asset identity")
        rows[identity] = inner
    return rows


def fact(*, canonical_key, asset_type, canonical_value, fact_type,
         old_status=None, new_status=None, source, account_alias=None,
         source_event_id=None):
    """One provider fact plus the provenance of whoever noticed it."""

    if fact_type not in FACT_TYPES:
        raise ReconcileError("fact type is unsupported")
    if source not in SOURCES:
        raise ReconcileError("fact source is unsupported")
    for status in (old_status, new_status):
        if status is not None and status not in SCOPE_STATUSES:
            raise ReconcileError("fact scope status is unsupported")
    if fact_type == FACT_SCOPE_STATUS_CHANGED and (
        old_status is None or new_status is None or old_status == new_status
    ):
        raise ReconcileError("status change needs two different statuses")
    return {
        "asset_type": asset_type,
        "canonical_asset_value": canonical_value,
        "canonical_program_key": canonical_key,
        "fact_schema_version": FACT_SCHEMA_VERSION,
        "fact_type": fact_type,
        "new_scope_status": new_status,
        "old_scope_status": old_status,
        "provider": PROVIDER,
        # Beside the fact, never inside it.
        "provenance": {
            "account_alias": account_alias,
            "source": source,
            "source_event_id": source_event_id,
        },
    }


def semantic_subject(item):
    """What the fact is about: one asset of one program.  No transition here."""

    if not isinstance(item, dict):
        raise ReconcileError("fact is not an object")
    missing = set(SUBJECT_KEY_FIELDS) - set(item)
    if missing:
        raise ReconcileError("fact is missing subject fields")
    return {field: item[field] for field in SUBJECT_KEY_FIELDS}


def _legacy_semantic_subject_id(item):
    """The pre-cutover algorithm, retained as the comparison side."""

    return hashlib.sha256(_canonical_bytes(semantic_subject(item))).hexdigest()


def semantic_subject_id(item):
    """Delegated to the provider-neutral core, and checked against the old one.

    One implementation of identity is the point of generalising the gate: if
    Bugcrowd and Intigriti computed subjects separately they could drift, and
    a drift here silently splits a subject's history.  The legacy algorithm is
    kept beside it and compared on every call, so a divergence fails closed
    instead of quietly picking a winner.  Thirteen live occurrences reproduce
    identically through both.
    """

    legacy = _legacy_semantic_subject_id(item)
    generic = _gate.semantic_subject_id(item)
    if legacy != generic:
        raise ReconcileError("subject identity diverged from the generic core")
    return generic


def transition_signature(item):
    """The *kind* of transition, not one happening of it.

    Two additions of the same asset a month apart share this signature, which
    is precisely why it must never be used as a durable delivery identity.
    """

    missing = set(SIGNATURE_KEY_FIELDS) - set(item)
    if missing:
        raise ReconcileError("fact is missing transition fields")
    if item["fact_type"] not in FACT_TYPES:
        raise ReconcileError("fact type is unsupported")
    key = {field: item[field] for field in SIGNATURE_KEY_FIELDS}
    key["semantic_subject_id"] = semantic_subject_id(item)
    legacy = hashlib.sha256(_canonical_bytes(key)).hexdigest()
    generic = _gate.transition_signature(item)
    if legacy != generic:
        raise ReconcileError("transition signature diverged from the generic core")
    return generic


def occurrence_id(subject_id, occurrence_seq, signature):
    """One concrete happening of one transition of one subject.

    The sequence number is what separates a recurrence from a duplicate: the
    third addition of an asset is occurrence 3, and no ledger entry for
    occurrence 1 can be mistaken for it.  Source, account and wall clock are
    absent on purpose -- two sources witnessing one happening must agree.
    """

    if not isinstance(occurrence_seq, int) or isinstance(occurrence_seq, bool):
        raise ReconcileError("occurrence sequence is not an integer")
    if occurrence_seq < 1:
        raise ReconcileError("occurrence sequence starts at one")
    legacy = hashlib.sha256(
        _canonical_bytes(
            {
                "occurrence_schema_version": OCCURRENCE_SCHEMA_VERSION,
                "occurrence_seq": occurrence_seq,
                "semantic_subject_id": subject_id,
                "transition_signature": signature,
            }
        )
    ).hexdigest()
    generic = _gate.occurrence_id(subject_id, occurrence_seq, signature)
    if legacy != generic:
        raise ReconcileError("occurrence identity diverged from the generic core")
    return generic


def dedupe_candidate(item):
    """Whether both streams could ever express this fact.

    A status change is not a candidate: the public event layer collapses it
    into a program change with no asset movement and emits nothing, so treating
    it as deduplicable would mean suppressing the only stream that can report
    it at all.
    """

    return item["fact_type"] in SYMMETRIC_FACT_TYPES


def target_state(fact_type):
    if fact_type == FACT_SCOPE_ADDED:
        return SUBJECT_PRESENT
    if fact_type == FACT_SCOPE_REMOVED:
        return SUBJECT_ABSENT
    raise ReconcileError("fact type has no presence target")


def new_subject_state(subject_id):
    """The state of a subject nobody has reconciled yet."""

    return {
        "occurrence_id": None,
        "occurrence_seq": 0,
        "semantic_subject_id": subject_id,
        "state": SUBJECT_UNKNOWN,
        "subject_state_schema_version": SUBJECT_STATE_SCHEMA_VERSION,
        "transition_signature": None,
        "witnessed_accounts": [],
        "witnessed_sources": [],
    }


def admit(state, item):
    """Fold one witnessed fact into a subject's reconciled state.

    Returns the next state and the decision a delivery layer would take.  This
    is the whole correction: a transition is a duplicate only when it agrees
    with the occurrence that is *currently* open, and a transition that moves
    the subject somewhere else always opens a new one.

    Ambiguity is resolved towards telling the user twice rather than not at
    all.  A late witness whose signature matches an occurrence that has since
    been superseded is not attached to it -- there is no evidence it is that
    old witness rather than a real recurrence, and suppressing a real scope
    change is the worse error.
    """

    if not isinstance(state, dict) or set(state) != set(SUBJECT_STATE_FIELDS):
        raise ReconcileError("subject state schema mismatch")
    if state["subject_state_schema_version"] != SUBJECT_STATE_SCHEMA_VERSION:
        raise ReconcileError("subject state version mismatch")
    subject_id = semantic_subject_id(item)
    if state["semantic_subject_id"] != subject_id:
        raise ReconcileError("subject state is of another subject")
    source = item["provenance"]["source"]
    if source not in SOURCES:
        raise ReconcileError("fact source is unsupported")
    account = item["provenance"].get("account_alias")

    if not dedupe_candidate(item):
        # Presence is unchanged by a status flip, so it opens no occurrence and
        # is never suppressed: only one stream can express it at all.
        return dict(state), {
            "deliver": True,
            "occurrence_id": None,
            "outcome": OUTCOME_NOT_SYMMETRIC,
        }

    signature = transition_signature(item)
    destination = target_state(item["fact_type"])

    if state["state"] == destination:
        if state["transition_signature"] == signature:
            if source in state["witnessed_sources"] and (
                account is None or account in state["witnessed_accounts"]
            ):
                # Seen this exact witness before; idempotent, and silent.
                return dict(state), {
                    "deliver": False,
                    "occurrence_id": state["occurrence_id"],
                    "outcome": OUTCOME_REPEATED,
                }
            updated = dict(state)
            updated["witnessed_sources"] = sorted(
                set(state["witnessed_sources"]) | {source}
            )
            if account is not None:
                updated["witnessed_accounts"] = sorted(
                    set(state["witnessed_accounts"]) | {account}
                )
            return updated, {
                "deliver": False,
                "occurrence_id": state["occurrence_id"],
                "outcome": OUTCOME_WITNESSED,
            }
        # Same destination reached by a differently shaped transition: not
        # provably the same happening, so it is treated as its own.
        return _open(state, item, signature, destination, source, account)

    return _open(state, item, signature, destination, source, account)


def _open(state, item, signature, destination, source, account):
    sequence = state["occurrence_seq"] + 1
    updated = {
        "occurrence_id": occurrence_id(
            state["semantic_subject_id"], sequence, signature
        ),
        "occurrence_seq": sequence,
        "semantic_subject_id": state["semantic_subject_id"],
        "state": destination,
        "subject_state_schema_version": SUBJECT_STATE_SCHEMA_VERSION,
        "transition_signature": signature,
        "witnessed_accounts": [] if account is None else [account],
        "witnessed_sources": [source],
    }
    return updated, {
        "deliver": True,
        "occurrence_id": updated["occurrence_id"],
        "outcome": OUTCOME_OPENED,
    }


def facts_between(previous_records, current_records, *, canonical_key, source,
                  account_alias=None):
    """Derive the facts implied by two scope snapshots of one program."""

    before = _asset_index(previous_records)
    after = _asset_index(current_records)
    facts = []
    for identity in sorted(set(after) - set(before)):
        asset_type, value = identity
        facts.append(
            fact(
                canonical_key=canonical_key, asset_type=asset_type,
                canonical_value=value, fact_type=FACT_SCOPE_ADDED,
                new_status=after[identity]["scope_status"],
                source=source, account_alias=account_alias,
            )
        )
    for identity in sorted(set(before) - set(after)):
        asset_type, value = identity
        facts.append(
            fact(
                canonical_key=canonical_key, asset_type=asset_type,
                canonical_value=value, fact_type=FACT_SCOPE_REMOVED,
                old_status=before[identity]["scope_status"],
                source=source, account_alias=account_alias,
            )
        )
    for identity in sorted(set(before) & set(after)):
        old_status = before[identity]["scope_status"]
        new_status = after[identity]["scope_status"]
        if old_status == new_status:
            continue
        asset_type, value = identity
        facts.append(
            fact(
                canonical_key=canonical_key, asset_type=asset_type,
                canonical_value=value, fact_type=FACT_SCOPE_STATUS_CHANGED,
                old_status=old_status, new_status=new_status,
                source=source, account_alias=account_alias,
            )
        )
    return sorted(
        facts,
        key=lambda item: (
            item["fact_type"],
            item["asset_type"],
            item["canonical_asset_value"],
        ),
    )


def overlap(auth_facts, public_facts):
    """How far the two streams describe the same *kinds* of change.

    This measures transition signatures, which is the right question for
    "could these streams ever collide" and the wrong one for "may this be
    suppressed".  Suppression is decided by ``admit`` against the occurrence
    that is currently open, never by this.
    """

    auth_ids = {transition_signature(item) for item in auth_facts}
    public_ids = {transition_signature(item) for item in public_facts}
    matched = auth_ids & public_ids
    return {
        "auth_fact_count": len(auth_ids),
        "auth_only": len(auth_ids - public_ids),
        "matched": len(matched),
        "public_fact_count": len(public_ids),
        "public_only": len(public_ids - auth_ids),
    }


# ------------------------------------------------------------------- CLI


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ReconcileError("reconciliation arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--artifact", required=True, type=Path)
    return parser


def main(argv=None):
    """Validate one reconciliation artifact.  Derives nothing, sends nothing."""

    try:
        args = build_parser().parse_args(argv)
        artifact = validate_artifact(
            json.loads(args.artifact.read_text(encoding="utf-8"))
        )
    except (ReconcileError, OSError, ValueError) as exc:
        print(f"RECONCILE: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(json.dumps(artifact["counts"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
