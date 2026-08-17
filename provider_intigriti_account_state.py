#!/usr/bin/env python3

"""Durable state for the Intigriti account shadow: cursor, rotation, evidence.

The client next door can read a catalog, an activity window and a programme's
scope.  This file decides what to read next and what we are entitled to
conclude from it, and those are the two places where a monitor of this shape
actually fails.

Three things it refuses to do.

It does not trust a timestamp boundary.  ``createdSince`` may be inclusive or
exclusive -- we have not been told which -- and clocks on the far side of an
API move for reasons nobody tells us about.  So the cursor always re-asks for
an overlapping window and removes what it has already accepted, by identity.
That makes the boundary's semantics irrelevant instead of assumed, and it means
a crash between reading and persisting costs a repeat, never a gap.

It does not let a failure move state.  A failed request, a drifted schema, a
403 that might be a rate limit: the cursor stays exactly where it was.  State
advances only after an accepted artifact, in that order, which is the same rule
the Bugcrowd delivery gate had to learn the hard way.

And it does not let one signal become an oracle by habit.  Activities, the
scope version id and the scope digest are recorded side by side so that a later
slice can promote one *on evidence*.  A finite run can disprove such a claim and
can never prove it, so the verdict this file emits says "unfalsified so far,
over N observations" and never "proven".  Until then the refresh strategy is
activity-driven *plus* a bounded rotation over everything else, because "no
activity, so never look again" is precisely how the mirror went quiet for three
days without anyone noticing.
"""

import argparse
import hashlib
import json
import sys


CURSOR_SCHEMA_VERSION = 1
VERIFICATION_SCHEMA_VERSION = 1

# One hour of overlap against boundary semantics and clock skew.  Cheap: the
# activity feed is small, and a repeated activity costs a dedupe, not an alert.
DEFAULT_OVERLAP_SECONDS = 3600
MAX_RETAINED_IDENTITIES = 5000
# One cycle's whole capacity: signals first, rotation fills the rest.
DEFAULT_REFRESH_BATCH = 10

CURSOR_FIELDS = (
    "account_alias",
    "accepted_activity_count",
    "bootstrap_created_since",
    "created_since",
    "cursor_schema_version",
    "history_before_bootstrap_unobserved",
    "overlap_seconds",
    "retained",
    "retained_truncated",
)

# What a refresh decision is grounded in.  Ordered by how much we trust it.
REASON_APPEARED = "APPEARED_IN_CATALOG"
REASON_CATALOG_CHANGED = "CATALOG_ROW_CHANGED"
REASON_ACTIVITY = "ACTIVITY_SIGNALLED"
REASON_ROTATION = "ROTATING_VERIFICATION"
REFRESH_REASONS = (
    REASON_ACTIVITY,
    REASON_APPEARED,
    REASON_CATALOG_CHANGED,
    REASON_ROTATION,
)

# Correlations between the three signals and the ground truth we can compute.
CORRELATION_NO_CHANGE = "NO_CHANGE_OBSERVED"
CORRELATION_SIGNALLED = "SCOPE_CHANGED_AND_SIGNALLED"
CORRELATION_SILENT = "SCOPE_CHANGED_WITHOUT_SIGNAL"
CORRELATION_FALSE_ALARM = "SIGNALLED_WITHOUT_SCOPE_CHANGE"
CORRELATIONS = (
    CORRELATION_FALSE_ALARM,
    CORRELATION_NO_CHANGE,
    CORRELATION_SIGNALLED,
    CORRELATION_SILENT,
)

ORACLE_DISPROVEN = "DISPROVEN"
ORACLE_CANDIDATE = "CANDIDATE_UNFALSIFIED"
ORACLE_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"

SIGNAL_ACTIVITY = "activity"
SIGNAL_VERSION = "scope_version_id"
SIGNAL_CATALOG = "catalog_row"
SIGNALS = (SIGNAL_ACTIVITY, SIGNAL_CATALOG, SIGNAL_VERSION)


class IntigritiAccountStateError(ValueError):
    """One closed failure type for state transitions."""


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(body):
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


# --------------------------------------------------------------------- cursor


def initial_cursor(account_alias, *, bootstrap_created_since=None,
                   overlap_seconds=DEFAULT_OVERLAP_SECONDS):
    """A cursor that has accepted nothing and admits it.

    ``bootstrap_created_since`` is where the first query starts.  Everything
    before it is recorded as unobserved rather than as "no activity" -- we did
    not watch that time, and a state file that cannot tell those apart will
    eventually be read as if it could.
    """

    if not isinstance(account_alias, str) or not account_alias:
        raise IntigritiAccountStateError("account alias is required")
    if isinstance(overlap_seconds, bool) or not isinstance(overlap_seconds, int):
        raise IntigritiAccountStateError("overlap is not a count of seconds")
    if overlap_seconds < 0:
        raise IntigritiAccountStateError("overlap cannot be negative")
    if bootstrap_created_since is not None and (
        isinstance(bootstrap_created_since, bool)
        or not isinstance(bootstrap_created_since, int)
        or bootstrap_created_since < 0
    ):
        raise IntigritiAccountStateError("bootstrap boundary is not epoch seconds")
    return {
        "account_alias": account_alias,
        "accepted_activity_count": 0,
        "bootstrap_created_since": bootstrap_created_since,
        "created_since": None,
        "cursor_schema_version": CURSOR_SCHEMA_VERSION,
        "history_before_bootstrap_unobserved": True,
        "overlap_seconds": overlap_seconds,
        "retained": [],
        "retained_truncated": False,
    }


def _validate_cursor(cursor):
    if not isinstance(cursor, dict) or set(cursor) != set(CURSOR_FIELDS):
        raise IntigritiAccountStateError("cursor schema mismatch")
    if cursor["cursor_schema_version"] != CURSOR_SCHEMA_VERSION:
        raise IntigritiAccountStateError("cursor schema version is unsupported")
    return cursor


def query_created_since(cursor):
    """The boundary to ask the provider for -- deliberately behind the cursor.

    Asking from exactly where we stopped would depend on the boundary being
    inclusive.  Asking from an hour earlier depends on nothing.
    """

    _validate_cursor(cursor)
    if cursor["created_since"] is None:
        return cursor["bootstrap_created_since"]
    return max(0, cursor["created_since"] - cursor["overlap_seconds"])


def _retained_counts(cursor):
    counts = {}
    for entry in cursor["retained"]:
        counts[entry["activity_identity"]] = entry["count"]
    return counts


def novel_activities(cursor, artifact):
    """The activities in this window we have not already accepted.

    A multiset difference, not a set difference.  Two activities that hash
    alike are not assumed to be the same activity: if the window holds three
    and we accepted two, one is new.  Set semantics here would silently
    suppress a real repeat, which is the failure we care about; multiset
    semantics can at worst repeat one, which is the failure we can live with.
    """

    _validate_cursor(cursor)
    if not isinstance(artifact, dict) or "records" not in artifact:
        raise IntigritiAccountStateError("activity artifact is malformed")
    seen = _retained_counts(cursor)
    novel = []
    used = {}
    for record in sorted(
        artifact["records"],
        key=lambda row: (row["created_at"], row["program_id"],
                         row["activity_identity"]),
    ):
        key = record["activity_identity"]
        used[key] = used.get(key, 0) + 1
        if used[key] <= seen.get(key, 0):
            continue
        novel.append(record)
    return novel


def advance_cursor(cursor, artifact, *, accepted):
    """Move the cursor -- but only once the artifact is durably accepted.

    ``accepted=False`` returns the cursor unchanged, and that is the whole
    point: a failed fetch, a drifted schema or a 403 that might be a rate limit
    must leave the cursor exactly where it was, so the next run re-reads the
    same window instead of stepping over it.
    """

    _validate_cursor(cursor)
    if not accepted:
        return dict(cursor)
    if not isinstance(artifact, dict) or "records" not in artifact:
        raise IntigritiAccountStateError("activity artifact is malformed")

    records = artifact["records"]
    if not records:
        # Nothing happened in the window we asked for.  The boundary does not
        # move: moving it would step over time we have no evidence about.
        moved = dict(cursor)
        moved["retained"] = list(cursor["retained"])
        return moved

    newest = max(record["created_at"] for record in records)
    created_since = max(newest, cursor["created_since"] or 0)
    floor = created_since - cursor["overlap_seconds"]

    counts = {}
    for record in records:
        if record["created_at"] < floor:
            continue
        key = record["activity_identity"]
        counts[key] = counts.get(key, 0) + 1
    # Carry forward what the previous window retained inside the new floor, so
    # an identity seen once before and once now is not counted as two new ones.
    stamps = {
        record["activity_identity"]: record["created_at"] for record in records
    }
    for entry in cursor["retained"]:
        key = entry["activity_identity"]
        if entry["created_at"] < floor:
            continue
        stamps.setdefault(key, entry["created_at"])
        counts[key] = max(counts.get(key, 0), entry["count"])

    retained = [
        {
            "activity_identity": key,
            "count": counts[key],
            "created_at": stamps[key],
        }
        for key in sorted(counts)
    ]
    truncated = cursor["retained_truncated"]
    if len(retained) > MAX_RETAINED_IDENTITIES:
        # Dropping the oldest can only cause a re-delivery, never a gap.  Say so
        # in the state rather than trimming quietly.
        retained.sort(key=lambda entry: (entry["created_at"],
                                         entry["activity_identity"]))
        retained = retained[-MAX_RETAINED_IDENTITIES:]
        retained.sort(key=lambda entry: entry["activity_identity"])
        truncated = True

    moved = dict(cursor)
    moved["accepted_activity_count"] = (
        cursor["accepted_activity_count"] + len(novel_activities(cursor, artifact))
    )
    moved["created_since"] = created_since
    moved["retained"] = retained
    moved["retained_truncated"] = truncated
    return _validate_cursor(moved)


# ------------------------------------------------------------------- rotation


def initial_verification_state(account_alias):
    return {
        "account_alias": account_alias,
        # A programme we tried and could not read is stamped here but not in
        # ``verified_at_sequence``.  Keeping the two apart is what stops the
        # rotation from starving without ever claiming we validated something
        # we did not -- see ``record_verification``.
        "attempted_at_sequence": {},
        "sequence": 0,
        "verified_at_sequence": {},
        "verification_schema_version": VERIFICATION_SCHEMA_VERSION,
    }


def _rotation_stamp(state, program_id):
    """When the rotation last *reached* a programme, read or not.

    Ordering on validation alone looks right until a programme becomes
    permanently unreadable: it is never stamped, so it sorts first forever and
    is re-requested every single cycle.  Two such programmes cost a quarter of
    the batch; eight would consume the batch entirely and the rotation would
    stop advancing while still reporting that it ran.  Ordering on the last
    attempt keeps every programme in the queue exactly once per pass, whether
    or not the provider lets us read it.
    """

    verified = (state.get("verified_at_sequence") or {}).get(program_id)
    attempted = (state.get("attempted_at_sequence") or {}).get(program_id)
    stamps = [value for value in (verified, attempted) if value is not None]
    return max(stamps) if stamps else None


def _catalog_rows(catalog):
    if not isinstance(catalog, dict) or "programs" not in catalog:
        raise IntigritiAccountStateError("catalog artifact is malformed")
    return {row["program_id"]: row for row in catalog["programs"]}


def catalog_delta(previous_catalog, current_catalog):
    """Appeared, disappeared, and rows whose provider-visible content moved.

    A disappearance is reported, never acted on: a programme missing from one
    catalog read is not a programme that was removed, and this slice has no
    business deciding which it was.

    With no previous catalog nothing has *appeared*.  Calling every programme
    new on the first run would be both false -- they were there before we
    looked -- and expensive, since it would ask the first cycle to fetch the
    entire account.  A bootstrap has no baseline, and says so.
    """

    after = _catalog_rows(current_catalog)
    if not previous_catalog:
        return {
            "appeared": [],
            "bootstrap": True,
            "changed": [],
            "disappeared": [],
        }
    before = _catalog_rows(previous_catalog)
    appeared = sorted(set(after) - set(before))
    disappeared = sorted(set(before) - set(after))
    changed = sorted(
        key for key in set(before) & set(after)
        if _digest(before[key]) != _digest(after[key])
    )
    return {
        "appeared": appeared,
        "bootstrap": False,
        "changed": changed,
        "disappeared": disappeared,
    }


def select_refresh_batch(*, catalog, previous_catalog=None,
                         activity_program_ids=(), verification_state=None,
                         batch_size=DEFAULT_REFRESH_BATCH, budget=None):
    """What to fetch this cycle, strongest justification first.

    ``batch_size`` is the whole cycle's capacity, not the rotation's share: a
    day on which forty programmes change must not turn into forty extra
    requests on top of the rotation.  Signals fill the capacity first, the
    rotation fills whatever is left, and anything that did not fit is reported
    in ``deferred_count`` rather than dropped -- a plan that silently truncates
    reads downstream as complete coverage.

    One guarantee sits under all of it: the rotation reaches every
    account-visible programme eventually, whether or not a signal ever fires
    for it.  Without that, an activity feed that omits a programme's scope edit
    would hide that programme forever, and we have no evidence yet that it
    omits nothing.
    """

    if isinstance(batch_size, bool) or not isinstance(batch_size, int):
        raise IntigritiAccountStateError("batch size is not a count")
    if batch_size < 0:
        raise IntigritiAccountStateError("batch size cannot be negative")
    rows = _catalog_rows(catalog)
    state = verification_state or initial_verification_state(
        catalog.get("account_alias")
    )
    verified = state.get("verified_at_sequence") or {}

    delta = catalog_delta(previous_catalog, catalog)
    signalled = sorted({
        program_id for program_id in activity_program_ids
        if program_id in rows
    })

    # Strongest justification first.  A programme is claimed once, by the best
    # reason it has.
    candidates = []
    claimed = set()
    for reason, keys in (
        (REASON_APPEARED, delta["appeared"]),
        (REASON_CATALOG_CHANGED, delta["changed"]),
        (REASON_ACTIVITY, signalled),
    ):
        for key in keys:
            if key in rows and key not in claimed:
                claimed.add(key)
                candidates.append((key, reason))

    # Never reached sorts before ever reached; then the oldest pass wins, so
    # the rotation cannot starve a programme no signal ever mentions -- nor be
    # starved *by* one the provider will not let us read.
    rotation_order = sorted(
        (key for key in rows if key not in claimed),
        key=lambda key: (
            _rotation_stamp(state, key) is not None,
            _rotation_stamp(state, key) or 0,
            key,
        ),
    )
    candidates.extend((key, REASON_ROTATION) for key in rotation_order)

    capacity = batch_size
    if budget is not None:
        capacity = min(capacity, max(0, budget))
    taken = candidates[:capacity]
    # What did not fit is stated, never dropped silently: a plan that quietly
    # truncates reads downstream as "everything was covered".
    deferred = candidates[capacity:]
    deferred_by_reason = {}
    for _key, reason in deferred:
        deferred_by_reason[reason] = deferred_by_reason.get(reason, 0) + 1

    reasons = {key: reason for key, reason in taken}
    return {
        "appeared": delta["appeared"],
        "bootstrap": delta["bootstrap"],
        "catalog_changed": delta["changed"],
        "deferred_by_reason": {k: deferred_by_reason[k]
                               for k in sorted(deferred_by_reason)},
        "deferred_count": len(deferred),
        "disappeared": delta["disappeared"],
        "reasons": reasons,
        "rotation": sorted(
            key for key, why in reasons.items() if why == REASON_ROTATION
        ),
        "rotation_pending": max(0, len(rotation_order) - sum(
            1 for _key, why in taken if why == REASON_ROTATION
        )),
        "selected": sorted(reasons),
        "signalled": signalled,
        # Every programme is reached within this many cycles at this capacity,
        # even if no signal ever fires for it.
        "rotation_cycles_for_full_coverage": (
            None if capacity <= 0 else -(-len(rows) // capacity)
        ),
    }


def record_verification(verification_state, program_ids, *, attempted=()):
    """Stamp a rotation pass with a monotonic sequence, not a wall clock.

    A counter is deterministic and testable; a clock in durable state is a
    reason for two runs to disagree about the same facts.

    ``attempted`` is every programme the pass reached, including the ones the
    provider refused.  They move to the back of the rotation queue but are
    never recorded as verified: "we looked and were refused" and "we read it"
    are different facts and a state file that blurs them will be read as the
    stronger one.
    """

    state = dict(verification_state)
    state["sequence"] = state.get("sequence", 0) + 1
    verified = dict(state.get("verified_at_sequence") or {})
    reached = dict(state.get("attempted_at_sequence") or {})
    for program_id in program_ids:
        verified[program_id] = state["sequence"]
        reached[program_id] = state["sequence"]
    for program_id in attempted:
        reached[program_id] = state["sequence"]
    state["verified_at_sequence"] = verified
    state["attempted_at_sequence"] = reached
    return state


# ------------------------------------------------------------- change signals


def change_signal_row(program_id, *, previous_scope, current_scope,
                      activity_signalled, catalog_row_changed=False):
    """One programme, one observation, three signals against one ground truth.

    The ground truth is the scope digest, which is the only one of the four
    that is computed from the assets themselves.  Everything else is the
    provider telling us something changed, and the point of this row is to find
    out, over time, whether it tells us every time.
    """

    if previous_scope is None:
        return {
            "activity_signalled": bool(activity_signalled),
            "catalog_row_changed": bool(catalog_row_changed),
            "correlation": None,
            "first_observation": True,
            "program_id": program_id,
            "scope_digest_changed": None,
            "version_changed": None,
        }
    scope_changed = (
        previous_scope["semantic_sha256"] != current_scope["semantic_sha256"]
    )
    version_changed = (
        previous_scope["scope_version_id"] != current_scope["scope_version_id"]
    )
    signalled = bool(activity_signalled)
    if scope_changed and signalled:
        correlation = CORRELATION_SIGNALLED
    elif scope_changed:
        correlation = CORRELATION_SILENT
    elif signalled:
        correlation = CORRELATION_FALSE_ALARM
    else:
        correlation = CORRELATION_NO_CHANGE
    return {
        "activity_signalled": signalled,
        "catalog_row_changed": bool(catalog_row_changed),
        "correlation": correlation,
        "first_observation": False,
        "program_id": program_id,
        "scope_digest_changed": scope_changed,
        "version_changed": version_changed,
    }


# Named hypotheses.  The earlier verdict said "activity FALSIFIED", which read
# as "the provider's activity feed misses scope changes" and tested something
# much narrower: whether a *domains-version* activity preceded an *artifact*
# change.  Since artifact changes are dominated by programme status flips --
# which raise a status activity, not a domains one -- counterexamples were
# guaranteed and meant nothing.  Each hypothesis is now stated in full and
# judged only on the observations that can bear on it.
HYPOTHESIS_H1 = "H1_domains_activity_accompanies_targeting_change"
HYPOTHESIS_H2 = "H2_any_activity_accompanies_targeting_change"
HYPOTHESIS_H3 = "H3_status_activity_accompanies_program_status_change"
HYPOTHESES = (HYPOTHESIS_H1, HYPOTHESIS_H2, HYPOTHESIS_H3)


def hypothesis_status(rows):
    """Evaluate the named hypotheses over correlation rows of the new schema.

    A metadata-only artifact change is never a counterexample to H1 or H2:
    those are claims about *targeting* changes, and using an unrelated
    observation to refute them is how the previous verdict came to say
    something it had not measured.
    """

    if not isinstance(rows, list):
        raise IntigritiAccountStateError("correlation rows are malformed")
    comparable = [row for row in rows if not row.get("first_observation")]
    report = {}
    for name, population, signal in (
        (HYPOTHESIS_H1,
         [r for r in comparable if r.get("targeting_digest_changed")],
         "domains_activity"),
        (HYPOTHESIS_H2,
         [r for r in comparable if r.get("targeting_digest_changed")],
         "any_activity"),
        (HYPOTHESIS_H3,
         [r for r in comparable if r.get("program_status_changed")],
         "status_activity"),
    ):
        misses = [row for row in population if not row.get(signal)]
        if not population:
            verdict = ORACLE_INSUFFICIENT
        elif misses:
            verdict = ORACLE_DISPROVEN
        else:
            verdict = ORACLE_CANDIDATE
        report[name] = {
            "counterexamples": len(misses),
            "observations": len(comparable),
            "relevant_observations": len(population),
            "signal": signal,
            "verdict": verdict,
        }
    return report


def oracle_status(rows):
    """What the evidence so far entitles us to say about each signal.

    A finite run can disprove "every scope change raises this signal" with one
    counterexample and can never prove it, however long it runs.  So the only
    positive verdict available is "unfalsified over N observed scope changes",
    and it is reported with N attached so nobody can read it as certainty.
    """

    if not isinstance(rows, list):
        raise IntigritiAccountStateError("signal rows are malformed")
    comparable = [row for row in rows if not row["first_observation"]]
    changes = [row for row in comparable if row["scope_digest_changed"]]
    report = {}
    for signal, field in (
        (SIGNAL_ACTIVITY, "activity_signalled"),
        (SIGNAL_CATALOG, "catalog_row_changed"),
        (SIGNAL_VERSION, "version_changed"),
    ):
        misses = [row for row in changes if not row[field]]
        if not changes:
            verdict = ORACLE_INSUFFICIENT
        elif misses:
            verdict = ORACLE_DISPROVEN
        else:
            verdict = ORACLE_CANDIDATE
        report[signal] = {
            "counterexamples": len(misses),
            "observed_scope_changes": len(changes),
            "observations": len(comparable),
            "verdict": verdict,
        }
    return report


# ------------------------------------------------------------------ comparison


def presence_summary(*, account_keys, anonymous_keys, account_classes,
                     anonymous_healthy=True, account_healthy=True):
    """ANONYMOUS vs ACCOUNT, with the provider's class kept strictly beside it.

    ACCOUNT_ONLY is defined by which contexts witnessed a programme and by
    nothing else.  The class distribution is reported separately, in its own
    field, precisely so that a reader cannot mistake today's coincidence --
    that ACCOUNT_ONLY happens to be exactly the Registered and InviteOnly
    programmes -- for a definition.  A future programme could be ACCOUNT_ONLY
    and Public, and this summary would say so instead of arguing with it.
    """

    account = set(account_keys)
    anonymous = set(anonymous_keys)
    if not account_healthy or not anonymous_healthy:
        # One unusable view means every difference is our failure, not the
        # provider's silence.  Nothing is ONLY anything.
        return {
            "account_only": [],
            "account_only_by_class": {},
            "account_total": len(account),
            "anon_and_account": [],
            "anon_only": [],
            "anonymous_total": len(anonymous),
            "unresolved": sorted(account | anonymous),
            "unresolved_reason": (
                "ACCOUNT_SOURCE_UNHEALTHY" if not account_healthy
                else "ANONYMOUS_SOURCE_UNHEALTHY"
            ),
        }
    account_only = sorted(account - anonymous)
    by_class = {}
    for key in account_only:
        label = account_classes.get(key)
        by_class[label] = by_class.get(label, 0) + 1
    return {
        "account_only": account_only,
        "account_only_by_class": {k: by_class[k] for k in sorted(by_class, key=str)},
        "account_total": len(account),
        "anon_and_account": sorted(account & anonymous),
        "anon_only": sorted(anonymous - account),
        "anonymous_total": len(anonymous),
        "unresolved": [],
        "unresolved_reason": None,
    }


def arkadiyt_gap(*, account_keys, mirror_keys, account_classes):
    """Offline set comparison against the mirror.  Never a removal signal.

    A programme the mirror lacks is a programme the mirror lacks.  It is not
    evidence that anything was removed from Intigriti, and nothing downstream
    may read it that way -- the mirror's own three-day outage is the standing
    proof that its silence describes the mirror.
    """

    account = set(account_keys)
    mirror = set(mirror_keys)
    missing = sorted(account - mirror)
    by_class = {}
    for key in missing:
        label = account_classes.get(key)
        by_class[label] = by_class.get(label, 0) + 1
    return {
        "account_visible": len(account),
        "covered_by_mirror": len(account & mirror),
        "missing_by_class": {k: by_class[k] for k in sorted(by_class, key=str)},
        "missing_from_mirror": len(missing),
        "mirror_only": sorted(mirror - account),
        "removal_signal": False,
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise IntigritiAccountStateError("arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--cursor", required=True)
    return parser


def main(argv=None):
    """Report one saved cursor's position.  Fetches nothing."""

    try:
        args = build_parser().parse_args(argv)
        with open(args.cursor, "rb") as handle:
            cursor = _validate_cursor(json.loads(handle.read().decode("utf-8")))
    except (IntigritiAccountStateError, OSError, ValueError) as exc:
        print(f"INTIGRITI_ACCOUNT_CURSOR: FAILED ({type(exc).__name__})",
              file=sys.stderr)
        return 3
    print(
        json.dumps(
            {
                "accepted_activity_count": cursor["accepted_activity_count"],
                "created_since": cursor["created_since"],
                "next_query_created_since": query_created_since(cursor),
                "retained": len(cursor["retained"]),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
