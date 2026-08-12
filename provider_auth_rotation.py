#!/usr/bin/env python3
"""Decide which catalogued programs to refresh next, and remember what was.

The catalog says which programs exist; this says which of them still owe a
visit. It is pure state: a frozen catalog document and the previous rotation
state go in, a batch and a new state come out. Nothing here opens a socket,
reads an auth profile or runs a subprocess.

The unit of progress is a sweep. A sweep is bound to exactly one catalog
snapshot — its `observed_at` is the sweep epoch — and it is finished when
every program in that snapshot has been attempted at or after that epoch.
Progress is therefore derived from per-program timestamps, never from a
cursor or a run counter: a cursor loses its meaning the moment the catalog
changes underneath it, and a run counter cannot tell "visited" from "tried".

Two consequences are deliberate. A program that fails counts as attempted,
so one broken program cannot starve the other 238 by being retried forever;
it comes back around at the next sweep. And a batch only changes state once
its *whole* set of outcomes is in hand, so a crash halfway through a live
batch leaves the old state intact and the batch simply repeats. Repeating a
fetch is cheap; silently skipping a program is not.

Identity here is the canonical (lowercased) slug, because `Example-IJ` and
`example-ij` are one internal program. The raw, case-preserving spelling
needed to address the provider is never stored: it is read from the current
frozen catalog at selection time, so it cannot go stale.

What this module does not do: fetch the catalog, call the collector, run a
cycle, touch the Observation Store, or emit anything.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile


ROTATION_SCHEMA_VERSION = 1
CATALOG_SCHEMA_VERSION = 1

FILE_MODE = 0o600

# Both outcomes mean "attempted". The distinction is kept for the operator
# summary, never for scheduling: see the module docstring on starvation.
OUTCOME_OBSERVED = "OBSERVED"
OUTCOME_SOURCE_FAILED = "SOURCE_FAILED"
OUTCOMES = frozenset({OUTCOME_OBSERVED, OUTCOME_SOURCE_FAILED})

# Sanity bounds. The observed catalog holds 241 programs; anything near these
# is not a big account, it is a document this module should refuse to act on.
MAX_PROGRAMS = 100_000
MAX_STATE_BYTES = 32 * 1024 * 1024
MAX_BATCH_SIZE = 1_000

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
# The catalog's raw slug contract, restated rather than imported: this module
# deliberately depends on no sibling, and `test_canonical_identity_matches_
# the_collector` pins the two together so they cannot drift apart quietly.
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")

# A program never attempted sorts before every program that has been. Using
# an explicit floor keeps the sort key one type, so ordering never depends on
# how None happens to compare.
EPOCH_ZERO = datetime(1, 1, 1, tzinfo=timezone.utc)

REASON_CODES = frozenset(
    {
        "account_alias_mismatch",
        # A different catalog arrived while a sweep was still owed programs.
        # Rebasing would silently redefine what the sweep promised to visit.
        "active_sweep_catalog_mismatch",
        "batch_invalid",
        "batch_size_invalid",
        "catalog_invalid",
        "completed_at_invalid",
        "outcome_invalid",
        "outcomes_duplicated",
        "outcomes_incomplete",
        "outcomes_unexpected",
        "state_invalid",
        "state_too_large",
        "state_unavailable",
        "state_write_failed",
        "sweep_epoch_not_advancing",
    }
)


class RotationError(ValueError):
    """A bounded rotation contract failure, carrying a reviewed reason code."""

    def __init__(self, reason_code):
        if reason_code not in REASON_CODES:
            raise ValueError("rotation produced an unreviewed reason code")
        super().__init__(reason_code)
        self.reason_code = reason_code


def _parse_instant(value):
    """One RFC3339 UTC instant, or None.

    Explicit UTC only. A naive stamp or a non-UTC offset is refused rather
    than converted: timestamps are what sweep membership is decided on, and
    guessing a zone would decide it wrongly and silently.
    """

    if not isinstance(value, str) or not value:
        return None

    # `Z` is spelled out for Python 3.10, where fromisoformat does not take it.
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None

    if moment.utcoffset() != timezone.utc.utcoffset(None):
        return None

    return moment


def canonical_slug(raw_slug):
    """The lowercase identity of a program, from its raw provider spelling."""

    if not isinstance(raw_slug, str) or not SLUG_RE.fullmatch(raw_slug):
        raise RotationError("catalog_invalid")

    return raw_slug.lower()


def slug_digest(raw_slugs):
    """The catalog's own digest, recomputed.

    Byte-for-byte the Slice 2 definition: sha256 over the sorted *raw*,
    case-preserving slugs joined by newlines. It is duplicated here for the
    same reason the identity rule is — this module imports no sibling — and
    `test_the_digest_matches_the_catalog_module` pins the two together.
    """

    material = "\n".join(sorted(raw_slugs)).encode("utf-8")

    return hashlib.sha256(material).hexdigest()


def catalog_view(document):
    """The five fields rotation needs, validated, with everything else dropped.

    Only `account_alias`, `observed_at`, `native_program_count`, `slug_digest`
    and `programs[].slug` are read. `non_native_entries` is not consulted at
    all: those rows have no native identity by construction, and giving one
    a rotation entry would invent a program this pipeline cannot address.

    The needed subset is re-checked rather than trusted. The catalog module
    already guarantees all of this, but by the time a document reaches here
    it has been through a file on disk, and the cost of checking is a dozen
    lines against the cost of rotating an inventory that is quietly short.
    """

    if not isinstance(document, dict):
        raise RotationError("catalog_invalid")
    if document.get("catalog_schema_version") != CATALOG_SCHEMA_VERSION:
        raise RotationError("catalog_invalid")

    alias = document.get("account_alias")
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise RotationError("catalog_invalid")

    observed_at = document.get("observed_at")
    observed_instant = _parse_instant(observed_at)
    if observed_instant is None:
        raise RotationError("catalog_invalid")

    digest = document.get("slug_digest")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise RotationError("catalog_invalid")

    count = document.get("native_program_count")
    if isinstance(count, bool) or not isinstance(count, int):
        raise RotationError("catalog_invalid")
    if count < 0 or count > MAX_PROGRAMS:
        raise RotationError("catalog_invalid")

    rows = document.get("programs")
    if not isinstance(rows, list) or len(rows) != count:
        raise RotationError("catalog_invalid")

    programs = {}
    raw_seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise RotationError("catalog_invalid")
        raw = row.get("slug")
        identity = canonical_slug(raw)
        # Both spellings are checked. Two raw slugs folding to one identity
        # cannot be resolved here — picking either would hand one program the
        # other's rotation history — so it is refused, exactly as the catalog
        # refuses it upstream.
        if raw in raw_seen or identity in programs:
            raise RotationError("catalog_invalid")
        raw_seen.add(raw)
        programs[identity] = raw

    # The count and the digest are claims about `programs[]`, and on the very
    # first sweep there is no previous state that could contradict them. An
    # artifact whose metadata has drifted from its own rows would silently
    # bind a sweep to a membership it does not have, so both are recomputed
    # rather than trusted. 0600 keeps other users out; it says nothing about
    # whether the file is internally consistent.
    if slug_digest(raw_seen) != digest:
        raise RotationError("catalog_invalid")

    return {
        "account_alias": alias,
        "native_program_count": count,
        "observed_at": observed_at,
        "observed_instant": observed_instant,
        "programs": programs,
        "slug_digest": digest,
    }


def _program_entry(state, identity):
    return state["programs"][identity]


def _sweep_members(state):
    """The identities this sweep owes a visit.

    An entry carrying `absent_from_catalog_since` is history: the program was
    in some earlier catalog and is not in this one, so it can neither be
    selected nor hold the sweep open.
    """

    return {
        identity
        for identity, entry in state["programs"].items()
        if entry["absent_from_catalog_since"] is None
    }


def _is_pending(entry, epoch_instant):
    attempted = _parse_instant(entry["last_attempt_at"])

    return attempted is None or attempted < epoch_instant


def is_sweep_complete(state):
    """True when no program in the sweep's catalog is still pending.

    Derived from per-identity timestamps only. An empty native catalog has no
    members, so its sweep is complete the moment it starts.
    """

    epoch_instant = _parse_instant(state["sweep"]["epoch"])
    if epoch_instant is None:
        raise RotationError("state_invalid")

    return all(
        not _is_pending(_program_entry(state, identity), epoch_instant)
        for identity in _sweep_members(state)
    )


def _binding_matches(state, view):
    sweep = state["sweep"]

    return (
        sweep["epoch"] == view["observed_at"]
        and sweep["catalog_slug_digest"] == view["slug_digest"]
        and sweep["native_program_count"] == view["native_program_count"]
    )


def _require_binding(state, view):
    """A state may only be read against the catalog its sweep was bound to."""

    if state["account_alias"] != view["account_alias"]:
        raise RotationError("account_alias_mismatch")
    if not _binding_matches(state, view):
        raise RotationError("active_sweep_catalog_mismatch")
    if _sweep_members(state) != set(view["programs"]):
        raise RotationError("active_sweep_catalog_mismatch")


def _fresh_entry():
    return {
        "absent_from_catalog_since": None,
        "last_attempt_at": None,
        "last_outcome": None,
    }


def begin_sweep(state, view):
    """Return the state to work from for `view`, starting a sweep if needed.

    Three cases. No state at all starts the first sweep with every program
    unvisited. A state already bound to this catalog is returned as-is, so
    calling this on every cycle is safe and idempotent. A different catalog
    starts a new sweep — but only if the previous one is finished.

    That last refusal is the point of the function. Rebasing an unfinished
    sweep onto a newer catalog would quietly drop the programs it had not
    reached yet, and nothing downstream could tell that from a sweep that
    genuinely completed.
    """

    if state is None:
        return {
            "account_alias": view["account_alias"],
            "programs": {
                identity: _fresh_entry() for identity in view["programs"]
            },
            "rotation_schema_version": ROTATION_SCHEMA_VERSION,
            "sweep": {
                "catalog_slug_digest": view["slug_digest"],
                "epoch": view["observed_at"],
                "native_program_count": view["native_program_count"],
            },
        }

    state = validate_state(state)
    if state["account_alias"] != view["account_alias"]:
        raise RotationError("account_alias_mismatch")

    if _binding_matches(state, view):
        # Same catalog, sweep already under way. Membership still has to
        # agree: the state came off disk, and a digest match with a different
        # program set would mean one of the two is not what it claims.
        if _sweep_members(state) != set(view["programs"]):
            raise RotationError("active_sweep_catalog_mismatch")
        return state

    if not is_sweep_complete(state):
        raise RotationError("active_sweep_catalog_mismatch")

    previous_epoch = _parse_instant(state["sweep"]["epoch"])
    if view["observed_instant"] <= previous_epoch:
        # A catalog no newer than the finished sweep cannot open the next one:
        # its epoch would mark every program already attempted as done again.
        raise RotationError("sweep_epoch_not_advancing")

    epoch = view["observed_at"]
    programs = {}
    for identity in view["programs"]:
        entry = dict(state["programs"].get(identity, _fresh_entry()))
        attempted = _parse_instant(entry["last_attempt_at"])
        if attempted is not None and attempted >= view["observed_instant"]:
            # This program would start the new sweep already counted as done,
            # because the pending rule only compares against the epoch. A
            # sweep that silently skips a member is not a sweep, so the
            # catalog is refused instead of being opened.
            raise RotationError("sweep_epoch_not_advancing")
        # A program that came back keeps the history it had. Its attempt
        # timestamp predates this epoch, so it is pending again by the same
        # rule as everything else -- no special case for reappearance.
        entry["absent_from_catalog_since"] = None
        programs[identity] = entry

    for identity, entry in state["programs"].items():
        if identity in programs:
            continue
        entry = dict(entry)
        # Kept, not deleted. This module does not know what accepted state a
        # program owns, so it is in no position to decide that a program that
        # dropped out of one catalog is gone for good.
        if entry["absent_from_catalog_since"] is None:
            entry["absent_from_catalog_since"] = epoch
        programs[identity] = entry

    return {
        "account_alias": view["account_alias"],
        "programs": programs,
        "rotation_schema_version": ROTATION_SCHEMA_VERSION,
        "sweep": {
            "catalog_slug_digest": view["slug_digest"],
            "epoch": epoch,
            "native_program_count": view["native_program_count"],
        },
    }


def _validated_batch_size(batch_size):
    if isinstance(batch_size, bool) or not isinstance(batch_size, int):
        raise RotationError("batch_size_invalid")
    if batch_size < 1 or batch_size > MAX_BATCH_SIZE:
        raise RotationError("batch_size_invalid")

    return batch_size


def select_batch(state, view, batch_size):
    """The next bounded batch of pending programs, deterministically ordered.

    Candidates are the current catalog's programs that this sweep has not
    attempted yet. They are ordered by how long they have been waiting —
    never-attempted first, then oldest attempt — with the canonical slug
    breaking ties so the order is total and reproducible.

    That ordering is what makes the sweep finish. Every applied batch moves
    its members' attempt time to at or after the epoch, which takes them out
    of the candidate set, so repeated batches strictly shrink what remains
    and every program is reached exactly once per sweep.

    Each record carries the raw spelling from *this* catalog, which is the
    only place a request may get it from.
    """

    _require_binding(state, view)
    batch_size = _validated_batch_size(batch_size)

    epoch_instant = _parse_instant(state["sweep"]["epoch"])
    if epoch_instant is None:
        raise RotationError("state_invalid")

    candidates = []
    for identity, raw in view["programs"].items():
        entry = _program_entry(state, identity)
        if not _is_pending(entry, epoch_instant):
            continue
        attempted = _parse_instant(entry["last_attempt_at"])
        candidates.append(
            (attempted if attempted is not None else EPOCH_ZERO, identity, raw)
        )

    candidates.sort(key=lambda row: (row[0], row[1]))

    return [
        {"canonical_slug": identity, "raw_slug": raw}
        for _, identity, raw in candidates[:batch_size]
    ]


def _batch_identities(state, batch, epoch_instant):
    """The batch's identities, or a refusal.

    Every member must be currently pending in the state it is being applied
    to. That is what makes an application mean "this attempt happened": a
    batch whose programs are already attempted in this sweep is a batch that
    has been applied once, or was selected against a state that has since
    moved on, and re-stamping from it would record an attempt twice and hide
    the second one behind the first.
    """

    if not isinstance(batch, list):
        raise RotationError("batch_invalid")

    members = _sweep_members(state)
    identities = []
    for record in batch:
        if not isinstance(record, dict):
            raise RotationError("batch_invalid")
        identity = record.get("canonical_slug")
        if not isinstance(identity, str) or identity not in state["programs"]:
            raise RotationError("batch_invalid")
        if identity in identities:
            raise RotationError("batch_invalid")
        if identity not in members:
            raise RotationError("batch_invalid")
        if not _is_pending(_program_entry(state, identity), epoch_instant):
            raise RotationError("batch_invalid")
        identities.append(identity)

    return identities


def apply_completed_batch(state, batch, outcomes, completed_at):
    """A new state, or nothing at all.

    The batch is applied only when every selected identity has exactly one
    outcome: a missing, extra, duplicated or unrecognised outcome is refused
    and the caller keeps the state it had.

    This is the crash contract. If a live batch dies halfway through, this
    function is simply never reached, the previous state stays on disk, and
    the whole batch is selected again next time. Attempting a program twice
    costs one request; recording an attempt that never happened would hide
    that program until the next sweep.
    """

    state = validate_state(state)

    completed_instant = _parse_instant(completed_at)
    if completed_instant is None:
        raise RotationError("completed_at_invalid")
    epoch_instant = _parse_instant(state["sweep"]["epoch"])
    if epoch_instant is None:
        raise RotationError("state_invalid")
    if completed_instant < epoch_instant:
        # An attempt stamped before the epoch would not count as done, so the
        # batch would be handed out again forever.
        raise RotationError("completed_at_invalid")

    identities = _batch_identities(state, batch, epoch_instant)

    if not isinstance(outcomes, list):
        raise RotationError("outcomes_unexpected")

    resolved = {}
    for record in outcomes:
        if not isinstance(record, dict):
            raise RotationError("outcomes_unexpected")
        identity = record.get("canonical_slug")
        if not isinstance(identity, str) or identity not in identities:
            raise RotationError("outcomes_unexpected")
        if identity in resolved:
            raise RotationError("outcomes_duplicated")
        outcome = record.get("outcome")
        if outcome not in OUTCOMES:
            raise RotationError("outcome_invalid")
        resolved[identity] = outcome

    if len(resolved) != len(identities):
        raise RotationError("outcomes_incomplete")

    programs = {
        identity: dict(entry) for identity, entry in state["programs"].items()
    }
    for identity, outcome in resolved.items():
        programs[identity]["last_attempt_at"] = completed_at
        programs[identity]["last_outcome"] = outcome

    return {
        "account_alias": state["account_alias"],
        "programs": programs,
        "rotation_schema_version": ROTATION_SCHEMA_VERSION,
        "sweep": dict(state["sweep"]),
    }


def summary(state):
    """The only shape of this state that is safe to print or log.

    Counts, an epoch and a digest. No slugs, no raw spellings, no names and
    no URLs: the account may see private programs, and a summary that is
    harmless today would not stay harmless the day one appears.
    """

    epoch = state["sweep"]["epoch"]
    epoch_instant = _parse_instant(epoch)
    if epoch_instant is None:
        raise RotationError("state_invalid")

    members = _sweep_members(state)
    pending = {
        identity
        for identity in members
        if _is_pending(_program_entry(state, identity), epoch_instant)
    }
    failed = {
        identity
        for identity in members - pending
        if _program_entry(state, identity)["last_outcome"] == OUTCOME_SOURCE_FAILED
    }

    return {
        "catalog_slug_digest": state["sweep"]["catalog_slug_digest"],
        "completed_count": len(members) - len(pending),
        "failed_count": len(failed),
        "native_program_count": state["sweep"]["native_program_count"],
        "pending_count": len(pending),
        "rotation_schema_version": ROTATION_SCHEMA_VERSION,
        "sweep_complete": not pending,
        "sweep_epoch": epoch,
    }


def validate_state(state):
    """Check a rotation document's shape, returning it unchanged.

    Applied to anything read from disk and to anything a caller hands back,
    because a state that has lost a field would otherwise be discovered
    halfway through building its successor.
    """

    if not isinstance(state, dict):
        raise RotationError("state_invalid")
    if state.get("rotation_schema_version") != ROTATION_SCHEMA_VERSION:
        raise RotationError("state_invalid")

    alias = state.get("account_alias")
    if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
        raise RotationError("state_invalid")

    sweep = state.get("sweep")
    if not isinstance(sweep, dict):
        raise RotationError("state_invalid")
    if set(sweep) != {"catalog_slug_digest", "epoch", "native_program_count"}:
        raise RotationError("state_invalid")
    if _parse_instant(sweep.get("epoch")) is None:
        raise RotationError("state_invalid")
    digest = sweep.get("catalog_slug_digest")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise RotationError("state_invalid")
    count = sweep.get("native_program_count")
    if isinstance(count, bool) or not isinstance(count, int):
        raise RotationError("state_invalid")
    if count < 0 or count > MAX_PROGRAMS:
        raise RotationError("state_invalid")

    programs = state.get("programs")
    if not isinstance(programs, dict) or len(programs) > MAX_PROGRAMS:
        raise RotationError("state_invalid")

    for identity, entry in programs.items():
        if not isinstance(identity, str) or not SLUG_RE.fullmatch(identity):
            raise RotationError("state_invalid")
        if identity != identity.lower():
            raise RotationError("state_invalid")
        if not isinstance(entry, dict):
            raise RotationError("state_invalid")
        if set(entry) != {
            "absent_from_catalog_since",
            "last_attempt_at",
            "last_outcome",
        }:
            raise RotationError("state_invalid")
        for field in ("absent_from_catalog_since", "last_attempt_at"):
            if entry[field] is not None and _parse_instant(entry[field]) is None:
                raise RotationError("state_invalid")
        outcome = entry["last_outcome"]
        if outcome is not None and outcome not in OUTCOMES:
            raise RotationError("state_invalid")
        if outcome is not None and entry["last_attempt_at"] is None:
            raise RotationError("state_invalid")

    if len(_sweep_members(state)) != sweep["native_program_count"]:
        raise RotationError("state_invalid")

    return state


def load_private_state(path):
    """The previous rotation state, or None if there is not one yet.

    A file that is present but unreadable is an error, not an absence: the
    two look identical to a caller that treats both as "start fresh", and
    starting fresh would silently re-sweep an account from scratch.
    """

    path = Path(path)
    try:
        status = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RotationError("state_unavailable") from exc

    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise RotationError("state_unavailable")
    if status.st_size > MAX_STATE_BYTES:
        raise RotationError("state_too_large")

    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise RotationError("state_unavailable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise RotationError("state_too_large")

    try:
        document = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise RotationError("state_invalid") from exc

    return validate_state(document)


def write_private_state(state, path):
    """Replace the operator-private rotation state atomically, 0600.

    The state is validated first, so an invalid document never reaches the
    filesystem and the previous good state survives by not being touched.
    The write is a temporary file plus a rename, so a reader either sees the
    whole old state or the whole new one.
    """

    state = validate_state(state)

    path = Path(path)
    parent = path.parent
    try:
        status = parent.lstat()
    except OSError as exc:
        raise RotationError("state_write_failed") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise RotationError("state_write_failed")
    if status.st_uid != os.geteuid():
        raise RotationError("state_write_failed")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise RotationError("state_write_failed")
    if path.is_symlink():
        raise RotationError("state_write_failed")

    payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
    descriptor, temporary = tempfile.mkstemp(dir=parent, prefix=".rotation-")
    try:
        os.fchmod(descriptor, FILE_MODE)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(temporary, path)
    except OSError as exc:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise RotationError("state_write_failed") from exc
