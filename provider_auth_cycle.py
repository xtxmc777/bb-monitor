#!/usr/bin/env python3
"""Run one bounded authenticated rotation cycle for one account.

This is the thin part. The catalog module knows how to take a complete
authenticated inventory, the rotation module knows which programs still owe
a visit, and the collector knows how to observe one program's scope. This
orchestrates them and owns nothing else: no scheduling, no cadence, no
delivery, no accepted state.

The invariant it exists to hold is the frozen catalog. A sweep is bound to
one catalog snapshot, so while that sweep still owes programs this runner
must not fetch a new one — it reads back the artifact the sweep was bound
to and refuses the cycle if that artifact is gone or no longer matches.
Refreshing the catalog mid-sweep would quietly redefine the membership the
sweep promised to visit, and the result would be indistinguishable from a
sweep that finished. A new catalog is fetched in exactly two situations:
there is no rotation state at all, or the previous sweep is finished.

The other invariant is where the rotation state is written relative to the
network. The sweep's base state is persisted *before* the collector runs,
so a crash mid-batch leaves every selected program pending and the next
invocation repeats the whole batch against the same frozen catalog.
Repeating a fetch costs one request. Recording an attempt that did not
happen would hide a program until the next sweep.

One account per invocation, by hand. That keeps the blast radius of a soak
run to something an operator can hold in their head.

What this module does not do: fetch anything itself, parse another
module's stdout, or print a single program's name, slug, source id or URL.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile


REPOSITORY_ROOT = Path(__file__).resolve().parent
SHADOW_MODULE_PATH = REPOSITORY_ROOT / "provider_shadow.py"
COLLECTOR_MODULE_PATH = REPOSITORY_ROOT / "provider_auth_scope_collect.py"
CATALOG_MODULE_PATH = REPOSITORY_ROOT / "provider_auth_catalog.py"
ROTATION_MODULE_PATH = REPOSITORY_ROOT / "provider_auth_rotation.py"

CYCLE_SCHEMA_VERSION = 1
CONFIG_SCHEMA_VERSION = 2

MAX_CONFIG_BYTES = 256 * 1024
MAX_ACCOUNTS = 64

DIR_MODE = 0o700
FILE_MODE = 0o600

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

CONFIG_ACCOUNT_FIELDS = frozenset({"account_alias", "enabled"})

CATALOG_FETCHED = "FETCHED"
CATALOG_REUSED = "REUSED"

STATUS_COMPLETE = "CYCLE_COMPLETE"
STATUS_BUSY = "BUSY"
STATUS_INCOMPLETE = "CYCLE_INCOMPLETE"

# Closed set of run-level reasons. None of them is a per-program outcome:
# a cycle failure never means a program was removed, and never writes one.
REASON_CODES = frozenset(
    {
        # Another cycle holds this account's lock. Nothing was read or sent.
        "account_busy",
        # A new catalog was needed and could not be taken completely.
        "catalog_unavailable",
        # The sweep's own frozen catalog is missing, unreadable, or no longer
        # describes the sweep. Fetching a replacement would rebase the sweep.
        "frozen_catalog_unavailable",
        # The collector raised something it does not model. Some programs may
        # already have written evidence, so no attempt is recorded at all.
        "batch_aborted",
        "rotation_state_unavailable",
        "rotation_state_write_failed",
        # The batch ran, but rotation refused to record it. Nothing is
        # applied, so the batch simply repeats.
        "rotation_apply_failed",
        # The session was already dead before this cycle sent a program
        # anywhere, or it died while the batch was running. Either way no
        # attempt is recorded: a program that failed because we were logged
        # out has not been visited, and marking it visited would spend the
        # sweep on nothing.
        "auth_preflight_failed",
        "batch_auth_failed",
    }
)

PREFLIGHT_PASS = "PASS"
PREFLIGHT_FAILED = "FAILED"

# One sick program must not be able to halt every cycle, and asking the whole
# catalog would turn an authentication check into a crawl. Three is enough to
# survive a few broken engagements and still bound the cost.
MAX_AUTH_ORACLE_CANDIDATES = 3

# Collector verdicts that look like an authentication problem but came from
# a *per-program* request, so they cannot settle the state of the session on
# their own. Each demands opposite responses depending on which it is:
# treating them as always-fatal would deadlock the sweep, because
# deterministic selection puts the same program at the head of every batch
# forever; treating them as never-fatal lets an expired session retire
# identities it never visited. So they are neither. One confirming probe
# against the fixed catalog endpoint decides, and only when one appears.
#
# 401 is here because one engagement answering "unauthenticated" is not
# proof the account is; 3xx is here because the collector reports a generic
# redirect and never inspects Location, so "redirect" is not evidence the
# destination was the login page. The probe answers that question directly
# instead of the runner guessing from a header it does not read.
AMBIGUOUS_AUTH_REASONS = frozenset(
    {
        "auth_required",
        "forbidden",
        "redirect_not_followed",
    }
)

# The one verdict that needs no second opinion: it is about our own profile,
# not about any program, and the confirming probe would need the very file
# that could not be read.
GLOBAL_AUTH_REASONS = frozenset({"auth_profile_unavailable"})


class _BatchAuthFailure(Exception):
    """The session is gone. Carries the bounded verdict and nothing else."""

    def __init__(self, auth_reason_code):
        super().__init__(auth_reason_code)
        self.auth_reason_code = auth_reason_code


class CycleError(ValueError):
    """A bounded, operator-safe cycle contract failure."""


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise CycleError("cycle arguments are invalid")


def _load_repository_module(path, private_name):
    """Import a sibling repository module without following a symlink."""

    import importlib.util

    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise CycleError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise CycleError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise CycleError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(private_name, None)
        raise
    return module


_shadow = _load_repository_module(
    SHADOW_MODULE_PATH, "provider_shadow_auth_cycle_private"
)
# Every reviewed behaviour this cycle depends on is reused, never restated:
# the catalog's pagination and completeness, the rotation module's pending
# and binding rules, and the collector's per-program transport. This module
# adds sequencing and a lock, and nothing that speaks HTTP.
_catalog = _load_repository_module(
    CATALOG_MODULE_PATH, "provider_auth_catalog_cycle_private"
)
_rotation = _load_repository_module(
    ROTATION_MODULE_PATH, "provider_auth_rotation_cycle_private"
)
_collector = _load_repository_module(
    COLLECTOR_MODULE_PATH, "provider_auth_scope_collect_cycle_private"
)


def _utc_now():
    """One RFC3339 UTC stamp, to milliseconds, with an explicit Z."""

    moment = datetime.now(timezone.utc)

    return (
        moment.strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{moment.microsecond // 1000:03d}Z"
    )


def _run_id_for(stamp):
    """A run id the collector will accept, derived from the cycle stamp."""

    return "auth-cycle-" + re.sub(r"[^A-Za-z0-9]", "", stamp)


def _read_private_file(path, *, maximum, label):
    """Read an operator-private file, refusing anything shared or linked."""

    try:
        status = path.lstat()
    except OSError as exc:
        raise CycleError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise CycleError(f"{label} is not a regular file")
    if status.st_uid != os.geteuid():
        raise CycleError(f"{label} is not owned by this user")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise CycleError(f"{label} is group or world accessible")
    if status.st_size > maximum:
        raise CycleError(f"{label} is too large")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise CycleError(f"{label} is unreadable") from exc


def load_config(path):
    """Load and validate the operator's private v2 account config.

    Schema v2 names accounts and nothing else. Slugs, UUIDs, brief URLs,
    batch sizes and paths are all gone: the first two are the catalog's job
    now, and the rest are operational choices that belong on the command
    line where they are visible in the invocation that used them.

    A v1 watch config is refused rather than migrated. Migrating at runtime
    would mean this module deciding, unsupervised, which programs an account
    watches — and a v1 entry names exactly one program, which is the model
    rotation replaced.
    """

    document = json.loads(
        _read_private_file(
            Path(path), maximum=MAX_CONFIG_BYTES, label="cycle config"
        )
    )

    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "accounts",
    }:
        raise CycleError("cycle config root contract changed")
    version = document["schema_version"]
    if isinstance(version, bool) or version != CONFIG_SCHEMA_VERSION:
        raise CycleError("cycle config schema_version must be 2")

    rows = document["accounts"]
    if not isinstance(rows, list) or not rows or len(rows) > MAX_ACCOUNTS:
        raise CycleError("cycle config accounts list is invalid")

    accounts = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != CONFIG_ACCOUNT_FIELDS:
            raise CycleError("cycle config account contract changed")
        alias = row["account_alias"]
        if not isinstance(alias, str) or not ALIAS_RE.fullmatch(alias):
            raise CycleError("cycle config account_alias is invalid")
        if not isinstance(row["enabled"], bool):
            raise CycleError("cycle config enabled flag must be boolean")
        if alias in accounts:
            raise CycleError("cycle config repeats an account")
        accounts[alias] = row["enabled"]

    return accounts


def account_paths(shadow_root, account_alias):
    """Where one account's private cycle state lives, derived not configured.

    The alias is validated first and can only be `[a-z0-9-]`, so it cannot
    reach outside the root it is joined to.
    """

    if not isinstance(account_alias, str) or not ALIAS_RE.fullmatch(
        account_alias
    ):
        raise CycleError("account alias is invalid")

    root = Path(shadow_root) / account_alias

    return {
        "catalog": root / "catalog.json",
        "lock": root / "cycle.lock",
        "root": root,
        # Shadow retrieval provenance, beside the store and never inside it:
        # widening an Observation Store receipt would make a describing
        # artifact look like part of the observation contract.
        "provenance": root / "retrieval-provenance",
        "rotation": root / "rotation.json",
        "store": root / "observation-store",
    }


def prepare_account_root(paths):
    """Create the account's private directory, refusing a shared one."""

    root = paths["root"]
    try:
        root.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    except OSError as exc:
        raise CycleError("shadow account root cannot be created") from exc

    try:
        status = root.lstat()
    except OSError as exc:
        raise CycleError("shadow account root is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise CycleError("shadow account root is not a directory")
    if status.st_uid != os.geteuid():
        raise CycleError("shadow account root is not owned by this user")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise CycleError("shadow account root is group or world accessible")

    return root


class _AccountLock:
    """A non-blocking per-account cycle lock.

    Held across the whole cycle — catalog decision, state load, collector
    batch, state write — because every one of those steps assumes nothing
    else is moving this account's sweep underneath it. Non-blocking on
    purpose: a second manual invocation should say so and stop, not queue up
    behind the first and then fetch with a stale idea of the state.
    """

    def __init__(self, path):
        self._path = Path(path)
        self._descriptor = None

    def __enter__(self):
        self._descriptor = os.open(
            self._path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, FILE_MODE
        )
        try:
            fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(self._descriptor)
            self._descriptor = None
            return False
        return True

    def __exit__(self, *_exception):
        if self._descriptor is not None:
            fcntl.flock(self._descriptor, fcntl.LOCK_UN)
            os.close(self._descriptor)
            self._descriptor = None
        return False


def _failure(reason_code, **fields):
    if reason_code not in REASON_CODES:
        raise CycleError("cycle produced an unreviewed reason code")

    report = {
        "cycle_schema_version": CYCLE_SCHEMA_VERSION,
        "reason_code": reason_code,
        "status": STATUS_BUSY if reason_code == "account_busy"
        else STATUS_INCOMPLETE,
    }
    report.update(fields)

    return report


def _bounded_batch_size(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise CycleError("batch size is invalid")
    if value < 1 or value > _rotation.MAX_BATCH_SIZE:
        raise CycleError("batch size is invalid")

    return value


def _load_frozen_catalog(path):
    """The catalog artifact this sweep is bound to, or a refusal.

    Never a fetch. If the artifact a sweep depends on is gone, the honest
    answer is that this cycle cannot run, not that a fresh inventory will do
    instead.
    """

    try:
        text = _read_private_file(
            Path(path), maximum=_rotation.MAX_STATE_BYTES,
            label="frozen catalog",
        )
    except CycleError:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _catalog_request_count(report, complete):
    """How many catalog pages this cycle actually asked for."""

    if complete:
        return report["page_count"]
    # A failure before the first request — an unusable auth profile, say —
    # carries no page, and no page means nothing was sent.
    page = report.get("page")

    return page if isinstance(page, int) else 0


def _trusted_auth(view, *, account_alias, auth_root):
    """Is this account still logged in? Returns AUTH_OK or a bounded reason.

    Asks engagements from the catalog we already hold, in canonical slug
    order, until one gives an explicit answer. Several candidates because a
    single program can go private, vanish, or serve a broken changelog
    without any of that meaning the session died — deciding from one
    engagement would let one sick program halt every cycle forever.

    An explicit `false` stops immediately: that is the provider telling us,
    from behind our own cookies, that nobody is logged in. No later
    candidate can soften it.

    No candidate is ever recorded. These requests exist to answer one
    question and touch no rotation state, no attempt count and no store.
    """

    programs = view["programs"]
    if not programs:
        # Nothing to ask, so nothing is proved. A catalog with no programs
        # is not evidence of a working session, and inventing a fallback
        # slug would be inventing evidence.
        return "auth_oracle_unavailable"

    for canonical in sorted(programs)[:MAX_AUTH_ORACLE_CANDIDATES]:
        verdict = _collector.probe_entry_auth(
            {"account_alias": account_alias, "slug": programs[canonical]},
            auth_root=auth_root,
        )
        if verdict == _collector.AUTH_OK:
            return _collector.AUTH_OK
        if verdict == _collector.AUTH_REQUIRED:
            return "auth_required"
        # Unavailable: this engagement could not answer. Ask another.

    return "auth_oracle_unavailable"


def _reviewed_rejection(result):
    """The refusal codes on one collector result, checked against its table.

    The collector already refuses to report a refusal it could not read, so
    anything here is either absent or a reviewed pair. Checking it again is
    cheap and keeps the rule that no code reaches a report on the strength of
    another module having promised to be careful.
    """

    reason = result.get("normalizer_reason_code")
    subreason = result.get("normalizer_subreason_code")

    if reason is None:
        if subreason is not None:
            raise CycleError("collector reported a subreason without a reason")
        return None, None

    subreasons = _collector.NORMALIZER_REJECTION_SUBREASONS.get(reason)
    if subreasons is None or (
        subreason is not None and subreason not in subreasons
    ):
        raise CycleError("collector returned an unreviewed rejection code")

    return reason, subreason


def _rejection_key(row):
    """The closed refusal a rejected program reported, as one histogram key.

    `reason;subreason`, or a bare `reason` where the protocol renders none.
    The key is exactly the payload the normalizer emitted, so the histogram
    reads the same as the line it came from and nothing has to be recombined
    to compare the two.
    """

    reason = row.get("normalizer_reason")
    if reason is None:
        return None

    subreason = row.get("normalizer_subreason")
    return reason if subreason is None else f"{reason};{subreason}"


def _outcome_counts(outcomes):
    """Structured verdicts the collector actually returned.

    These count results, not invocations, so on an aborted batch their sum
    is one short of `attempted_count` — the program the collector died
    inside was attempted and returned nothing. On a batch that ran to the
    end the two agree.

    The histogram answers the question an unattended operator is left with
    when a run reports failures: *why*. It carries closed reason codes and
    counts, never an identity, so it is as safe to read in a journal as the
    counts beside it.
    """

    observed = sum(
        1 for row in outcomes if row["outcome"] == _rotation.OUTCOME_OBSERVED
    )
    reasons = {}
    rejections = {}
    for row in outcomes:
        if row["outcome"] == _rotation.OUTCOME_SOURCE_FAILED:
            reason = row["reason_code"]
            reasons[reason] = reasons.get(reason, 0) + 1
            key = _rejection_key(row)
            if key is not None:
                rejections[key] = rejections.get(key, 0) + 1

    # A separate axis from the reason histogram, and deliberately so: these
    # count what happened to the *shadow* artifact, which cannot fail an
    # observation. Without it a run in which every provenance write failed
    # would report exactly like one in which every write succeeded, and the
    # only way to tell them apart would be counting files on the host.
    provenance = {}
    for row in outcomes:
        state = row["provenance"]
        provenance[state] = provenance.get(state, 0) + 1

    return {
        "normalizer_rejection_reason_counts": rejections,
        "observed_count": observed,
        # Closed set, counts only. No slug, no path, no artifact identity.
        "provenance_state_counts": provenance,
        "source_failed_count": len(outcomes) - observed,
        "source_failed_reason_counts": reasons,
    }


def _collect_batch(batch, outcomes, progress, *, account_alias, paths,
                   toolkit_root, auth_root, fetched_at, run_id, confirm_auth,
                   provenance_root=None):
    """Attempt each selected program, appending one structured outcome each.

    `outcomes` and `progress` belong to the caller and are written as the
    batch runs, so a caller that catches an exception still knows how far
    this got. That matters because `collect_entry` does not raise for the
    failures it models: anything escaping here is a defect, and a defect
    that happened on the fifth program should not be reported as a cycle
    that touched nothing.

    `progress["started"]` counts invocations, and is incremented *before*
    each call — a program the collector died inside was still attempted, and
    may well have sent a request.
    """

    with tempfile.TemporaryDirectory() as raw_root:
        spool_root = Path(raw_root)
        spool_root.chmod(DIR_MODE)
        _collector.prepare_store(
            paths["store"], spool=spool_root, toolkit_root=toolkit_root
        )

        for record in batch:
            progress["started"] += 1
            result = _collector.collect_entry(
                # The two fields the collector reads. There is no `uuid`:
                # the configured one was already unused at runtime in Slice
                # 1, and the current revision is discovered per request.
                {
                    "account_alias": account_alias,
                    "slug": record["raw_slug"],
                },
                store_root=paths["store"],
                # None unless the operator asked for it. Retrieval provenance
                # writes one immutable file per source per run and this slice
                # deliberately ships no retention, so always-on would grow
                # without bound; the cycle stays exactly as it was until the
                # flag is passed.
                provenance_root=provenance_root,
                run_id=run_id,
                toolkit_head=_shadow.TOOLKIT_HEAD,
                toolkit_root=toolkit_root,
                auth_root=auth_root,
                fetched_at=fetched_at,
                spool_root=spool_root,
            )
            status = result["status"]
            if status not in _rotation.OUTCOMES:
                # Only the collector's own two verdicts may become an
                # attempt. An unrecognised status is not silently a failure.
                raise CycleError("collector returned an unreviewed status")
            reason_code = result.get("reason_code")
            normalizer_reason, normalizer_subreason = _reviewed_rejection(
                result
            )
            if status == _rotation.OUTCOME_SOURCE_FAILED:
                if reason_code not in _collector.REASON_CODES:
                    # Every failure the collector reports comes from its own
                    # closed set. Anything else is a contract change, and it
                    # must not reach a report that operators read as bounded.
                    raise CycleError("collector returned an unreviewed reason")
                if reason_code in GLOBAL_AUTH_REASONS:
                    # Nothing to confirm: the probe would need the same
                    # profile that could not be read.
                    raise _BatchAuthFailure(reason_code)
                if reason_code in AMBIGUOUS_AUTH_REASONS:
                    # One probe settles whether the session or the program
                    # is the problem. It runs only for these verdicts, never
                    # after an ordinary failure.
                    progress["confirmations"] += 1
                    verdict = confirm_auth()
                    if verdict != _collector.AUTH_OK:
                        # Either the session is gone, or we cannot establish
                        # that it is not. Both are fail-closed: stamping an
                        # identity while authentication is in doubt is the
                        # one outcome that cannot be undone by rerunning.
                        raise _BatchAuthFailure(verdict)
                    # Authentication demonstrably still works, so this
                    # failure belongs to the program. It stays an ordinary
                    # per-program outcome and the batch carries on.
            provenance_state = result.get(
                "provenance", _collector.PROVENANCE_NOT_REQUESTED
            )
            if provenance_state not in _collector.PROVENANCE_STATES:
                # Same rule the status and the reason code already follow: a
                # value outside the reviewed set is a contract change, not a
                # new string to pass through into a bounded report.
                raise CycleError("collector returned an unreviewed provenance state")
            outcomes.append(
                {
                    "canonical_slug": record["canonical_slug"],
                    "outcome": status,
                    # Internal only: the rotation module is handed a copy
                    # without them, and only the aggregated histograms are
                    # ever reported.
                    "reason_code": reason_code,
                    "normalizer_reason": normalizer_reason,
                    "normalizer_subreason": normalizer_subreason,
                    # Never read by rotation, by retry selection, or by any
                    # decision to make a request. It is reported and nothing
                    # else, which is what keeps a provenance failure fail-open.
                    "provenance": provenance_state,
                }
            )


def run_cycle(
    *,
    config_path,
    account_alias,
    shadow_root,
    batch_size,
    toolkit_root=None,
    auth_root=None,
    retrieval_provenance=False,
    observed_at=None,
    completed_at=None,
):
    """One bounded cycle for one account. Returns a bounded report."""

    accounts = load_config(config_path)
    if account_alias not in accounts:
        raise CycleError("account is not in the cycle config")
    if not accounts[account_alias]:
        # Checked here, before the lock and before anything is opened: a
        # disabled account must not cause a single request.
        raise CycleError("account is disabled in the cycle config")

    batch_size = _bounded_batch_size(batch_size)
    paths = account_paths(shadow_root, account_alias)
    prepare_account_root(paths)

    resolved_toolkit = (
        Path(toolkit_root)
        if toolkit_root is not None
        else _shadow.resolve_toolkit_root()
    )
    resolved_auth = (
        Path(auth_root)
        if auth_root is not None
        else resolved_toolkit / "auth-harness" / ".auth"
    )
    stamp = observed_at if observed_at is not None else _utc_now()

    lock = _AccountLock(paths["lock"])
    if not lock.__enter__():
        return _failure(
            "account_busy",
            account_alias=account_alias,
            catalog_request_count=0,
            attempted_count=0,
        )
    try:
        return _run_locked(
            account_alias=account_alias,
            paths=paths,
            batch_size=batch_size,
            toolkit_root=resolved_toolkit,
            auth_root=resolved_auth,
            stamp=stamp,
            completed_at=completed_at,
            # The path exists in `paths` either way; whether it is ever handed
            # to the collector is this one decision, made here and nowhere else.
            provenance_root=(paths["provenance"] if retrieval_provenance
                             else None),
        )
    finally:
        lock.__exit__()


def _run_locked(*, account_alias, paths, batch_size, toolkit_root, auth_root,
                stamp, completed_at=None, provenance_root=None):
    try:
        state = _rotation.load_private_state(paths["rotation"])
    except _rotation.RotationError:
        return _failure(
            "rotation_state_unavailable",
            account_alias=account_alias,
            catalog_request_count=0,
            attempted_count=0,
        )

    # The whole frozen-catalog decision, in one place. A sweep still owing
    # programs reuses its own artifact; anything else takes a new snapshot.
    reuse = state is not None and not _rotation.is_sweep_complete(state)

    if reuse:
        document = _load_frozen_catalog(paths["catalog"])
        if document is None:
            return _failure(
                "frozen_catalog_unavailable",
                account_alias=account_alias,
                catalog_action=CATALOG_REUSED,
                catalog_request_count=0,
                attempted_count=0,
            )
        catalog_action = CATALOG_REUSED
        catalog_requests = 0
        catalog_counts = {
            "native_program_count": document.get("native_program_count"),
            "non_native_count": document.get("non_native_count"),
            "raw_total_count": document.get("raw_total_count"),
        }
    else:
        report, document = _catalog.snapshot(
            account_alias=account_alias, auth_root=auth_root
        )
        complete = document is not None
        catalog_requests = _catalog_request_count(report, complete)
        if not complete:
            # No fallback to the previous artifact. An inventory that is
            # quietly short is exactly what the catalog module refuses to
            # return, and reusing an old one here would reintroduce it.
            return _failure(
                "catalog_unavailable",
                account_alias=account_alias,
                catalog_action=CATALOG_FETCHED,
                catalog_request_count=catalog_requests,
                # The catalog's own reason, passed through unchanged. It is
                # already a closed enum carrying no value, and without it an
                # operator cannot tell an expired session from a rate limit —
                # which are opposite decisions about whether to run again.
                catalog_reason_code=report["reason_code"],
                attempted_count=0,
            )
        catalog_action = CATALOG_FETCHED
        catalog_counts = {
            "native_program_count": report["native_program_count"],
            "non_native_count": report["non_native_count"],
            "raw_total_count": report["raw_total_count"],
        }

    try:
        view = _rotation.catalog_view(document)
    except _rotation.RotationError:
        return _failure(
            "frozen_catalog_unavailable" if reuse else "catalog_unavailable",
            account_alias=account_alias,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
            attempted_count=0,
        )

    # Authentication is proved here, before anything this cycle fetched can
    # become durable. A complete catalog is not proof of a session: the
    # listing serves the same usable JSON to a request carrying none, so a
    # fetched-but-unauthenticated document would be a *public* inventory,
    # and persisting it would quietly replace the account-visible catalog
    # and retire every program only a logged-in account can see.
    verdict = _trusted_auth(view, account_alias=account_alias,
                            auth_root=auth_root)
    if verdict != _collector.AUTH_OK:
        return _failure(
            "auth_preflight_failed",
            account_alias=account_alias,
            attempted_count=0,
            auth_preflight=PREFLIGHT_FAILED,
            auth_reason_code=verdict,
            batch_requested=batch_size,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
            observed_count=0,
            source_failed_count=0,
        )
    preflight = PREFLIGHT_PASS
    auth_reason = None

    if not reuse:
        # Only now, with the session proved, may this document replace the
        # artifact a previous sweep was bound to.
        try:
            _catalog.write_private_snapshot(document, paths["catalog"])
        except _catalog.CatalogError:
            return _failure(
                "catalog_unavailable",
                account_alias=account_alias,
                attempted_count=0,
                auth_preflight=preflight,
                catalog_action=CATALOG_FETCHED,
                catalog_request_count=catalog_requests,
            )

    try:
        base = _rotation.begin_sweep(state, view)
    except _rotation.RotationError:
        return _failure(
            "frozen_catalog_unavailable" if reuse else "catalog_unavailable",
            account_alias=account_alias,
            attempted_count=0,
            auth_preflight=preflight,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
        )

    pending_before = _rotation.summary(base)["pending_count"]

    if base != state:
        # The sweep's base state reaches disk before a single collector
        # request. Crash after this point and the whole batch is still
        # pending, so the next invocation repeats it against this same
        # frozen catalog.
        try:
            _rotation.write_private_state(base, paths["rotation"])
        except _rotation.RotationError:
            return _failure(
                "rotation_state_write_failed",
                account_alias=account_alias,
                catalog_action=catalog_action,
                catalog_request_count=catalog_requests,
                attempted_count=0,
            )

    batch = _rotation.select_batch(base, view, batch_size)

    outcomes = []
    progress = {"started": 0, "confirmations": 0}
    try:
        _collect_batch(
            batch,
            outcomes,
            progress,
            account_alias=account_alias,
            paths=paths,
            toolkit_root=toolkit_root,
            auth_root=auth_root,
            fetched_at=stamp,
            provenance_root=provenance_root,
            run_id=_run_id_for(stamp),
            # Confirmation asks the same deterministic candidates as the
            # preflight -- never the engagement that just failed, which is
            # precisely the object whose meaning is in doubt.
            confirm_auth=lambda: _trusted_auth(
                view, account_alias=account_alias, auth_root=auth_root
            ),
        )
    except _BatchAuthFailure as failure:
        # The session died with the batch half-run. Nothing is applied — not
        # even the programs that succeeded before it — for the same reason an
        # unexpected exception applies nothing: repeating a fetch is cheap,
        # and retiring a program that was never really visited is not.
        return _failure(
            "batch_auth_failed",
            account_alias=account_alias,
            attempted_count=progress["started"],
            auth_preflight=preflight,
            auth_reason_code=failure.auth_reason_code,
            batch_requested=batch_size,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
            pending_before=pending_before,
            **_outcome_counts(outcomes),
        )
    except Exception:
        # Nothing about the exception reaches the report — but what the cycle
        # did before it does. The rotation batch stays unapplied, so nothing
        # here claims a recorded attempt; these counters describe work that
        # happened, which is what an operator needs to know before running
        # the batch again.
        return _failure(
            "batch_aborted",
            account_alias=account_alias,
            attempted_count=progress["started"],
            auth_preflight=preflight,
            batch_requested=batch_size,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
            pending_before=pending_before,
            **_outcome_counts(outcomes),
        )

    # Read after the batch, not at cycle start. On a fresh sweep the epoch
    # comes from a catalog fetched *during* this cycle, so a start-of-cycle
    # stamp predates it and rotation rightly refuses the batch as arriving
    # before its own sweep began. What is being recorded is when the attempts
    # finished, so that is when the clock is read.
    finished_at = completed_at if completed_at is not None else _utc_now()

    try:
        updated = _rotation.apply_completed_batch(
            base,
            batch,
            # The rotation contract accepts exactly two keys, and widening it
            # for a diagnostic would be the wrong place to spend that change.
            [
                {"canonical_slug": row["canonical_slug"], "outcome": row["outcome"]}
                for row in outcomes
            ],
            finished_at,
        )
    except _rotation.RotationError:
        # A clock that ran backwards past the sweep epoch lands here, and so
        # would any other rotation contract failure. Nothing is applied and
        # the batch repeats; that is a bounded cycle failure, not an
        # unclassified crash, and no exception text reaches the report.
        return _failure(
            "rotation_apply_failed",
            account_alias=account_alias,
            attempted_count=progress["started"],
            auth_preflight=preflight,
            batch_requested=batch_size,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
            pending_before=pending_before,
            **_outcome_counts(outcomes),
        )
    try:
        _rotation.write_private_state(updated, paths["rotation"])
    except _rotation.RotationError:
        # The previous state is still on disk and still valid, so the batch
        # simply repeats. The Observation Store keeps whatever evidence this
        # run wrote, which is why repeating is safe. The attempts themselves
        # still happened, and are reported as such.
        return _failure(
            "rotation_state_write_failed",
            account_alias=account_alias,
            attempted_count=progress["started"],
            auth_preflight=preflight,
            batch_requested=batch_size,
            catalog_action=catalog_action,
            catalog_request_count=catalog_requests,
            pending_before=pending_before,
            **_outcome_counts(outcomes),
        )

    final = _rotation.summary(updated)
    counts = _outcome_counts(outcomes)

    return {
        "account_alias": account_alias,
        # Per-program `collect_entry` invocations started by this cycle.
        # Deliberately not called a request count: one attempt is one or two
        # HTTP requests depending on where it got to, and the collector does
        # not report which — so a name promising HTTP requests would be
        # telemetry that reads true and is not.
        "attempted_count": progress["started"],
        # Whether this cycle had to re-prove the session, and what it found.
        "auth_preflight": preflight,
        "auth_reason_code": auth_reason,
        # The bound asked for, not the number selected. A sweep with fewer
        # programs left than the bound reports the same number it was given.
        "batch_requested": batch_size,
        "catalog_action": catalog_action,
        # Catalog pages actually fetched: the pages read on a complete
        # snapshot, the page a failure stopped on, and zero when the frozen
        # artifact was reused.
        "catalog_request_count": catalog_requests,
        "catalog_slug_digest": final["catalog_slug_digest"],
        "cycle_schema_version": CYCLE_SCHEMA_VERSION,
        "pending_after": final["pending_count"],
        "pending_before": pending_before,
        "reason_code": None,
        "status": STATUS_COMPLETE,
        # Reported, never acted on in this invocation: the next sweep is the
        # next invocation's decision.
        "sweep_complete": final["sweep_complete"],
        "sweep_epoch": final["sweep_epoch"],
        **catalog_counts,
        **counts,
    }


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--account", required=True)
    parser.add_argument("--shadow-root", required=True, type=Path)
    parser.add_argument("--batch-size", required=True, type=int)
    parser.add_argument("--toolkit-root", default=None, type=Path)
    parser.add_argument("--auth-root", default=None, type=Path)
    # Off unless the ExecStart line asks for it. This reuses the mechanism
    # every other knob on this worker already uses -- an explicit flag the
    # unit passes -- rather than introducing a configuration system for one
    # shadow artifact.
    parser.add_argument(
        "--retrieval-provenance", action="store_true", default=False)
    parser.add_argument("--observed-at", default=None)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        report = run_cycle(
            config_path=args.config,
            account_alias=args.account,
            shadow_root=args.shadow_root,
            batch_size=args.batch_size,
            toolkit_root=args.toolkit_root,
            auth_root=args.auth_root,
            retrieval_provenance=args.retrieval_provenance,
            observed_at=args.observed_at,
        )
    except CycleError as exc:
        # The message is this module's own bounded text. It never carries a
        # URL, a slug, a private path or anything a response said.
        sys.stderr.write(f"BLOCKED: {exc}\n")
        return 2
    except Exception:
        sys.stderr.write("BLOCKED: cycle internal error\n")
        return 2

    # Only the bounded summary is ever printed.
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report["status"] == STATUS_COMPLETE else 1


if __name__ == "__main__":
    sys.exit(main())
