#!/usr/bin/env python3

"""Authenticated HackenProof shadow sweep, slice 2.

The slice-1 adapter can read one programme.  This reads the set we are allowed
to ask for, and writes down what happened to each one separately.

Discovery is not invented here.  The input list comes from the public
ProjectDiscovery partition we already accept, and only from rows shaped
``/<company>/<program>`` -- the segment after the company is the provider's own
slug.  The one-segment rows name a company and nothing else; trying that segment
as a slug would be probing, and a 200 on one of them would prove nothing about
the rest.  They stay UNRESOLVED, are counted, and generate no request at all.
One exception is carried explicitly: ``myetherwallet``, whose single segment the
provider itself confirmed by answering with ``program: "myetherwallet"`` during
the accepted authenticated proof.  That is evidence for one row, written down as
such, and not a rule.

Three outcomes, kept apart on purpose.

CANDIDATE     the document was read and its scope contract holds.
HOLD          the document was read and its scope contract does not hold.
FETCH_FAILED  the document was not read.

A HOLD is not a fetch failure: we know exactly what the provider said and we are
refusing to trust it.  A fetch failure is not a removal: an unread programme has
not lost its targets, and nothing downstream may treat silence as deletion.  One
of either does not end the sweep -- the remaining programmes are still read.

A refused credential is different again.  If the key or the session is rejected,
every remaining request would be rejected too, so the sweep stops rather than
hammering, and the previous durable artifact is left exactly where it is.  The
same holds for any whole-sweep failure: this module writes the artifact only
after every input has an answer, so a failed sweep cannot half-replace a good
view.

The artifact is clock-free.  Two sweeps that observe the same provider state
produce the same bytes and the same digest, which is what makes "nothing
changed" a statement worth trusting.
"""

import argparse
import json
import os
import stat
import sys
import time
from pathlib import Path

import provider_hackenproof_discovery as discovery
import provider_hackenproof_first_party as adapter

SWEEP_SCHEMA_VERSION = 1
PROVIDER = adapter.PROVIDER
SOURCE = adapter.SOURCE

SWEEP_DIRECTORY = "hackenproof-shadow/v1"
ARTIFACT_NAME = "sweep.json"
DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024

OUTCOME_CANDIDATE = "CANDIDATE"
OUTCOME_HELD = "HOLD"
OUTCOME_FETCH_FAILED = "FETCH_FAILED"
OUTCOMES = (OUTCOME_CANDIDATE, OUTCOME_FETCH_FAILED, OUTCOME_HELD)

# One closed vocabulary, each member provable from a distinct code path.  No
# provider prose, no status line, no URL, no exception text ever reaches an
# artifact: the reason is chosen from this tuple and nothing else is persisted.
FAILURE_HTTP_STATUS = "http_status_error"
FAILURE_MALFORMED_DOCUMENT = "malformed_document"
FAILURE_PROGRAM_MISMATCH = "program_mismatch"
FAILURE_PROTOCOL = "protocol_error"
FAILURE_RATE_LIMITED = "rate_limited"
FAILURE_READ_FAILED = "read_failed"
FAILURE_SESSION_MISSING = "session_missing"
FAILURE_TOOL = "tool_error"
FAILURE_TRANSPORT = "transport_error"
FAILURE_REASONS = (
    FAILURE_HTTP_STATUS,
    FAILURE_MALFORMED_DOCUMENT,
    FAILURE_PROGRAM_MISMATCH,
    FAILURE_PROTOCOL,
    FAILURE_RATE_LIMITED,
    FAILURE_READ_FAILED,
    FAILURE_SESSION_MISSING,
    FAILURE_TOOL,
    FAILURE_TRANSPORT,
)

# Most specific first.  A refused credential is absent on purpose: it aborts the
# sweep rather than becoming one programme's reason, so it can never be counted
# as this programme having a problem.
FAILURE_BY_EXCEPTION = (
    (adapter.HackenProofRateLimitError, FAILURE_RATE_LIMITED),
    (adapter.HackenProofSessionError, FAILURE_SESSION_MISSING),
    (adapter.HackenProofToolError, FAILURE_TOOL),
    (adapter.HackenProofStatusError, FAILURE_HTTP_STATUS),
    (adapter.HackenProofProtocolError, FAILURE_PROTOCOL),
    (adapter.HackenProofTransportError, FAILURE_TRANSPORT),
)


def failure_reason_for(error):
    """Classify one adapter failure, failing closed into the generic bucket.

    An exception type nobody has reviewed must not invent a new reason code and
    must not be reported as something more precise than it is.
    """

    for kind, reason in FAILURE_BY_EXCEPTION:
        if isinstance(error, kind):
            return reason
    return FAILURE_READ_FAILED


# Startup stages, closed.  Exit 3 alone could not tell an operator whether the
# credential, the catalogue or the provider was the problem; these can, and they
# carry no exception text, no provider body, no URL and no session id.
STAGE_SECRET = "secret_unreadable"
STAGE_DISCOVERY = "discovery_unavailable"
STAGE_SESSION = "session"
STAGE_SWEEP = "sweep"
STAGE_PERSIST = "artifact_not_persisted"
STAGE_PROVEN = "provider_proven_not_persisted"
STAGE_ARGUMENTS = "arguments_invalid"
STAGES = (
    STAGE_ARGUMENTS,
    STAGE_DISCOVERY,
    STAGE_PERSIST,
    STAGE_PROVEN,
    STAGE_SECRET,
    STAGE_SESSION,
    STAGE_SWEEP,
)


class StageError(Exception):
    """One startup stage failed.  Carries the stage code and nothing else."""

    def __init__(self, stage, detail=None):
        if stage not in STAGES:
            raise HackenProofSweepError("stage is unsupported")
        if detail is not None and detail not in FAILURE_REASONS:
            raise HackenProofSweepError("stage detail is unsupported")
        super().__init__(stage if detail is None else f"{stage}:{detail}")
        self.stage = stage
        self.detail = detail


MAX_RETRIES = 2
DEFAULT_RETRY_DELAY_SECONDS = 5
MAX_RETRY_DELAY_SECONDS = adapter.MAX_RETRY_AFTER_SECONDS
MAX_INPUTS = 5000

# One row the provider itself resolved, during the accepted authenticated proof:
# get_program_info("myetherwallet") answered with program == "myetherwallet".
# Recorded as evidence for exactly this row.  Not a pattern for the others.
PROVIDER_PROVEN_ROWS = {
    "https://hackenproof.com/myetherwallet": "myetherwallet",
}

PROGRAM_FIELDS = (
    "asset_type_counts",
    "criticality_counts",
    "failure_reason",
    "hold_reason",
    "in_scope",
    "out_of_scope",
    "outcome",
    "program",
    "provider_program_key",
    "raw_title_counts",
    "rejected_target_counts",
    "semantic_sha256",
    "targets_observed",
)

SWEEP_FIELDS = (
    "attempted",
    "candidate",
    "catalog_inputs",
    "exact_discovery_inputs",
    "failure_reason_counts",
    "fetch_failed",
    "held",
    "hold_reason_counts",
    "in_scope",
    "normalized_asset_type_counts",
    "out_of_scope",
    "programs",
    "provider",
    "provider_proven_inputs",
    "raw_target_type_counts",
    "rejected_target_counts",
    "semantic_sha256",
    "source",
    "sweep_schema_version",
    "targets_observed",
    "unknown_asset_type",
    "unresolved_discovery",
)


class HackenProofSweepError(ValueError):
    """One closed failure type for the sweep itself."""


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(body):
    return adapter._digest(body)


def _tally(counter, key):
    counter[key] = counter.get(key, 0) + 1


def _sorted_counts(counter):
    return {key: counter[key] for key in sorted(counter)}


# ------------------------------------------------------------------ discovery


def discover(rows):
    """Turn public catalogue rows into the slugs we are allowed to ask for."""

    if not isinstance(rows, list):
        raise HackenProofSweepError("discovery rows are not a list")
    exact = set()
    proven = set()
    unresolved = []
    for row in rows:
        if not isinstance(row, dict):
            raise HackenProofSweepError("discovery row is not an object")
        url = row.get("url")
        state, slug = adapter.classify_public_url(url)
        if state == adapter.SLUG_EXACT:
            exact.add(slug)
            continue
        if url in PROVIDER_PROVEN_ROWS:
            proven.add(PROVIDER_PROVEN_ROWS[url])
            continue
        unresolved.append(url if isinstance(url, str) else None)
    inputs = sorted(exact | proven)
    if len(inputs) > MAX_INPUTS:
        raise HackenProofSweepError("discovery exceeds its input bound")
    return {
        "exact": sorted(exact),
        "inputs": inputs,
        "provider_proven": sorted(proven),
        "unresolved": len(unresolved),
    }


# --------------------------------------------------------------------- sweep


def _summarize(slug, outcome, *, program=None, hold_reason=None,
               failure_reason=None):
    asset_types = {}
    titles = {}
    criticality = {}
    in_scope = 0
    out_of_scope = 0
    if program is not None:
        for record in program["records"]:
            _tally(asset_types, record["asset_type"])
            _tally(criticality, record["criticality"])
            if record["scope_status"] == adapter.SCOPE_IN:
                in_scope += 1
            else:
                out_of_scope += 1
        for entry in program["raw_scopes"]:
            title = entry.get("title") if isinstance(entry, dict) else None
            _tally(titles, title if isinstance(title, str) else "")
    summary = {
        "asset_type_counts": _sorted_counts(asset_types),
        "criticality_counts": _sorted_counts(criticality),
        "failure_reason": failure_reason,
        "hold_reason": hold_reason,
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "outcome": outcome,
        "program": program,
        "provider_program_key": slug,
        "raw_title_counts": _sorted_counts(titles),
        "rejected_target_counts": (
            {} if program is None else program["rejected_target_counts"]
        ),
        "semantic_sha256": None if program is None else program["semantic_sha256"],
        "targets_observed": 0 if program is None else len(program["records"]),
    }
    if set(summary) != set(PROGRAM_FIELDS):
        raise HackenProofSweepError("program summary schema mismatch")
    return summary


def read_one(slug, *, api_key, session, transport=None, sleep=time.sleep,
             retries=MAX_RETRIES):
    """One programme's answer.  Rate limits are waited out, bounded.

    A refused credential is re-raised: it is the sweep's problem, not this
    programme's.
    """

    attempt = 0
    while True:
        try:
            document = adapter.fetch_program_document(
                slug, api_key=api_key, session=session, transport=transport
            )
        except adapter.HackenProofAuthError:
            raise
        except adapter.HackenProofRateLimitError as limited:
            if attempt >= retries:
                return _summarize(
                    slug, OUTCOME_FETCH_FAILED,
                    failure_reason=FAILURE_RATE_LIMITED,
                )
            hint = limited.retry_after
            delay = DEFAULT_RETRY_DELAY_SECONDS if hint is None else hint
            sleep(min(delay, MAX_RETRY_DELAY_SECONDS))
            attempt += 1
            continue
        except adapter.HackenProofSourceError as error:
            # Only the closed code travels.  The exception's own message is
            # built here today, but nothing guarantees a future one stays free
            # of request detail, so it is never persisted.
            return _summarize(
                slug, OUTCOME_FETCH_FAILED,
                failure_reason=failure_reason_for(error),
            )
        break

    try:
        outcome = adapter.normalize_program(document)
    except adapter.HackenProofSourceError:
        # An unreadable document is not a HOLD: we could not read what the
        # provider meant, so we have not decided anything about its scope.
        return _summarize(
            slug, OUTCOME_FETCH_FAILED,
            failure_reason=FAILURE_MALFORMED_DOCUMENT,
        )
    if outcome["decision"] == adapter.DECISION_HOLD:
        return _summarize(slug, OUTCOME_HELD, hold_reason=outcome["hold_reason"])
    program = outcome["program"]
    if program["provider_program_key"] != slug:
        # The provider answered about a different programme than we asked for.
        # Not "absent": we have no idea what happened to the one we asked about.
        return _summarize(
            slug, OUTCOME_FETCH_FAILED,
            failure_reason=FAILURE_PROGRAM_MISMATCH,
        )
    return _summarize(slug, OUTCOME_CANDIDATE, program=program)


def build_sweep(discovery, summaries):
    """One versioned, bounded, clock-free sweep artifact."""

    counts = {OUTCOME_CANDIDATE: 0, OUTCOME_HELD: 0, OUTCOME_FETCH_FAILED: 0}
    holds = {}
    failures = {}
    asset_types = {}
    titles = {}
    rejected = {}
    targets = 0
    in_scope = 0
    out_of_scope = 0
    for summary in summaries:
        if not isinstance(summary, dict) or set(summary) != set(PROGRAM_FIELDS):
            raise HackenProofSweepError("program summary schema mismatch")
        if summary["outcome"] not in OUTCOMES:
            raise HackenProofSweepError("program outcome is unsupported")
        counts[summary["outcome"]] += 1
        if summary["hold_reason"] is not None:
            _tally(holds, summary["hold_reason"])
        if summary["failure_reason"] is not None:
            if summary["failure_reason"] not in FAILURE_REASONS:
                raise HackenProofSweepError("failure reason is unsupported")
            _tally(failures, summary["failure_reason"])
        targets += summary["targets_observed"]
        in_scope += summary["in_scope"]
        out_of_scope += summary["out_of_scope"]
        for key, value in summary["asset_type_counts"].items():
            asset_types[key] = asset_types.get(key, 0) + value
        for key, value in summary["raw_title_counts"].items():
            titles[key] = titles.get(key, 0) + value
        for key, value in summary["rejected_target_counts"].items():
            rejected[key] = rejected.get(key, 0) + value

    artifact = {
        "attempted": len(summaries),
        "candidate": counts[OUTCOME_CANDIDATE],
        "catalog_inputs": len(discovery["inputs"]),
        "exact_discovery_inputs": len(discovery["exact"]),
        "failure_reason_counts": _sorted_counts(failures),
        "fetch_failed": counts[OUTCOME_FETCH_FAILED],
        "held": counts[OUTCOME_HELD],
        "hold_reason_counts": _sorted_counts(holds),
        "in_scope": in_scope,
        "normalized_asset_type_counts": _sorted_counts(asset_types),
        "out_of_scope": out_of_scope,
        "programs": sorted(summaries, key=lambda row: row["provider_program_key"]),
        "provider": PROVIDER,
        "provider_proven_inputs": len(discovery["provider_proven"]),
        "raw_target_type_counts": _sorted_counts(titles),
        "rejected_target_counts": _sorted_counts(rejected),
        "semantic_sha256": None,
        "source": SOURCE,
        "sweep_schema_version": SWEEP_SCHEMA_VERSION,
        "targets_observed": targets,
        "unknown_asset_type": asset_types.get(adapter.ASSET_UNKNOWN, 0),
        "unresolved_discovery": discovery["unresolved"],
    }
    body = {k: v for k, v in artifact.items() if k != "semantic_sha256"}
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(SWEEP_FIELDS):
        raise HackenProofSweepError("sweep artifact schema mismatch")
    return artifact


def run_sweep(discovery, *, api_key, transport=None, sleep=time.sleep,
              retries=MAX_RETRIES):
    """One session, one read per input, every answer recorded separately.

    Returns the artifact without persisting it: a caller that failed halfway
    must not be able to replace a good view with a partial one.
    """

    session = adapter.open_session(api_key=api_key, transport=transport)
    return sweep_with_session(
        discovery, api_key=api_key, session=session, transport=transport,
        sleep=sleep, retries=retries,
    )


def sweep_with_session(discovery, *, api_key, session, transport=None,
                       sleep=time.sleep, retries=MAX_RETRIES):
    """The reads, given a session somebody else opened."""

    summaries = []
    for slug in discovery["inputs"]:
        summaries.append(
            read_one(
                slug, api_key=api_key, session=session, transport=transport,
                sleep=sleep, retries=retries,
            )
        )
    return build_sweep(discovery, summaries)


# ------------------------------------------------------------------- durable


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise HackenProofSweepError("shadow state root must be absolute")
    if path.is_symlink():
        raise HackenProofSweepError("shadow state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise HackenProofSweepError("shadow state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def artifact_path(root, *, create=False):
    path = Path(root) / SWEEP_DIRECTORY
    if create:
        path = _secure_directory(path)
    return path / ARTIFACT_NAME


def read_sweep(root):
    path = artifact_path(root)
    if path.is_symlink():
        raise HackenProofSweepError("shadow artifact is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HackenProofSweepError("shadow artifact is unreadable") from exc
    if len(payload) > MAX_ARTIFACT_BYTES:
        raise HackenProofSweepError("shadow artifact exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise HackenProofSweepError("shadow artifact is not strict JSON") from exc
    if not isinstance(document, dict) or set(document) != set(SWEEP_FIELDS):
        raise HackenProofSweepError("shadow artifact schema mismatch")
    if document["sweep_schema_version"] != SWEEP_SCHEMA_VERSION:
        raise HackenProofSweepError("shadow artifact version mismatch")
    return document


def write_sweep(root, artifact):
    """Atomic replace, private mode.  Only a complete sweep gets here."""

    if not isinstance(artifact, dict) or set(artifact) != set(SWEEP_FIELDS):
        raise HackenProofSweepError("shadow artifact schema mismatch")
    payload = _canonical_bytes(artifact)
    if len(payload) > MAX_ARTIFACT_BYTES:
        raise HackenProofSweepError("shadow artifact exceeds its bound")
    path = artifact_path(root, create=True)
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return artifact


# ------------------------------------------------------------------------ CLI


def load_rows(path):
    with open(path, "rb") as handle:
        document = json.loads(handle.read().decode("utf-8"))
    rows = document.get("programs") if isinstance(document, dict) else document
    if not isinstance(rows, list):
        raise HackenProofSweepError("public partition has no program rows")
    return [row for row in rows
            if isinstance(row, dict)
            and isinstance(row.get("url"), str)
            and "hackenproof.com" in row["url"]]


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise HackenProofSweepError("hackenproof sweep arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    # Production reads the accepted ProjectDiscovery view; --partition stays for
    # fixtures and offline replay and is never the production path.
    parser.add_argument("--store-root")
    parser.add_argument("--proven-root")
    parser.add_argument("--partition")
    parser.add_argument("--api-key-file")
    parser.add_argument("--state-root")
    parser.add_argument("--discovery-only", action="store_true")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        try:
            if args.store_root:
                # A discovery source that will not answer stops the sweep here,
                # before a session is opened.  Never an empty programme set.
                found = discovery.discover(
                    args.store_root, proven_root=args.proven_root
                )
            elif args.partition:
                found = discover(load_rows(args.partition))
            else:
                raise StageError(STAGE_ARGUMENTS)
        except StageError:
            raise
        except (discovery.HackenProofDiscoveryError, HackenProofSweepError,
                OSError, ValueError):
            raise StageError(STAGE_DISCOVERY) from None
        if args.discovery_only:
            print(
                json.dumps(
                    {
                        "exact": len(found["exact"]),
                        "inputs": len(found["inputs"]),
                        "provider_proven": len(found["provider_proven"]),
                        "unresolved": found["unresolved"],
                    },
                    sort_keys=True,
                )
            )
            return 0
        if not args.state_root:
            raise StageError(STAGE_ARGUMENTS)
        try:
            # Named explicitly in production: the home-relative default is not
            # visible to a unit that protects home, and a credential the service
            # cannot see is a startup failure, not a sweep failure.
            api_key = adapter.load_api_key(args.api_key_file)
        except adapter.HackenProofSourceError:
            raise StageError(STAGE_SECRET) from None
        try:
            session = adapter.open_session(api_key=api_key)
        except adapter.HackenProofSourceError as error:
            raise StageError(STAGE_SESSION, failure_reason_for(error)) from None
        try:
            artifact = sweep_with_session(found, api_key=api_key, session=session)
        except adapter.HackenProofSourceError as error:
            raise StageError(STAGE_SWEEP, failure_reason_for(error)) from None
        try:
            write_sweep(args.state_root, artifact)
        except (HackenProofSweepError, OSError, ValueError):
            raise StageError(STAGE_PERSIST) from None
        if args.proven_root:
            # Remember every slug the provider just answered for by name.  A
            # sweep whose memory did not reach the disk is not a success.
            try:
                discovery.record_from_sweep(args.proven_root, artifact)
            except (discovery.HackenProofDiscoveryError, OSError, ValueError):
                raise StageError(STAGE_PROVEN) from None
    except StageError as stage:
        print(f"HACKENPROOF_SWEEP: FAILED ({stage})", file=sys.stderr)
        return 3
    except (HackenProofSweepError, discovery.HackenProofDiscoveryError,
            adapter.HackenProofSourceError, OSError, ValueError) as exc:
        print(f"HACKENPROOF_SWEEP: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(
        json.dumps(
            {
                "candidate": artifact["candidate"],
                "fetch_failed": artifact["fetch_failed"],
                "held": artifact["held"],
                "semantic_sha256": artifact["semantic_sha256"],
                "targets_observed": artifact["targets_observed"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
