#!/usr/bin/env python3

"""HackenProof authenticated scope, expressed in the existing store contract.

The sweep already knows what the provider said.  This turns that into one
``provider_normalization_result_v1`` artifact so the existing Observation Store,
receipt and acceptance path can take it -- no second acceptance system, no new
generic core.  Every canonical value here comes from the toolkit's own
canonicalizers rather than from a rule written twice.

Three deliberate choices, each of them a constraint the existing contract
already states rather than a preference of this module.

``platform`` is ``unknown``.  The reviewed platform vocabulary is bugcrowd,
federacy, hackerone, intigriti, unknown and yeswehack; HackenProof is not in it.
The public ProjectDiscovery lane already maps hackenproof.com to ``unknown`` for
exactly this reason, so using the same value keeps the authenticated lane and
the public lane in one identity space -- which is what any later reconciliation
between them needs.  Naming the platform would mean changing a pinned enum and
would immediately disagree with the rows already accepted.

``unknown`` asset types are accepted as themselves.  The toolkit's ASSET_TYPES
includes unknown and its RECON_ELIGIBLE_ASSET_TYPES deliberately does not, so a
target we could not classify is carried with its raw value and can never become
a network target.  Nothing is dropped to make the adapter look tidy.

The clock enters here and nowhere earlier.  The sweep artifact is clock-free so
that two observations of the same provider state are byte-identical; the
observation contract needs a ``fetched_at``, so acceptance takes it as an
argument from the caller that actually did the reading.  The production command
derives it from the artifact's mtime rather than its own clock -- see
``fetched_at_for`` -- which keeps a replay of the same artifact byte-identical.

What this module does NOT do is decide the fate of a programme the sweep could
not read.  That question is answered by the acceptance policy, and the policy
needs a reviewed reason code that does not exist yet -- see the module note in
``unavailable_programme_keys``.
"""

import argparse
import importlib.util
import json
import os
import sys
import tempfile
import time
from pathlib import Path

import provider_hackenproof_first_party as adapter
import provider_hackenproof_shadow as shadow
import provider_program_holds as holds

REPOSITORY_ROOT = Path(__file__).resolve().parent
STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"

PROVIDER = "hackenproof"
SOURCE_ID = "hackenproof:first-party:account"
PARTITION = "hackenproof"
SCHEMA_VARIANT = "hackenproof-mcp-program-info-v1"
NORMALIZER_VERSION = "bb-hackenproof-normalize-v1"
SEMANTICS = "program_scope"

# The reviewed platform vocabulary has no HackenProof member, and the public
# ProjectDiscovery lane already resolves hackenproof.com to this value.
PLATFORM = "unknown"
PROGRAM_KEY_PREFIX = "hackenproof"
SCOPE_AUTHORITY = "hackenproof-first-party-mcp-get-program-info"
DISCOVERY_SOURCE = "projectdiscovery:hackenproof-partition"

OBJECT_KIND = "provider_normalization_result_v1"

# The reviewed record-local reject family, used for what it says: a target whose
# representation the canonical vocabulary cannot hold.  An explorer address
# carried as free text is redacted by the store's scrubber, so no supported
# representation exists for it today -- and holding its programme is the honest
# consequence, not a workaround.
QUARANTINE_REASON = "provider_target_canonicalization_rejected"
QUARANTINE_SUBREASON = "unsupported_target_representation"
QUARANTINE_RECORD_KIND = "quarantined_scope_observation"


class HackenProofAcceptError(ValueError):
    """One closed failure type for the acceptance adapter."""


# Closed startup stages, so an operator reading a failed unit learns where it
# stopped without any exception text reaching the journal.
STAGE_ACCEPTANCE = "acceptance_failed"
STAGE_ARGUMENTS = "arguments_invalid"
STAGE_PROVENANCE = "sweep_provenance_mismatch"
STAGE_SOURCE_KEY = "source_key_mismatch"
STAGE_SWEEP = "sweep_unreadable"
STAGES = (
    STAGE_ACCEPTANCE,
    STAGE_ARGUMENTS,
    STAGE_PROVENANCE,
    STAGE_SOURCE_KEY,
    STAGE_SWEEP,
)


class StageError(HackenProofAcceptError):
    """A failure the operator may see, named from a closed set."""

    def __init__(self, stage):
        if stage not in STAGES:
            raise HackenProofAcceptError("acceptance stage is not reviewed")
        super().__init__("hackenproof acceptance stopped")
        self.stage = stage



def _load_store():
    spec = importlib.util.spec_from_file_location(
        "provider_observation_store_hackenproof_private", STORE_MODULE_PATH
    )
    if spec is None or spec.loader is None:
        raise HackenProofAcceptError("store module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise HackenProofAcceptError("store module import failed") from exc
    return module


def toolkit_api(store_module):
    """Import the toolkit only after the store has verified its pin."""

    root = store_module.resolve_toolkit_root() / "program-intelligence"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    try:
        canonical = importlib.import_module("bbprogram.canonical")
        result = importlib.import_module("bbprogram.normalization_result")
        base = importlib.import_module("bbprogram.provider_base")
        snapshot = importlib.import_module("bbprogram.source_snapshot")
    except Exception as exc:
        raise HackenProofAcceptError("toolkit API import failed") from exc
    for module, name in (
        (canonical, "canonical.py"),
        (result, "normalization_result.py"),
        (base, "provider_base.py"),
        (snapshot, "source_snapshot.py"),
    ):
        if Path(module.__file__).resolve() != (root / "bbprogram" / name).resolve():
            raise HackenProofAcceptError("toolkit API resolved outside the toolkit")
    if PLATFORM not in snapshot.PLATFORMS:
        raise HackenProofAcceptError("platform vocabulary changed")
    if adapter.ASSET_UNKNOWN in canonical.RECON_ELIGIBLE_ASSET_TYPES:
        raise HackenProofAcceptError("unknown became recon eligible")
    for asset_type in adapter.ASSET_TYPES:
        if asset_type not in canonical.ASSET_TYPES:
            raise HackenProofAcceptError("asset vocabulary disagrees")
    return canonical, result, base, snapshot


def program_key_for(slug):
    if not isinstance(slug, str) or not adapter.SLUG_RE.match(slug or ""):
        raise HackenProofAcceptError("program slug is invalid")
    return f"{PROGRAM_KEY_PREFIX}:{slug}"


def unavailable_programme_keys(sweep):
    """Programmes the sweep could not read, in acceptance's own key space.

    These must never become a removal.  The acceptance policy carries a
    programme forward only when it is *held*, and a programme is held only when
    a quarantine record or a conflict group can be attributed to it -- and the
    result contract admits exactly one quarantine reason, target
    canonicalization, plus one conflict reason, an in/out scope contradiction.
    Neither of them is what happened here, so this returns the keys and refuses
    to invent a reason for them.  The caller decides.
    """

    return sorted(
        program_key_for(row["provider_program_key"])
        for row in sweep["programs"]
        if row["outcome"] != shadow.OUTCOME_CANDIDATE
    )


def _provenance(program, *, discovery_url=None):
    """Enough to reconstruct where a record came from, and nothing more.

    No credential, no session id, no header, no request URL: the scope
    authority is named, not quoted.
    """

    provenance = {
        "discovery_source": DISCOVERY_SOURCE,
        "provider_program_slug": program["provider_program_key"],
        "scope_authority": SCOPE_AUTHORITY,
        "sweep_semantic_sha256": program["semantic_sha256"],
    }
    if discovery_url is not None:
        provenance["discovery_program_url"] = discovery_url
    for field, value in (
        ("provider_lifecycle_state", program["lifecycle_state"]),
        ("provider_status_name", program["status_name"]),
        ("provider_published_date", program["published_date"]),
    ):
        if value is not None:
            provenance[field] = value
    return provenance


def _record_provenance(program, record, *, discovery_url=None, base=None):
    provenance = _provenance(program, discovery_url=discovery_url)
    provenance["provider_target_criticality"] = record["criticality"]
    provenance["provider_target_title"] = record["provider_title"]
    if record["raw_target_description"]:
        # Provider prose, carried through the toolkit's reviewed metadata
        # sanitizer rather than pasted in.  Descriptions really do contain
        # newlines and bullet lists, which the provenance contract refuses
        # verbatim, and sanitizing them here by hand would be a second,
        # unreviewed rule for the same job.
        provenance["provider_target_description"] = base.safe_metadata(
            record["raw_target_description"],
            label="hackenproof.target_description",
            allow_line_whitespace=True,
        )
    if record["asset_type"] == adapter.ASSET_MOBILE_APP:
        # Proven lossless for every captured store target; kept beside the
        # canonical value so the derivation can be re-checked, never instead
        # of the raw locator.
        provenance["derived_store_identifier"] = adapter.store_identifier(
            record["raw_target"].strip()
        )
    return provenance


def _titles_by_target(program):
    titles = {}
    for entry in program["raw_scopes"]:
        if isinstance(entry, dict):
            titles.setdefault(
                (entry.get("target"), entry.get("target_description")),
                entry.get("title"),
            )
    return titles


MAX_CANONICAL_PASSES = 4
REJECT_UNKNOWN_REDACTED = "unknown_value_redacted"
REJECT_NOT_CANONICALIZABLE = "not_canonicalizable"
REJECT_MOBILE_IDENTIFIER_LOST = "mobile_identifier_lost"
CANONICALIZATION_REJECT_REASONS = (
    REJECT_MOBILE_IDENTIFIER_LOST,
    REJECT_NOT_CANONICALIZABLE,
    REJECT_UNKNOWN_REDACTED,
)


def _canonical_input(record, canonical):
    """The value the toolkit will accept, produced by the toolkit itself.

    Returns ``(canonical_value, reject_reason)``; exactly one is None.

    The ``unknown`` type is the store's free-text path, so its value goes
    through the credential scrubber -- which is right, and is the reason the
    store has a choke point at all.  But the scrubber redacts any opaque run
    carrying both letters and digits, and a contract address is exactly that.
    A target whose free text does not survive canonicalization intact has lost
    the thing that made it that target, so it is refused and counted here
    rather than merged into whatever else redacted to the same string.
    """

    raw = record["raw_target"].strip()
    asset_type = record["asset_type"]
    if asset_type == adapter.ASSET_MOBILE_APP:
        raw = adapter.store_identifier(raw)
        if raw is None:
            return None, REJECT_MOBILE_IDENTIFIER_LOST, ()
    # Canonicalized to a fixed point, because the contract validates a record by
    # canonicalizing its stored value again and demanding the same answer.  One
    # provider target reaches its canonical form only on the second pass -- it
    # ends "sources /", and removing the trailing slash exposes a trailing space
    # the first pass had not seen.  Bounded, and the value is still entirely the
    # toolkit's own.
    value = raw
    reasons = set()
    for _ in range(MAX_CANONICAL_PASSES):
        try:
            answer = canonical.canonicalize(value, asset_type)
        except Exception:
            return None, REJECT_NOT_CANONICALIZABLE, ()
        reasons.update(answer.get("reasons") or ())
        if answer["canonical_value"] == value:
            break
        value = answer["canonical_value"]
    else:
        return None, REJECT_NOT_CANONICALIZABLE, ()
    if asset_type == adapter.ASSET_UNKNOWN and value != raw:
        return None, REJECT_UNKNOWN_REDACTED, ()
    return value, None, tuple(sorted(reasons))


def build_inputs(sweep, *, canonical, base, discovery_urls=None):
    """Programme and scope-record inputs for one candidate set."""

    discovery_urls = discovery_urls or {}
    programs = []
    candidate_records = []
    seen_membership = set()
    reclassified = []
    rejected = {}
    quarantine_records = []
    for row in sweep["programs"]:
        if row["outcome"] != shadow.OUTCOME_CANDIDATE:
            continue
        program = row["program"]
        slug = program["provider_program_key"]
        key = program_key_for(slug)
        url = discovery_urls.get(slug)
        titles = _titles_by_target(program)
        hint = base.internal_program_hint(PLATFORM, slug)
        programs.append(
            {
                "bounty": None,
                "catalog_semantics": "untrusted_provider_scope",
                "domains": [],
                "internal_program_id_hint": hint,
                "platform": PLATFORM,
                "program_name": program["title"],
                "program_slug": slug,
                "program_url": url,
                "provider_program_key": key,
                "provider_provenance": _provenance(program, discovery_url=url),
            }
        )
        for record in program["records"]:
            annotated = dict(record)
            annotated["provider_title"] = titles.get(
                (record["raw_target"], record["raw_target_description"])
            )
            # Classified here from the raw evidence rather than trusted from the
            # artifact.  A sweep written by an older ruleset must not be able to
            # inject a claim the current reviewed rules would not make.
            annotated["asset_type"] = adapter.classify_target(
                annotated["provider_title"], record["raw_target"]
            )
            if annotated["asset_type"] != record["asset_type"]:
                reclassified.append(
                    (key, record["asset_type"], annotated["asset_type"])
                )
            canonical_value, rejected_reason, reason_codes = _canonical_input(
                annotated, canonical
            )
            if rejected_reason is not None:
                rejected.setdefault(rejected_reason, []).append(
                    (key, annotated["raw_target"])
                )
                quarantine_records.append(
                    {
                        "occurrence_count": 1,
                        "provider_asset_type": annotated["provider_title"],
                        "provider_program_key": key,
                        "provider_provenance": _record_provenance(
                            program, annotated, discovery_url=url, base=base
                        ),
                        "raw_value": annotated["raw_target"],
                        "reason_code": QUARANTINE_REASON,
                        "record_kind": QUARANTINE_RECORD_KIND,
                        "scope_status": annotated["scope_status"],
                        "structural_class": None,
                        "subreason": QUARANTINE_SUBREASON,
                    }
                )
                continue
            membership = (key, annotated["asset_type"], canonical_value)
            if membership in seen_membership:
                # Two provider targets that canonicalize to one asset are one
                # accepted record, not two.  A repeat is dropped here rather
                # than being handed to the contract as a duplicate membership.
                continue
            seen_membership.add(membership)
            provenance = _record_provenance(
                program, annotated, discovery_url=url, base=base
            )
            candidate_records.append(
                {
                    "record": {
                        "asset_type": annotated["asset_type"],
                        "canonical_value": canonical_value,
                        "internal_program_id_hint": hint,
                        "normalization_reason_codes": list(reason_codes),
                        "platform": PLATFORM,
                        "program_name": program["title"],
                        "program_slug": slug,
                        "program_url": url,
                        "provider_program_key": key,
                        "provider_provenance": provenance,
                        "raw_value": annotated["raw_target"],
                        "scope_status": annotated["scope_status"],
                    },
                    "source_observations": [
                        {
                            "occurrence_count": 1,
                            "provider_asset_type": annotated["provider_title"],
                            "provider_program_key": key,
                            "provider_provenance": provenance,
                            "raw_value": annotated["raw_target"],
                            "scope_status": annotated["scope_status"],
                        }
                    ],
                }
            )
    return programs, candidate_records, reclassified, rejected, quarantine_records


def build_observation(sweep, *, fetched_at, discovery_urls=None,
                      store_module=None):
    """One provider_normalization_result_v1 for the candidate programmes.

    Held and unavailable programmes are deliberately absent: expressing them
    here would require a reason code the contract does not have, and inventing
    one is worse than reporting the gap.
    """

    store_module = store_module if store_module is not None else _load_store()
    canonical, result, base, _snapshot = toolkit_api(store_module)
    (programs, candidate_records, _reclassified, _rejected,
     quarantine_records) = build_inputs(
        sweep, canonical=canonical, base=base, discovery_urls=discovery_urls
    )
    raw_text = shadow._canonical_bytes(sweep).decode("utf-8")
    try:
        return result.build_normalization_result(
            provider=PROVIDER,
            source_id=SOURCE_ID,
            partition=PARTITION,
            schema_variant=SCHEMA_VARIANT,
            normalizer_version=NORMALIZER_VERSION,
            semantics=SEMANTICS,
            raw_text=raw_text,
            fetched_at=fetched_at,
            programs=programs,
            candidate_records=candidate_records,
            quarantine_records=quarantine_records,
            conflict_groups=[],
            # The contract requires the raw counts to equal the candidate
            # counts: it has no way to say "the feed had more programmes than
            # these".  What the sweep saw beyond them is reported by the sweep,
            # not smuggled in here.
            raw_program_count=len(programs),
            raw_scope_observation_count=(
                sum(len(entry["source_observations"]) for entry in candidate_records)
                + sum(record["occurrence_count"] for record in quarantine_records)
            ),
        )
    except Exception as exc:
        raise HackenProofAcceptError(
            f"observation does not satisfy the contract ({type(exc).__name__}: {exc})"
        ) from exc


ACCEPT_REFUSED_CARRY_FORWARD = "CARRY_FORWARD_UNSUPPORTED"


def previously_accepted_keys(store_root, *, store_module=None):
    """Programme keys this source already has in its accepted view."""

    store_module = store_module if store_module is not None else _load_store()
    accept = importlib.import_module("provider_observation_accept")
    store = store_module.FilesystemObservationStore(store_root)
    source_key = store_module._source_key(
        {"partition": PARTITION, "provider": PROVIDER, "source_id": SOURCE_ID}
    )
    roots = accept.read_accepted_roots(store)
    current = accept.current_accepted_root(roots, source_key)
    if current is None:
        return set(), source_key
    view = accept.read_accepted_view(store, current["view"])
    return {entry["provider_program_key"] for entry in view["programs"]}, source_key


SUBREASON_BY_FAILURE = {
    "tool_error": holds.SUBREASON_PROVIDER_DECLINED,
    "http_status_error": holds.SUBREASON_PROVIDER_UNREACHABLE,
    "protocol_error": holds.SUBREASON_PROVIDER_UNREACHABLE,
    "transport_error": holds.SUBREASON_PROVIDER_UNREACHABLE,
    "rate_limited": holds.SUBREASON_PROVIDER_UNREACHABLE,
    "program_mismatch": holds.SUBREASON_PROVIDER_DECLINED,
    "malformed_document": holds.SUBREASON_PROVIDER_DECLINED,
    "read_failed": holds.SUBREASON_PROVIDER_UNREACHABLE,
}
SUBREASON_BY_HOLD = {
    "scope_out_of_scope_missing": holds.SUBREASON_SCOPE_FIELD_MISSING,
    "scope_out_of_scope_not_boolean": holds.SUBREASON_SCOPE_FIELD_NOT_BOOLEAN,
    "scope_status_conflict": holds.SUBREASON_SCOPE_STATUS_CONFLICT,
}


def hold_bundle_for(sweep, *, source_key, run_id):
    """Declare, for this run, every programme identity and every hold.

    ``current_program_keys`` is every slug the sweep actually asked the provider
    about -- candidates and failures alike -- because a programme we could not
    read is still a programme this run knows exists.  It is what lets a
    first-seen unavailable programme be held rather than silently absent.
    """

    current = []
    declared = []
    for row in sweep["programs"]:
        key = program_key_for(row["provider_program_key"])
        current.append(key)
        if row["outcome"] == shadow.OUTCOME_CANDIDATE:
            continue
        if row["outcome"] == shadow.OUTCOME_HELD:
            subreason = SUBREASON_BY_HOLD.get(row["hold_reason"])
            reason = holds.REASON_PROGRAM_CONTRACT_UNSAFE
        else:
            subreason = SUBREASON_BY_FAILURE.get(row["failure_reason"])
            reason = holds.REASON_PROGRAM_UNAVAILABLE
        if subreason is None:
            raise HackenProofAcceptError("sweep outcome has no reviewed subreason")
        declared.append(
            {
                "provider_program_key": key,
                "reason_code": reason,
                "subreason": subreason,
            }
        )
    return holds.build_bundle(
        source_key=source_key, run_id=run_id,
        current_program_keys=current, holds=declared,
    )


def carry_forward_blocked(store_root, sweep, *, store_module=None):
    """Programmes that were accepted before and cannot be read now.

    Accepting the observation while these are missing would delete their
    accepted records, because the policy keeps a programme only when it is
    eligible or *held*, and a programme can be held only by owning a quarantine
    record or a conflict group.  "The provider did not give it to us" is neither,
    and no reviewed reason code says it.  So the honest answer today is to
    refuse the whole acceptance rather than to remove, mislabel or invent.
    """

    accepted, _key = previously_accepted_keys(store_root, store_module=store_module)
    return sorted(accepted & set(unavailable_programme_keys(sweep)))


def accept_sweep(store_root, sweep, *, fetched_at, run_id, program_holds_root,
                 discovery_urls=None, store_module=None):
    """observation -> hold bundle -> store -> receipt -> acceptance.

    Every programme the sweep could not read is declared held for this run, so
    its previously accepted records are carried forward and a programme seen for
    the first time contributes nothing and removes nothing.
    """

    store_module = store_module if store_module is not None else _load_store()
    _accepted, source_key = previously_accepted_keys(
        store_root, store_module=store_module
    )
    # Durable before acceptance: if this write fails, no accepted root moves.
    bundle = hold_bundle_for(sweep, source_key=source_key, run_id=run_id)
    holds.write_bundle(program_holds_root, bundle)
    observation = build_observation(
        sweep, fetched_at=fetched_at, discovery_urls=discovery_urls,
        store_module=store_module,
    )
    putter = importlib.import_module("provider_shadow_store_observation")
    accept = importlib.import_module("provider_observation_accept")
    payload = shadow._canonical_bytes(observation)
    raw = shadow._canonical_bytes(sweep)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "observation.json"
        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
        exit_code = putter.main([
            "put", "--store-root", str(store_root), "--run-id", run_id,
            "--toolkit-head", putter.TOOLKIT_HEAD,
            "--raw-byte-count", str(len(raw)),
            "--expected-object-kind", OBJECT_KIND,
            "--expected-provider", PROVIDER,
            "--expected-source-id", SOURCE_ID,
            "--expected-partition", PARTITION,
            str(path),
        ])
    if exit_code != 0:
        raise HackenProofAcceptError("observation was not persisted")
    receipt_id = store_module._receipt_id(
        store_module._source_key(
            {"partition": PARTITION, "provider": PROVIDER, "source_id": SOURCE_ID}
        ),
        run_id,
    )
    return accept.accept_receipt(
        store_root,
        source_identity={
            "partition": PARTITION, "provider": PROVIDER, "source_id": SOURCE_ID,
        },
        receipt_id=receipt_id,
        program_holds_root=program_holds_root,
    )


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise StageError(STAGE_ARGUMENTS)


def build_parser():
    """Two offline commands: build one observation, or accept one sweep."""

    parser = SafeArgumentParser(add_help=False)
    commands = parser.add_subparsers(dest="command", required=True)

    observe = commands.add_parser("observe", add_help=False)
    observe.add_argument("--sweep", required=True)
    observe.add_argument("--fetched-at", required=True)
    observe.add_argument("--out", required=True)

    accept = commands.add_parser("accept", add_help=False)
    accept.add_argument("--sweep", required=True)
    accept.add_argument("--store-root", required=True)
    accept.add_argument("--program-holds-root", required=True)
    accept.add_argument("--expect-source-key", required=True)
    accept.add_argument("--run-id")
    return parser


def fetched_at_for(path):
    """When the sweep durably recorded what it had just read.

    The sweep is deliberately clock-free, so the moment cannot come from the
    artifact's content, and taking acceptance's own clock would date the fetch
    to whenever acceptance happened to run.  The artifact's mtime is both closer
    to the truth and a property of the data: the same artifact always yields the
    same observation, so a replay changes nothing.
    """

    try:
        moment = time.gmtime(os.stat(path).st_mtime)
    except OSError as exc:
        raise StageError(STAGE_SWEEP) from exc
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", moment)


def production_run_id():
    """The project's existing run identity, not a second convention.

    ``provider_shadow_cycle`` already decides what a run is called for every
    other lane, and ``program_hold_bundle_v1`` accepts that shape, so there is
    nothing here to invent.
    """

    cycle = importlib.import_module("provider_shadow_cycle")
    run_id = cycle.new_run_id()
    if not holds.RUN_ID_RE.match(run_id or ""):
        raise StageError(STAGE_ARGUMENTS)
    return run_id


def verify_source(sweep, expected_source_key, *, store_module):
    """Refuse a sweep that describes any source but the reviewed one.

    The service is bound to one source key.  A sweep naming another provider,
    or an identity that no longer hashes to the reviewed key, must never reach
    acceptance -- it would write into a lineage nobody reviewed.
    """

    if not isinstance(sweep, dict):
        raise StageError(STAGE_PROVENANCE)
    if sweep.get("provider") != adapter.PROVIDER:
        raise StageError(STAGE_PROVENANCE)
    if sweep.get("source") != adapter.SOURCE:
        raise StageError(STAGE_PROVENANCE)
    source_key = store_module._source_key(
        {"partition": PARTITION, "provider": PROVIDER, "source_id": SOURCE_ID}
    )
    if not isinstance(expected_source_key, str) or source_key != expected_source_key:
        raise StageError(STAGE_SOURCE_KEY)
    return source_key


def _read_sweep(path):
    try:
        with open(path, "rb") as handle:
            return json.loads(handle.read().decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise StageError(STAGE_SWEEP) from exc


def _observe(args):
    sweep = _read_sweep(args.sweep)
    observation = build_observation(sweep, fetched_at=args.fetched_at)
    Path(args.out).write_bytes(shadow._canonical_bytes(observation))
    return {
        "candidate_records": observation["canonical_candidate"]["record_count"],
        "programs": observation["canonical_candidate"]["program_count"],
        "unavailable": len(unavailable_programme_keys(sweep)),
    }


def _accept(args):
    sweep = _read_sweep(args.sweep)
    store_module = _load_store()
    source_key = verify_source(
        sweep, args.expect_source_key, store_module=store_module
    )
    run_id = args.run_id or production_run_id()
    if not holds.RUN_ID_RE.match(run_id or ""):
        raise StageError(STAGE_ARGUMENTS)
    try:
        result = accept_sweep(
            args.store_root, sweep,
            fetched_at=fetched_at_for(args.sweep),
            run_id=run_id,
            program_holds_root=args.program_holds_root,
            store_module=store_module,
        )
    except StageError:
        raise
    except (HackenProofAcceptError, OSError, ValueError) as exc:
        raise StageError(STAGE_ACCEPTANCE) from exc
    return {
        "accepted_program_count": result.get("accepted_program_count"),
        "accepted_root_id": result.get("accepted_root_id"),
        "generation": result.get("generation"),
        "run_id": run_id,
        "source_key": source_key,
        "status": result["status"],
    }


ACCEPT_EXIT_OK = ("ACCEPTED", "UNCHANGED")


def main(argv=None):
    """Offline only.  Fetches nothing, and never opens a socket."""

    try:
        args = build_parser().parse_args(argv)
        summary = _accept(args) if args.command == "accept" else _observe(args)
    except StageError as exc:
        print(f"HACKENPROOF_ACCEPT: FAILED ({exc.stage})", file=sys.stderr)
        return 3
    except (HackenProofAcceptError, OSError, ValueError):
        print(f"HACKENPROOF_ACCEPT: FAILED ({STAGE_ACCEPTANCE})", file=sys.stderr)
        return 3
    print(json.dumps(summary, sort_keys=True))
    if "status" in summary and summary["status"] not in ACCEPT_EXIT_OK:
        return 4
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
