#!/usr/bin/env python3

"""Persistent accepted source views for the observation store (slice 2A-2b.7k).

An accepted view is one immutable statement: *this is the canonical program
state this source is currently accepted at*.  It is deliberately conservative
and program-local.  A program that is held in the current observation is never
treated as removed: if it was accepted before, its previous accepted version
survives untouched.  Only a program that is genuinely absent from the current
source, and not held, leaves the accepted view.

Acceptance is a separate layer from evidence.  It does not change any
normalization or decision enum, it computes no delta, it sends nothing and it
promotes nothing that the observation layer did not already mark eligible.
NORMALIZED/CANDIDATE still is not ACCEPTED -- this module is the only place
where ACCEPTED is written at all.

The view is a self-contained snapshot, not a chain of pointers.  It carries the
canonical program record and scope records for every accepted program, so a
future delta layer can compare generation N against N+1 without re-fetching the
provider and without walking backwards through history.  Quarantine and
conflict records are never copied into it: a rejected target does not become an
accepted asset by being remembered.

Storage reuses what the store already proves rather than adding a framework.
The view is an ordinary content-addressed semantic object published through the
store's ``_ensure_object``: immutable, ``os.link`` no-overwrite, fsynced, and
idempotent, so accepting an unchanged state republishes nothing.  The root that
points at it is published exactly like a safety pin, into the ``v1/refs``
namespace the GC planner already reserves for this purpose.

Roots are append-only and immutable, never rewritten in place, so history is
intrinsic rather than a mutable file that would be its own only record.  Each
root carries a monotonically increasing ``generation`` for its source, and the
current accepted view of a source is simply its highest generation.  Two roots
claiming the same generation for one source is corruption and aborts, never a
silent winner.  No wall clock appears in any identity.

Every root is a GC root: the planner protects both the view object it names and
the receipt that promoted it, so retention can never orphan an accepted state.
"""

import argparse
import hashlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"
RECEIPT_MODULE_PATH = REPOSITORY_ROOT / "provider_shadow_result_receipt.py"
HOLDS_MODULE_PATH = REPOSITORY_ROOT / "provider_program_holds.py"

ACCEPTED_VIEW_SCHEMA_VERSION = 1
ACCEPTED_ROOT_SCHEMA_VERSION = 1
# One definition, owned by the store, so the namespace and the acceptance
# layer can never disagree about what an accepted view is called.
ACCEPTED_VIEW_KIND = None  # bound to the store constant below
ACCEPTANCE_POLICY_VERSION = 1
PROGRAM_ELIGIBILITY_SCHEMA_VERSION = 1
DECISION_ACCEPTED = "ACCEPTED"

REFS_ENTRY = "refs"

ACCEPTED_ROOT_FIELDS = frozenset(
    {
        "accepted_program_count",
        "accepted_root_id",
        "accepted_root_schema_version",
        "generation",
        "held_program_count",
        "policy_version",
        "previous_accepted_root_id",
        "program_eligibility_schema_version",
        "receipt_id",
        "run_id",
        "source_key",
        "view",
    }
)
ACCEPTED_ROOT_IDENTITY_FIELDS = frozenset(
    ACCEPTED_ROOT_FIELDS - {"accepted_root_id"}
)
VIEW_REFERENCE_FIELDS = frozenset(
    {"object_kind", "object_payload_sha256", "semantic_sha256"}
)
ACCEPTED_VIEW_FIELDS = frozenset(
    {
        "accepted_view_schema_version",
        "policy_version",
        "program_count",
        "programs",
        "source",
        "source_key",
    }
)
ACCEPTED_PROGRAM_FIELDS = frozenset(
    {"accepted_from", "program", "provider_program_key", "records"}
)
ACCEPTED_FROM_FIELDS = frozenset({"receipt_id", "run_id"})
SOURCE_FIELDS = ("partition", "provider", "source_id")

MAX_ACCEPTED_ROOT_BYTES = 4 * 1024
MAX_ACCEPTED_ROOTS = 4096
MAX_GENERATION = 1000000
MAX_PROGRAM_KEY_BYTES = 512

ACK_SCHEMA_VERSION = 1
ACCEPT_STATUS_ACCEPTED = "ACCEPTED"
ACCEPT_STATUS_UNCHANGED = "UNCHANGED"
ACCEPT_STATUS_SOURCE_HELD = "SOURCE_HELD"

ROOT_NAME_RE = re.compile(r"^([0-9a-f]{64})\.json$")


class ObservationAcceptError(ValueError):
    """One closed failure type for every acceptance refusal."""


class ObservationAcceptCollisionError(ObservationAcceptError):
    """A root filename already holds different bytes."""


def _load_repository_module(path, private_name):
    """Load one repository module by exact path, as the pin module does."""

    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationAcceptError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ObservationAcceptError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ObservationAcceptError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_store = _load_repository_module(
    STORE_MODULE_PATH, "provider_observation_store_accept_private"
)
# The attribution rule has exactly one implementation. Acceptance reuses the
# receipt helper's rather than keeping a second copy that could drift from it.
_receipt_helper = _load_repository_module(
    RECEIPT_MODULE_PATH, "provider_shadow_result_receipt_accept_private"
)

_holds = _load_repository_module(
    HOLDS_MODULE_PATH, "provider_program_holds_accept_private"
)

ACCEPTED_VIEW_KIND = _store.ACCEPTED_VIEW_OBJECT_KIND


def _merge_declared_holds(eligibility, bundle, program_keys):
    """Fold a source's own programme holds into eligibility v1.

    The shape does not change -- ``held_programs`` already carries a key and a
    reason-count map, and the counts are keyed by free-form reason strings -- so
    no eligibility schema version moves and nothing already on disk is affected.

    A declared hold for a programme that is also in the observation replaces
    nothing: the reasons are merged, because a programme can be both quarantined
    for a target and declared unsafe for its scope contract.
    """

    if bundle is None:
        return eligibility
    declared = _holds.reason_counts_of(bundle)
    if not declared:
        return eligibility
    merged = {
        entry["provider_program_key"]: dict(entry["reason_counts"])
        for entry in eligibility["held_programs"]
    }
    for key, counts in declared.items():
        target = merged.setdefault(key, {})
        for reason, count in counts.items():
            target[reason] = target.get(reason, 0) + count
    held_keys = set(merged)
    return {
        # A held key outside the observation costs no eligible programme: it has
        # no current version to take.
        "eligible_program_count": len(set(program_keys) - held_keys),
        "held_program_count": len(held_keys),
        "held_programs": [
            {
                "provider_program_key": key,
                "reason_counts": {
                    reason: merged[key][reason] for reason in sorted(merged[key])
                },
            }
            for key in sorted(merged)
        ],
        "program_eligibility_schema_version": PROGRAM_ELIGIBILITY_SCHEMA_VERSION,
        "source_hold_required": eligibility["source_hold_required"],
        "total_program_count": eligibility["total_program_count"],
        "unattributable_reason_counts": eligibility["unattributable_reason_counts"],
        "unattributable_record_count": eligibility["unattributable_record_count"],
    }


def program_eligibility_for(observation, *, bundle=None):
    """Compute eligibility v1 for either accepted observation contract.

    A normalized snapshot has no quarantine or conflict concept at all, so
    every program in it is eligible; that is a statement about the contract,
    not a default that hides a problem.
    """

    if "canonical_candidate" in observation:
        _receipt_helper._load_toolkit_api()
        try:
            eligibility = _receipt_helper.build_program_eligibility(observation)
        except Exception as exc:
            raise ObservationAcceptError(
                "observation does not yield program eligibility"
            ) from exc
        keys = {
            program["provider_program_key"]
            for program in observation["canonical_candidate"]["programs"]
        }
        return _merge_declared_holds(eligibility, bundle, keys)
    if "programs" not in observation or "program_count" not in observation:
        raise ObservationAcceptError("observation contract is not acceptable")
    total = observation["program_count"]
    if total != len(observation["programs"]):
        raise ObservationAcceptError("snapshot program count mismatch")
    snapshot = {
        "eligible_program_count": total,
        "held_program_count": 0,
        "held_programs": [],
        "program_eligibility_schema_version": PROGRAM_ELIGIBILITY_SCHEMA_VERSION,
        "source_hold_required": False,
        "total_program_count": total,
        "unattributable_reason_counts": {},
        "unattributable_record_count": 0,
    }
    return _merge_declared_holds(
        snapshot,
        bundle,
        {program["provider_program_key"] for program in observation["programs"]},
    )


def _expect_digest(value, *, label):
    if not isinstance(value, str) or not _store.SHA256_RE.fullmatch(value):
        raise ObservationAcceptError(f"{label} is not a SHA-256 digest")
    return value


def _expect_program_key(value):
    if (
        not isinstance(value, str)
        or not value
        or len(value.encode("utf-8")) > MAX_PROGRAM_KEY_BYTES
    ):
        raise ObservationAcceptError("program key is outside its bound")
    return value


def _canonical_program_records(observation):
    """Return (programs, records-by-program) for either accepted contract.

    Result v1 keeps both under ``canonical_candidate`` and wraps each scope
    record; a normalized snapshot keeps them at the top level.  Both carry
    ``provider_program_key``, which is the only thing acceptance needs.
    """

    if "canonical_candidate" in observation:
        candidate = observation["canonical_candidate"]
        programs = candidate["programs"]
        rows = candidate["records"]
        inner = lambda row: row["record"]
    else:
        programs = observation["programs"]
        rows = observation["records"]
        inner = lambda row: row

    by_key = {}
    for program in programs:
        key = _expect_program_key(program["provider_program_key"])
        if key in by_key:
            raise ObservationAcceptError("observation repeats a program key")
        by_key[key] = program

    records = {key: [] for key in by_key}
    for row in rows:
        key = inner(row).get("provider_program_key")
        if not isinstance(key, str) or key not in records:
            # A scope record must belong to a program that exists, otherwise
            # acceptance cannot know what it would be accepting.
            raise ObservationAcceptError("scope record has no known program")
        records[key].append(row)
    return by_key, records


def build_accepted_view(
    *, source, source_key, programs, records, eligible, held, previous, promoted_from
):
    """Apply the acceptance policy and return the new view document.

    Eligible programs take their current version.  Held programs keep whatever
    version was accepted before, if any.  Everything else is absent.
    """

    carried = {}
    if previous is not None:
        carried = {
            entry["provider_program_key"]: entry
            for entry in previous["programs"]
        }

    entries = {}
    for key in eligible:
        entry = {
            "accepted_from": dict(promoted_from),
            "program": programs[key],
            "provider_program_key": key,
            "records": records[key],
        }
        earlier = carried.get(key)
        if earlier is not None and (
            earlier["program"] == entry["program"]
            and earlier["records"] == entry["records"]
        ):
            # Nothing about this program's accepted state moved, so neither
            # does its provenance: accepted_from names the run whose data
            # this is, not the last run that happened to see it again.
            # Without this an unchanged feed would mint a new generation and
            # a second full copy of the view on every single run.
            entry = earlier
        entries[key] = entry

    if previous is not None:
        for key in held:
            # A held program is never a removal. Its last accepted version
            # survives untouched, including where it was accepted from.
            if key in carried:
                entries[key] = carried[key]
    return {
        "accepted_view_schema_version": ACCEPTED_VIEW_SCHEMA_VERSION,
        "policy_version": ACCEPTANCE_POLICY_VERSION,
        "program_count": len(entries),
        "programs": [entries[key] for key in sorted(entries)],
        "source": {field: source[field] for field in SOURCE_FIELDS},
        "source_key": source_key,
    }


def validate_accepted_view(document):
    """Validate one view document without trusting anything about its origin."""

    if not isinstance(document, dict) or set(document) != ACCEPTED_VIEW_FIELDS:
        raise ObservationAcceptError("accepted view schema mismatch")
    if document["accepted_view_schema_version"] != ACCEPTED_VIEW_SCHEMA_VERSION:
        raise ObservationAcceptError("accepted view schema version mismatch")
    if document["policy_version"] != ACCEPTANCE_POLICY_VERSION:
        raise ObservationAcceptError("accepted view policy version mismatch")
    _expect_digest(document["source_key"], label="accepted view source key")
    source = document["source"]
    if not isinstance(source, dict) or set(source) != set(SOURCE_FIELDS):
        raise ObservationAcceptError("accepted view source schema mismatch")
    programs = document["programs"]
    if not isinstance(programs, list):
        raise ObservationAcceptError("accepted view programs is not a list")
    if document["program_count"] != len(programs):
        raise ObservationAcceptError("accepted view program count mismatch")
    keys = []
    for entry in programs:
        if not isinstance(entry, dict) or set(entry) != ACCEPTED_PROGRAM_FIELDS:
            raise ObservationAcceptError("accepted program schema mismatch")
        keys.append(_expect_program_key(entry["provider_program_key"]))
        if not isinstance(entry["program"], dict):
            raise ObservationAcceptError("accepted program body mismatch")
        if not isinstance(entry["records"], list):
            raise ObservationAcceptError("accepted program records mismatch")
        origin = entry["accepted_from"]
        if not isinstance(origin, dict) or set(origin) != ACCEPTED_FROM_FIELDS:
            raise ObservationAcceptError("accepted program origin mismatch")
        _expect_digest(origin["receipt_id"], label="accepted program receipt")
    if keys != sorted(set(keys)):
        raise ObservationAcceptError("accepted view programs are not ordered")
    return document


def accepted_root_id_for(document):
    identity = {
        field: document[field] for field in sorted(ACCEPTED_ROOT_IDENTITY_FIELDS)
    }
    return hashlib.sha256(_store._canonical_bytes(identity)).hexdigest()


def build_accepted_root(
    *,
    source_key,
    view_reference,
    receipt_id,
    run_id,
    generation,
    previous_accepted_root_id,
    accepted_program_count,
    held_program_count,
):
    document = {
        "accepted_program_count": accepted_program_count,
        "accepted_root_schema_version": ACCEPTED_ROOT_SCHEMA_VERSION,
        "generation": generation,
        "held_program_count": held_program_count,
        "policy_version": ACCEPTANCE_POLICY_VERSION,
        "previous_accepted_root_id": previous_accepted_root_id,
        "program_eligibility_schema_version": PROGRAM_ELIGIBILITY_SCHEMA_VERSION,
        "receipt_id": receipt_id,
        "run_id": run_id,
        "source_key": source_key,
        "view": dict(view_reference),
    }
    document["accepted_root_id"] = accepted_root_id_for(document)
    return document


def validate_accepted_root(document):
    """Validate one root document.  A malformed root is never ignored."""

    if not isinstance(document, dict) or set(document) != ACCEPTED_ROOT_FIELDS:
        raise ObservationAcceptError("accepted root schema mismatch")
    if document["accepted_root_schema_version"] != ACCEPTED_ROOT_SCHEMA_VERSION:
        raise ObservationAcceptError("accepted root schema version mismatch")
    if document["policy_version"] != ACCEPTANCE_POLICY_VERSION:
        raise ObservationAcceptError("accepted root policy version mismatch")
    if document["program_eligibility_schema_version"] != (
        PROGRAM_ELIGIBILITY_SCHEMA_VERSION
    ):
        raise ObservationAcceptError("accepted root eligibility version mismatch")
    _expect_digest(document["source_key"], label="accepted root source key")
    _expect_digest(document["receipt_id"], label="accepted root receipt")
    _expect_digest(document["accepted_root_id"], label="accepted root id")
    _store._validate_run_id(document["run_id"])

    generation = document["generation"]
    if (
        isinstance(generation, bool)
        or not isinstance(generation, int)
        or not 1 <= generation <= MAX_GENERATION
    ):
        raise ObservationAcceptError("accepted root generation is out of bounds")
    previous = document["previous_accepted_root_id"]
    if previous is not None:
        _expect_digest(previous, label="previous accepted root")
    if (generation == 1) != (previous is None):
        raise ObservationAcceptError("accepted root generation chain mismatch")

    for field in ("accepted_program_count", "held_program_count"):
        value = document[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ObservationAcceptError(f"accepted root {field} is invalid")

    view = document["view"]
    if not isinstance(view, dict) or set(view) != VIEW_REFERENCE_FIELDS:
        raise ObservationAcceptError("accepted root view reference mismatch")
    if view["object_kind"] != ACCEPTED_VIEW_KIND:
        raise ObservationAcceptError("accepted root view kind mismatch")
    _expect_digest(view["semantic_sha256"], label="accepted view digest")
    _expect_digest(
        view["object_payload_sha256"], label="accepted view payload digest"
    )
    if accepted_root_id_for(document) != document["accepted_root_id"]:
        raise ObservationAcceptError("accepted root identity does not match")
    return document


def _bounded_read(parent_fd, name, *, maximum, label):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode):
            raise ObservationAcceptError(f"{label} is not a regular file")
        if status.st_size > maximum:
            raise ObservationAcceptError(f"{label} exceeds its size bound")
        payload = os.read(fd, maximum + 1)
    finally:
        os.close(fd)
    if len(payload) > maximum:
        raise ObservationAcceptError(f"{label} exceeds its size bound")
    return payload


def read_accepted_roots(store):
    """Return every published root, validated, newest generation last."""

    documents = []
    with store._path_directory(
        (_store.STORE_NAMESPACE,), create=False
    ) as v1_fd:
        # Absent means "nothing accepted yet"; anything else about the
        # namespace is a real fault and must not read as empty.
        try:
            refs_fd = os.open(REFS_ENTRY, _store._DIR_FLAGS, dir_fd=v1_fd)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise ObservationAcceptError("accepted namespace is unsafe") from exc
        try:
            _store._validate_directory_stat(
                os.fstat(refs_fd), label="accepted namespace"
            )
            for filename in sorted(os.listdir(refs_fd)):
                if filename.startswith("."):
                    # The store's own temporary names, mid-publication.
                    continue
                match = ROOT_NAME_RE.fullmatch(filename)
                if match is None:
                    raise ObservationAcceptError(
                        "accepted root filename is unsupported"
                    )
                payload = _bounded_read(
                    refs_fd,
                    filename,
                    maximum=MAX_ACCEPTED_ROOT_BYTES,
                    label="accepted root",
                )
                try:
                    document = json.loads(payload.decode("utf-8"))
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise ObservationAcceptError(
                        "accepted root is not strict JSON"
                    ) from exc
                validate_accepted_root(document)
                if document["accepted_root_id"] != match.group(1):
                    raise ObservationAcceptError(
                        "accepted root identity does not match its path"
                    )
                if _store._canonical_bytes(document) != payload:
                    raise ObservationAcceptError("accepted root is not canonical")
                documents.append(document)
        except OSError as exc:
            raise ObservationAcceptError("accepted roots cannot be read") from exc
        finally:
            os.close(refs_fd)
    return sorted(documents, key=lambda item: (item["source_key"], item["generation"]))


def current_accepted_root(roots, source_key):
    """Return the highest generation root of one source, or None."""

    owned = [item for item in roots if item["source_key"] == source_key]
    if not owned:
        return None
    top = max(item["generation"] for item in owned)
    latest = [item for item in owned if item["generation"] == top]
    if len(latest) != 1:
        # Two roots claiming one generation is corruption, never a race to win.
        raise ObservationAcceptError("accepted generations are ambiguous")
    return latest[0]


def read_accepted_view(store, reference):
    """Load and validate the view object one root names."""

    semantic_sha = _expect_digest(
        reference["semantic_sha256"], label="accepted view digest"
    )
    try:
        with store._object_directory(
            reference["object_kind"], semantic_sha, create=False
        ) as parent_fd:
            payload = _bounded_read(
                parent_fd,
                f"{semantic_sha}.json",
                maximum=store._max_object_bytes,
                label="accepted view",
            )
    except FileNotFoundError as exc:
        raise ObservationAcceptError("accepted view object is missing") from exc
    except OSError as exc:
        raise ObservationAcceptError("accepted view object is unreadable") from exc
    if _store._sha256_bytes(payload) != reference["object_payload_sha256"]:
        raise ObservationAcceptError("accepted view payload digest mismatch")
    document = json.loads(payload.decode("utf-8"))
    validate_accepted_view(document)
    if _store._canonical_bytes(document) != payload:
        raise ObservationAcceptError("accepted view is not canonical")
    if hashlib.sha256(payload).hexdigest() != semantic_sha:
        raise ObservationAcceptError("accepted view digest mismatch")
    return document


def _publish_root(store, parent_fd, document, payload):
    filename = f"{document['accepted_root_id']}.json"
    try:
        os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ObservationAcceptError("accepted root cannot be inspected") from exc
    else:
        existing = _bounded_read(
            parent_fd, filename, maximum=MAX_ACCEPTED_ROOT_BYTES,
            label="accepted root",
        )
        if existing != payload:
            raise ObservationAcceptCollisionError("accepted root collision")
        return False

    temporary = store._temporary_name("accept")
    fd = None
    linked = False
    try:
        fd = os.open(
            temporary, _store._WRITE_FLAGS, _store.FILE_MODE, dir_fd=parent_fd
        )
        os.fchmod(fd, _store.FILE_MODE)
        store._write_all(fd, payload)
        os.fsync(fd)
        try:
            os.link(
                temporary,
                filename,
                src_dir_fd=parent_fd,
                dst_dir_fd=parent_fd,
                follow_symlinks=False,
            )
            linked = True
        except FileExistsError:
            pass
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temporary, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    if linked:
        os.fsync(parent_fd)
    published = _bounded_read(
        parent_fd, filename, maximum=MAX_ACCEPTED_ROOT_BYTES, label="accepted root"
    )
    if published != payload:
        raise ObservationAcceptCollisionError("accepted root collision")
    return linked


def _count_roots(parent_fd):
    try:
        names = os.listdir(parent_fd)
    except OSError as exc:
        raise ObservationAcceptError("accepted namespace cannot be listed") from exc
    return sum(1 for name in names if ROOT_NAME_RE.fullmatch(name))


def accept_receipt(root, *, source_identity, receipt_id, program_holds_root=None,
                   _store_factory=None):
    """Promote one eligible observation into a persistent accepted view."""

    factory = (
        _store_factory
        if _store_factory is not None
        else _store.FilesystemObservationStore
    )
    try:
        store = factory(root)
        # The shared GC lock covers the whole promotion, so a collector holding
        # it exclusively can never miss an accepted root being created. The
        # store's global order is preserved: gc -> capacity -> source.
        with store.gc_shared_lock(), store.capacity_lock():
            receipt, _artifact, observation = store.load_observation(
                source_identity, receipt_id
            )
            source_key = receipt["source_key"]
            # Read, never taken from the caller: a run whose bundle was not
            # durably written cannot advance an accepted root that depends on it.
            bundle = None
            if program_holds_root is not None:
                bundle = _holds.read_bundle(
                    program_holds_root, source_key, receipt["run_id"]
                )
            eligibility = program_eligibility_for(observation, bundle=bundle)
            if not isinstance(eligibility, dict):
                raise ObservationAcceptError(
                    "receipt carries no program eligibility"
                )
            if eligibility.get("program_eligibility_schema_version") != (
                PROGRAM_ELIGIBILITY_SCHEMA_VERSION
            ):
                raise ObservationAcceptError(
                    "receipt eligibility schema is not acceptable"
                )
            if eligibility.get("source_hold_required"):
                # The undecidable part holds the whole source: the previous
                # accepted state stays exactly as it is.
                return {
                    "accept_schema_version": ACK_SCHEMA_VERSION,
                    "accepted_program_count": None,
                    "accepted_root_id": None,
                    "generation": None,
                    "source_key": source_key,
                    "status": ACCEPT_STATUS_SOURCE_HELD,
                }

            held_keys = {
                _expect_program_key(entry["provider_program_key"])
                for entry in eligibility["held_programs"]
            }
            if len(held_keys) != len(eligibility["held_programs"]):
                raise ObservationAcceptError("eligibility repeats a program key")
            if eligibility["held_program_count"] != len(held_keys):
                raise ObservationAcceptError("eligibility held count mismatch")

            programs, records = _canonical_program_records(observation)
            if eligibility["total_program_count"] != len(programs):
                raise ObservationAcceptError(
                    "eligibility disagrees with the observation"
                )
            previous_root = current_accepted_root(read_accepted_roots(store), source_key)
            previous_view = (
                read_accepted_view(store, previous_root["view"])
                if previous_root is not None
                else None
            )
            previous_keys = (
                set()
                if previous_view is None
                else {entry["provider_program_key"] for entry in previous_view["programs"]}
            )
            if bundle is not None:
                # The run's own identity set must cover what the run observed,
                # or the bundle is describing a different run than this receipt.
                declared = set(bundle["current_program_keys"])
                if set(programs) - declared:
                    raise ObservationAcceptError(
                        "observation program is outside the declared run"
                    )
            # A programme may be held because this run saw it and could not read
            # it, or because it is already accepted and this run says nothing
            # about it.  A key that is neither is not a programme anybody proved
            # exists, and no amount of declaring makes it one.
            admissible = set(programs) | previous_keys
            if bundle is not None:
                admissible |= set(bundle["current_program_keys"])
            unknown = held_keys - admissible
            if unknown:
                raise ObservationAcceptError("held program is not in the source")
            eligible_keys = set(programs) - held_keys
            if len(eligible_keys) != eligibility["eligible_program_count"]:
                raise ObservationAcceptError("eligibility eligible count mismatch")

            if previous_view is not None and (
                previous_view["source_key"] != source_key
            ):
                raise ObservationAcceptError("accepted view source mismatch")

            view = build_accepted_view(
                source=receipt["source"],
                source_key=source_key,
                programs=programs,
                records=records,
                eligible=eligible_keys,
                held=held_keys,
                previous=previous_view,
                promoted_from={
                    "receipt_id": receipt["receipt_id"],
                    "run_id": receipt["run_id"],
                },
            )
            validate_accepted_view(view)
            payload = _store._canonical_bytes(view)
            if len(payload) > store._max_object_bytes:
                raise ObservationAcceptError(
                    "accepted view exceeds the semantic object bound"
                )
            semantic_sha = hashlib.sha256(payload).hexdigest()
            reference = {
                "object_kind": ACCEPTED_VIEW_KIND,
                "object_payload_sha256": semantic_sha,
                "semantic_sha256": semantic_sha,
            }

            generation = 1 if previous_root is None else previous_root["generation"] + 1
            document = build_accepted_root(
                source_key=source_key,
                view_reference=reference,
                receipt_id=receipt["receipt_id"],
                run_id=receipt["run_id"],
                generation=generation,
                previous_accepted_root_id=(
                    None if previous_root is None
                    else previous_root["accepted_root_id"]
                ),
                accepted_program_count=view["program_count"],
                held_program_count=len(held_keys),
            )
            validate_accepted_root(document)
            root_payload = _store._canonical_bytes(document)
            if len(root_payload) > MAX_ACCEPTED_ROOT_BYTES:
                raise ObservationAcceptError("accepted root exceeds its bound")

            # Accepting an unchanged state must not create a new generation.
            if previous_root is not None and (
                previous_root["view"]["semantic_sha256"] == semantic_sha
            ):
                return {
                    "accept_schema_version": ACK_SCHEMA_VERSION,
                    "accepted_program_count": previous_root[
                        "accepted_program_count"
                    ],
                    "accepted_root_id": previous_root["accepted_root_id"],
                    "generation": previous_root["generation"],
                    "source_key": source_key,
                    "status": ACCEPT_STATUS_UNCHANGED,
                }

            store.assert_capacity(len(payload) + len(root_payload))
            store._ensure_object(reference, payload)
            with store._path_directory(
                (_store.STORE_NAMESPACE, REFS_ENTRY), create=True
            ) as parent_fd:
                filename = f"{document['accepted_root_id']}.json"
                try:
                    os.stat(filename, dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    fresh = True
                except OSError as exc:
                    raise ObservationAcceptError(
                        "accepted root cannot be inspected"
                    ) from exc
                else:
                    fresh = False
                if fresh and _count_roots(parent_fd) >= MAX_ACCEPTED_ROOTS:
                    raise ObservationAcceptError(
                        "accepted namespace is at its bound"
                    )
                _publish_root(store, parent_fd, document, root_payload)
            reloaded = current_accepted_root(read_accepted_roots(store), source_key)
            if reloaded != document:
                raise ObservationAcceptError(
                    "published accepted root did not reload identically"
                )
            read_accepted_view(store, reference)
    except ObservationAcceptError:
        raise
    except _store.ObservationStoreCapacityError:
        raise
    except _store.ObservationStoreError as exc:
        raise ObservationAcceptError("acceptance target is not verifiable") from exc
    except OSError as exc:
        raise ObservationAcceptError("accepted state cannot be published") from exc
    return {
        "accept_schema_version": ACK_SCHEMA_VERSION,
        "accepted_program_count": document["accepted_program_count"],
        "accepted_root_id": document["accepted_root_id"],
        "generation": document["generation"],
        "source_key": source_key,
        "status": ACCEPT_STATUS_ACCEPTED,
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ObservationAcceptError("acceptance arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--store-root", required=True, type=Path)
    parser.add_argument("--partition", required=True)
    parser.add_argument("--provider", required=True)
    parser.add_argument("--source-id", required=True)
    parser.add_argument("--receipt-id", required=True)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        acknowledgement = accept_receipt(
            args.store_root,
            source_identity={
                "partition": args.partition,
                "provider": args.provider,
                "source_id": args.source_id,
            },
            receipt_id=args.receipt_id,
        )
    except ObservationAcceptCollisionError:
        print("OBSERVATION_ACCEPT: COLLISION", file=sys.stderr)
        return 3
    except (ObservationAcceptError, OSError):
        print("OBSERVATION_ACCEPT: FAILED", file=sys.stderr)
        return 3
    print(json.dumps(acknowledgement, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
