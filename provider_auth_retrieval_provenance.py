#!/usr/bin/env python3

"""Retrieval provenance for the Bugcrowd AUTH current-brief request.

What this exists to answer is narrow: when we accepted a scope observation,
*what did the transport actually hand us*, and *what shape was the document*
we handed to the normalizer.  Today the collector knows the HTTP status and
the body digest and nothing else, so a provider that starts answering with a
different content type, or that grows a container we have never reviewed, is
invisible until something downstream breaks.

Three kinds of statement live in one artifact and are deliberately kept
apart, because conflating them is how a monitoring system starts believing
its own assumptions:

``same_request_observed``
    Measured by curl during the one request the collector already makes.
    Nothing here is inferred from a file extension, from the ``Accept``
    header we sent, from having parsed the body successfully, or from what
    the last response happened to be.

``request_contract``
    What we chose before asking.  The URL, the method, the class of
    credential.  True by construction, not by observation, and labelled that
    way so nobody later reads ``http_method: GET`` as evidence the server
    agreed.

``locally_derived_document_shape``
    Computed here, from the bytes already fetched, with no second request
    and no second parse from the network.

The artifact stores **structure only**.  Not one value from the response body
is persisted -- not for reviewed fields, not for unknown ones.  That is a
stronger rule than "redact the sensitive parts", and it is stronger on
purpose: a rule that requires knowing which fields are sensitive fails
exactly when the provider adds a field we have not reviewed, which is the
case this artifact exists to detect.  Names, locations, types and counts are
enough to notice a shape change; a value is never needed for that.

Retention is **deferred, not solved**.  One immutable file per source per run
is the right shape for evidence and the wrong shape for a 24/7 monitor left to
itself: files and inodes would grow without bound.  This slice ships no
garbage collection and no retention policy, and that is exactly why capture is
off unless the cycle is explicitly asked for it -- see the
``--retrieval-provenance`` flag on ``provider_auth_cycle``.  Turning it on is a
bounded investigation, not a standing configuration, until retention exists.

Nothing here may imply acceptance.  A provenance record says a document was
retrieved and validated locally, and says so about retrieval alone -- whether
the Observation Store accepted anything is a different question with a
different answer, and ``acceptance_claim`` states the non-claim explicitly so
a later reader cannot mistake the file's existence for a receipt.
"""

import hashlib
import json
import os
import stat
from pathlib import Path


PROVENANCE_SCHEMA = "bugcrowd-retrieval-provenance-v1"
PLATFORM = "bugcrowd"

HTTP_METHOD = "GET"
AUTH_MECHANISM_CLASS = "cookie"

# The file's existence is never a receipt.  Spelled out rather than implied.
ACCEPTANCE_CLAIM_NONE = "NONE"

DIR_MODE = 0o700
FILE_MODE = 0o600

# Bounds.  A provider document we have never seen is exactly the input that
# should not be able to grow a state file without limit.
MAX_ARTIFACT_BYTES = 256 * 1024
MAX_FIELDS = 512
MAX_DEPTH = 6
MAX_KEYS_PER_OBJECT = 256
MAX_ARRAY_SAMPLES = 8
MAX_NAME_CHARS = 128
MAX_URL_CHARS = 2048
MAX_CONTENT_TYPE_CHARS = 256

CLASS_REVIEWED = "REVIEWED-CONTRACT-CANDIDATE"
CLASS_PRESENTATION = "PRESENTATION"
CLASS_PERSONAL_DATA = "PERSONAL-DATA"
CLASS_UNKNOWN = "UNKNOWN-NEEDS-REVIEW"

# The reviewed registries, kept small and explicit.  ``data.scope`` is the one
# container the normalizer has a reviewed contract for, and it is the only
# entry any registry has earned so far.
REVIEWED_CONTRACT_PATHS = ("data.scope",)
# Deliberately empty.  ``isLoggedIn`` looked like the obvious first entry --
# this repository already reads it -- but reading a field is not reviewing it,
# and it is read as *authentication evidence* by the auth probe rather than as
# part of the official-brief document contract.  A field carrying session
# meaning must not be filed under chrome, so it stays UNKNOWN-NEEDS-REVIEW
# until Program Intelligence says otherwise.  Its name, path and type are
# still recorded; only its value is not, like everything else here.
REVIEWED_PRESENTATION_PATHS = ()
# Deliberately empty.  No container has been reviewed as personal-data-bearing
# yet, and guessing from a suggestive name would be exactly the inference this
# artifact is supposed to avoid.  The class costs nothing to carry and will be
# populated by review, not by this module.  Nothing is lost by the emptiness:
# no class persists values, so an unclassified personal-data container is
# still recorded as a name and a type only.
REVIEWED_PERSONAL_DATA_PATHS = ()

# Purely lexical name matches, recorded so a later reviewer knows where to
# look.  A match is *not* a semantic claim, the artifact says so in the same
# breath, and a matched field keeps whatever classification the registries
# give it -- which for anything unreviewed is UNKNOWN-NEEDS-REVIEW.
NAME_MATCH_GROUPS = {
    "identity": ("id", "uuid", "slug", "handle", "code", "key", "reference"),
    "personal_data": ("user", "researcher", "email", "name", "profile",
                      "avatar", "address", "phone", "member", "owner"),
    "rules": ("rule", "policy", "terms", "guideline", "disclosure", "safe"),
    "status": ("status", "state", "active", "enabled", "visibility", "phase"),
    "versioning": ("version", "revision", "changelog", "published", "updated",
                   "created", "sequence"),
}

STRUCTURAL_KINDS = {
    dict: "object",
    list: "array",
    str: "string",
    bool: "boolean",
    int: "integer",
    float: "number",
    type(None): "null",
}


# What one write did.  Both are success; they differ in whether anything on
# disk moved.
WRITE_CREATED = "CREATED"
WRITE_IDEMPOTENT = "IDEMPOTENT"


class ProvenanceError(ValueError):
    """One closed failure type.  A provenance failure is never an observation
    failure -- the caller isolates it, this module only refuses clearly."""


class ProvenanceCollision(ProvenanceError):
    """A different artifact already exists at this key.

    Its own type rather than a message, because the caller must be able to
    tell "evidence disagrees with itself" apart from "the disk was full" --
    the first is a finding, the second is an operational problem, and folding
    them together would hide the finding.
    """


# ------------------------------------------------------------ document shape


def structural_kind(value):
    """The type, never the meaning.  ``bool`` is checked before ``int``."""

    if isinstance(value, bool):
        return "boolean"
    for python_type, name in STRUCTURAL_KINDS.items():
        if python_type is bool:
            continue
        if isinstance(value, python_type):
            return name
    return "unsupported"


def _bounded_name(name):
    text = str(name)
    return text[:MAX_NAME_CHARS] if len(text) > MAX_NAME_CHARS else text


def classify(path):
    """Which reviewed class a location belongs to.

    Prefix-matched so ``data.scope[].targets`` inherits the reviewed contract
    of ``data.scope`` rather than being reported as an unknown field inside a
    known one.
    """

    for prefix in REVIEWED_PERSONAL_DATA_PATHS:
        if path == prefix or path.startswith(prefix + ".") or path.startswith(prefix + "["):
            return CLASS_PERSONAL_DATA
    for prefix in REVIEWED_CONTRACT_PATHS:
        if path == prefix or path.startswith(prefix + ".") or path.startswith(prefix + "["):
            return CLASS_REVIEWED
    for prefix in REVIEWED_PRESENTATION_PATHS:
        if path == prefix or path.startswith(prefix + ".") or path.startswith(prefix + "["):
            return CLASS_PRESENTATION
    return CLASS_UNKNOWN


def _name_matches(path, name):
    """Lexical matches for one field name.  Evidence of where to look, not of
    what the field means."""

    lowered = name.lower()
    return sorted(
        group for group, needles in NAME_MATCH_GROUPS.items()
        if any(needle in lowered for needle in needles)
    )


def document_shape(document):
    """Every location in the document, as names, types and counts.

    Array elements collapse to one ``[]`` location with the set of kinds
    observed across a bounded sample, because a hundred scope targets are one
    shape repeated, not a hundred shapes.
    """

    if not isinstance(document, dict):
        raise ProvenanceError("brief document is not an object")

    fields = {}
    truncated = {"fields": False, "depth": False, "keys": False}

    def walk(value, path, depth):
        if len(fields) >= MAX_FIELDS:
            truncated["fields"] = True
            return
        if depth > MAX_DEPTH:
            truncated["depth"] = True
            return

        if isinstance(value, dict):
            keys = sorted(str(key) for key in value)
            if len(keys) > MAX_KEYS_PER_OBJECT:
                truncated["keys"] = True
                keys = keys[:MAX_KEYS_PER_OBJECT]
            for key in keys:
                child_path = f"{path}.{_bounded_name(key)}" if path else _bounded_name(key)
                record = fields.setdefault(child_path, {
                    "classification": classify(child_path),
                    "kinds": set(),
                    "name": _bounded_name(key),
                    "name_matches": _name_matches(child_path, str(key)),
                    "occurrences": 0,
                    "path": child_path,
                })
                record["kinds"].add(structural_kind(value[key]))
                record["occurrences"] += 1
                walk(value[key], child_path, depth + 1)
        elif isinstance(value, list):
            child_path = f"{path}[]"
            record = fields.setdefault(child_path, {
                "classification": classify(child_path),
                "kinds": set(),
                "name": "[]",
                "name_matches": [],
                "occurrences": 0,
                "path": child_path,
            })
            record["occurrences"] += len(value)
            for element in value[:MAX_ARRAY_SAMPLES]:
                record["kinds"].add(structural_kind(element))
                walk(element, child_path, depth + 1)

    walk(document, "", 0)

    ordered = []
    for path in sorted(fields):
        record = fields[path]
        ordered.append({
            "classification": record["classification"],
            "name": record["name"],
            "name_matches": record["name_matches"],
            "occurrences": record["occurrences"],
            "path": record["path"],
            "structural_kinds": sorted(record["kinds"]),
        })

    data = document.get("data")
    counts = {}
    for entry in ordered:
        counts[entry["classification"]] = counts.get(entry["classification"], 0) + 1

    return {
        "classification_counts": counts,
        "data_keys": sorted(str(key) for key in data) if isinstance(data, dict) else [],
        "data_present": "data" in document,
        "data_scope_present": isinstance(data, dict) and "scope" in data,
        "fields": ordered,
        "name_match_basis": {
            "groups": sorted(NAME_MATCH_GROUPS),
            "is_semantic_claim": False,
            "method": "name_match_only",
        },
        "top_level_keys": sorted(str(key) for key in document),
        "truncated": dict(truncated),
        "values_persisted": False,
    }


# ---------------------------------------------------------------- artifact


def _bounded_text(value, limit):
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        return None
    return value[:limit] if len(value) > limit else value


def build(*, source_key, run_id, raw_response_sha256, body_bytes, transport,
          source_url, current_record_id, account_alias, slug, fetched_at):
    """One provenance artifact from one already-completed request.

    ``body_bytes`` must be the exact bytes validation ran on: the digest is
    recomputed here and refused on mismatch, so a race that swapped the spool
    file under us produces no artifact rather than a plausible wrong one.
    """

    if not isinstance(body_bytes, (bytes, bytearray)):
        raise ProvenanceError("body bytes are missing")
    recomputed = hashlib.sha256(bytes(body_bytes)).hexdigest()
    if recomputed != raw_response_sha256:
        raise ProvenanceError("body digest does not match the validated body")
    if not isinstance(transport, dict):
        raise ProvenanceError("transport metadata is missing")

    try:
        document = json.loads(bytes(body_bytes).decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProvenanceError("brief document is not decodable JSON") from exc

    status = transport.get("http_status")
    redirects = transport.get("redirect_count")

    return {
        # Existence of this file says a document was retrieved and locally
        # validated.  It says nothing at all about the Observation Store.
        "acceptance_claim": ACCEPTANCE_CLAIM_NONE,
        "artifact_schema": PROVENANCE_SCHEMA,
        "binding": {
            "raw_response_sha256": raw_response_sha256,
            "run_id": run_id,
            "source_key": source_key,
        },
        "locally_derived_document_shape": document_shape(document),
        "platform": PLATFORM,
        "provenance_classes": {
            "locally_derived_document_shape": "DERIVED-LOCALLY",
            "request_contract": "TRUE-BY-CONSTRUCTION",
            "same_request_observed": "MEASURED-SAME-REQUEST",
        },
        "request_contract": {
            "account_alias": account_alias,
            "auth_mechanism_class": AUTH_MECHANISM_CLASS,
            "current_record_id": current_record_id,
            "http_method": HTTP_METHOD,
            "slug": slug,
            "source_key": source_key,
            "source_url": _bounded_text(source_url, MAX_URL_CHARS),
        },
        "same_request_observed": {
            "content_type": _bounded_text(
                transport.get("content_type"), MAX_CONTENT_TYPE_CHARS),
            "decoded_response_bytes": len(body_bytes),
            "fetched_at": fetched_at,
            "final_url": _bounded_text(
                transport.get("final_url"), MAX_URL_CHARS),
            "http_status": status if isinstance(status, int) else None,
            "raw_response_sha256": raw_response_sha256,
            "redirect_count": (redirects if isinstance(redirects, int)
                               and not isinstance(redirects, bool) else None),
        },
    }


# --------------------------------------------------------------- persistence


def source_key_component(source_key):
    """A deterministic directory name that is not a slug and not a URL.

    Hashed rather than sanitised: a sanitiser has to be right about every
    provider spelling forever, while a digest cannot contain a separator, a
    dot-dot, or a leading dash no matter what the provider names a programme.
    """

    if not isinstance(source_key, str) or not source_key:
        raise ProvenanceError("source key is invalid")
    return hashlib.sha256(source_key.encode("utf-8")).hexdigest()


def _secure_directory(path):
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise ProvenanceError("provenance directory is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def artifact_path(provenance_root, *, source_key, run_id):
    """``retrieval-provenance/v1/<sha256(source_key)>/<run_id>.json``."""

    if not isinstance(run_id, str) or not run_id:
        raise ProvenanceError("run id is invalid")
    if any(character in run_id for character in ("/", "\\", "\x00")) or run_id.startswith("."):
        raise ProvenanceError("run id is not a safe path component")
    return (Path(provenance_root) / "v1" / source_key_component(source_key)
            / f"{run_id}.json")


def write(provenance_root, document, *, source_key, run_id):
    """Atomic, bounded, private, and immutable once written.

    Returns ``(outcome, path)`` where outcome is ``WRITE_CREATED`` or
    ``WRITE_IDEMPOTENT``.  A differing artifact at the same key raises
    ``ProvenanceCollision`` and leaves the file on disk untouched.

    Immutability is not decoration here.  The key is (source_key, run_id) and
    the artifact carries ``raw_response_sha256``, so two different documents
    at one key means two different answers about one retrieval -- and evidence
    that quietly overwrites itself is not evidence.  Silent replacement would
    also make the failure mode invisible: the second, wrong record would look
    exactly as authoritative as the first, correct one.

    A byte-identical rewrite is the ordinary case for a retried run and is
    treated as success without touching the file at all, so a retry cannot
    change an inode, a timestamp, or the bytes a reader already trusted.
    """

    path = artifact_path(provenance_root, source_key=source_key, run_id=run_id)
    _secure_directory(Path(provenance_root))
    _secure_directory(path.parent.parent)
    _secure_directory(path.parent)

    payload = json.dumps(document, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_ARTIFACT_BYTES:
        raise ProvenanceError("provenance artifact exceeds its bound")

    try:
        status = path.lstat()
    except FileNotFoundError:
        status = None
    else:
        if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
            raise ProvenanceError("provenance artifact path is not a regular file")

    if status is not None:
        try:
            existing = path.read_bytes()
        except OSError as exc:
            raise ProvenanceError("existing artifact is unreadable") from exc
        if existing == payload:
            # Nothing to do, deliberately. Rewriting identical bytes would
            # still move the file, and there is no reason to move evidence.
            return WRITE_IDEMPOTENT, path
        raise ProvenanceCollision(
            "a different artifact already exists for this source and run")

    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        FILE_MODE,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, FILE_MODE)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise

    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return WRITE_CREATED, path
