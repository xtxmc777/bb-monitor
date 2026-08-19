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

# The name recorded in place of an unreviewed mapping key.  Not a redaction
# marker: it is the whole name that is kept, because at these locations the
# key *is* provider data rather than schema.
DYNAMIC_KEY_NAME = "<dynamic>"

# The (container, key) pairs whose key name is a reviewed structural fact and
# may therefore be recorded literally.  Everything else collapses to
# `DYNAMIC_KEY_NAME`.
#
# Container membership alone is not enough, and that was a real defect: with a
# container-level allowlist a hostile key sitting *directly* in a reviewed
# container -- `data["alice@example.com"]` -- would be recorded verbatim, and
# so would every unreviewed sibling of a reviewed field.  Being in a reviewed
# neighbourhood says nothing about a key.  Only the pair does.
#
# Nor is this a rule about how a name looks.  A lexical test -- "an identifier
# or a small number is structure" -- is exactly what the observed document
# defeats: `data.scope[].rewardRangeData` is keyed "1".."5".
#
# Every name below is a string literal the *pinned* adapter (toolkit 26400ba)
# reads at that exact location.  The pin is the boundary on purpose: a later,
# uncommitted toolkit revision carries wider observed-field sets, and a
# contract may only lean on the code the running system is pinned to.
#
#   ""                 require_field(document, "data", (dict,))
#   "data"             require_field(data, "scope", (list,))
#   "data.scope[]"     require_field(group, "inScope"/"id"/"name"/"targets")
#   ".targets[]"       TARGET_FIELDS, "verified against a real brief"
#   the nested object  NESTED_IGNORED_FIELDS names "sortOrder"; the adapter's
#                      reviewed note names "id" as the field kept deliberately
#
# Everything else in the brief -- including group fields such as
# `rewardRangeData`, and every top-level field but `data` -- is unreviewed at
# the pin and is therefore not named here.  Promotion is a reviewed decision
# and one line; it is deliberately not something this module infers.
REVIEWED_STRUCTURAL_KEYS = {
    "": frozenset({"data"}),
    "data": frozenset({"scope"}),
    "data.scope[]": frozenset({"id", "inScope", "name", "targets"}),
    "data.scope[].targets[]": frozenset({
        "category",
        "description",
        "engagementBriefTargetGroupTarget",
        "id",
        "ipAddress",
        "name",
        "sortOrder",
        "uri",
    }),
    "data.scope[].targets[].engagementBriefTargetGroupTarget": frozenset(
        {"id", "sortOrder"}
    ),
}

# What the shape block's key names mean.  Declared positively inside the
# artifact so that an artifact written before this containment existed -- every
# Phase B artifact -- is distinguishable from one written after it by reading
# the artifact alone, rather than by noticing which fields are missing.
#
#   absent  ->  document-shape-v1: every object key recorded literally, at
#               every depth, and `same_request_observed` carries no
#               `transport_report_parsed` (so a null content type there is
#               ambiguous between "no header" and "no readable report").
#   this    ->  reviewed-key containment, and that ambiguity resolved.
DOCUMENT_SHAPE_CONTRACT = "bugcrowd-document-shape-v2"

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


def _recorded_keys(container, mapping):
    """The key names of one object, as this artifact is allowed to record them."""

    allowed = REVIEWED_STRUCTURAL_KEYS.get(container, frozenset())
    names = set()
    for key in mapping:
        text = str(key)
        names.add(_bounded_name(text) if text in allowed else DYNAMIC_KEY_NAME)
    return sorted(names)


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
            # Looked up per container, then decided per key.  Membership is
            # the whole test; nothing about how a key is *spelled* takes part,
            # and being a sibling of a reviewed field earns a key nothing.
            allowed = REVIEWED_STRUCTURAL_KEYS.get(path, frozenset())
            for key in keys:
                literal = key in allowed
                name = _bounded_name(key) if literal else DYNAMIC_KEY_NAME
                child_path = f"{path}.{name}" if path else name
                record = fields.setdefault(child_path, {
                    "classification": classify(child_path),
                    # In memory only, and never serialised: the artifact
                    # carries the count these produce, never the keys.
                    "dynamic_keys": set(),
                    "kinds": set(),
                    "name": name,
                    # A suppressed name is not matched either.  Reporting that
                    # a collapsed key matched the "personal_data" group would
                    # leak the one bit the collapse exists to withhold.
                    "name_matches": (_name_matches(child_path, key) if literal
                                     else []),
                    "occurrences": 0,
                    "path": child_path,
                })
                if not literal:
                    if len(record["dynamic_keys"]) < MAX_KEYS_PER_OBJECT:
                        record["dynamic_keys"].add(key)
                    else:
                        truncated["keys"] = True
                record["kinds"].add(structural_kind(value[key]))
                record["occurrences"] += 1
                walk(value[key], child_path, depth + 1)
        elif isinstance(value, list):
            child_path = f"{path}[]"
            record = fields.setdefault(child_path, {
                "classification": classify(child_path),
                "dynamic_keys": set(),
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
            # Zero everywhere a name was kept.  Non-zero is the bounded
            # structural residue of the names that were not: how many distinct
            # provider-controlled keys mapped through this location.
            "dynamic_key_count": len(record["dynamic_keys"]),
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
        # Containment applies here too. These two lists are the same key names
        # by another route, and a route that skipped the rule would be the
        # whole leak again with a different field name on it.
        "data_keys": (_recorded_keys("data", data) if isinstance(data, dict)
                      else []),
        "contract": DOCUMENT_SHAPE_CONTRACT,
        "data_present": "data" in document,
        # Self-describing on purpose: a reader must be able to tell which
        # levels kept literal key names without consulting this source file.
        "dynamic_key_containment": {
            "placeholder": DYNAMIC_KEY_NAME,
            "reviewed_keys": {
                container: sorted(names)
                for container, names in sorted(REVIEWED_STRUCTURAL_KEYS.items())
            },
            "rule": "literal_iff_container_and_key_are_both_reviewed",
        },
        "data_scope_present": isinstance(data, dict) and "scope" in data,
        "fields": ordered,
        "name_match_basis": {
            "groups": sorted(NAME_MATCH_GROUPS),
            "is_semantic_claim": False,
            "method": "name_match_only",
        },
        "top_level_keys": _recorded_keys("", document),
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

    THE BYTE BOUNDARY.  ``raw_response_sha256`` is ``SHA256(B)``, where:

        B = the exact bytes present in the current-brief ``body_path`` after
            the existing curl invocation has completed, and before validation
            or normalization has run.

    That is the whole definition, and it is deliberately about a file rather
    than about a protocol.  What B is *not*:

      * not the bytes on the wire -- curl has already undone chunked framing;
      * not ``Content-Length`` -- that is a claim, this is a measurement;
      * not a decompressed body.  The fetch sends no ``Accept-Encoding`` and
        passes no ``--compressed``, so no content coding is negotiated and
        none is claimed to have been reversed.  A test pins that argv.

    The same B is hashed three times by three independent pieces of code --
    here, in the collector's ``validate_body``, and in the toolkit normalizer
    whose digest lands in the Observation Store receipt as ``raw_sha256`` --
    and all three agree because the toolkit reads the same file with
    ``read_bytes()`` and a strict UTF-8 decode, which round-trips byte for
    byte.  One definition, three computations; the equality is what lets this
    artifact be joined to a receipt, and a test pins it.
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
    # Fail-closed: absent means "we cannot say it parsed", never "it did".
    report_parsed = transport.get("report_parsed") is True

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
            # Which question a null answers.  False means curl's own transfer
            # report did not parse, so every measured field below is absent
            # because we could not read it; true means the fields are what the
            # transport actually reported -- and a null `content_type` beside
            # a true here is the response genuinely carrying no such header.
            # Without this the two are indistinguishable, and a section
            # labelled MEASURED-SAME-REQUEST must not be ambiguous about
            # whether it measured anything.
            "transport_report_parsed": report_parsed,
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


def _published_payload(path):
    """The bytes already published at ``path``, or None if nothing is.

    Refuses anything that is not a regular file, so a symlink planted at the
    artifact path is an error rather than a redirection.
    """

    try:
        status = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ProvenanceError("provenance artifact path is not a regular file")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise ProvenanceError("existing artifact is unreadable") from exc


def _settle(path, payload):
    """What an already-occupied artifact path means.  Never overwrites."""

    existing = _published_payload(path)
    if existing == payload:
        # Nothing to do, deliberately. Rewriting identical bytes would still
        # move the file, and there is no reason to move evidence.
        return WRITE_IDEMPOTENT, path
    raise ProvenanceCollision(
        "a different artifact already exists for this source and run")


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

    Publication is ``os.link``, never ``os.replace``.  ``replace`` overwrites
    unconditionally, which makes "never overwrite" a property of the check
    that runs before it rather than of the operation itself -- and a check
    followed by an overwriting syscall is a race with a silent loser.
    ``link`` fails with ``EEXIST`` in the kernel, so no interleaving of any
    number of writers can replace a published artifact.  The pre-check that
    remains is only an optimisation: it lets the ordinary repeated run answer
    IDEMPOTENT without serialising a temporary file first.
    """

    path = artifact_path(provenance_root, source_key=source_key, run_id=run_id)
    _secure_directory(Path(provenance_root))
    _secure_directory(path.parent.parent)
    _secure_directory(path.parent)

    payload = json.dumps(document, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_ARTIFACT_BYTES:
        raise ProvenanceError("provenance artifact exceeds its bound")

    if _published_payload(path) is not None:
        return _settle(path, payload)

    # Random rather than only the pid: a stale temporary left by a killed
    # process whose pid was later reused would otherwise make every future
    # attempt fail on O_EXCL until something collected it.
    temporary = path.with_name(
        f".{path.name}.tmp.{os.getpid()}.{os.urandom(8).hex()}"
    )
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
            FILE_MODE,
        )
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                # Durable *before* it is reachable under its real name, so a
                # crash can leave an unnamed temporary but never a published
                # artifact with unwritten bytes.
                os.fsync(handle.fileno())
            os.chmod(temporary, FILE_MODE)
            try:
                os.link(temporary, path)
            except FileExistsError:
                # Someone published between the pre-check and here. Their
                # artifact stands; ours is discarded.
                return _settle(path, payload)
        finally:
            Path(temporary).unlink(missing_ok=True)
    except (ProvenanceError, ProvenanceCollision):
        raise
    except OSError as exc:
        # Includes a filesystem that cannot hard-link. There is deliberately
        # no fallback: an unconditional rename would restore exactly the
        # overwrite this function exists to make impossible, so the write
        # fails and the caller reports provenance FAILED.
        raise ProvenanceError("provenance artifact could not be published") from exc

    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return WRITE_CREATED, path
