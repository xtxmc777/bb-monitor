#!/usr/bin/env python3

"""What technical surfaces a captured public source mentions, and how that moved.

The input is the exact blob Technical Delta retained -- never the network.  That
is the entire reason K.1 exists: between a change being noticed and being read,
the source is free to move again, so refetching would extract from a document
nobody ever compared.  This module has no client, no url opener and no way to
acquire bytes; it is handed a blob and asked what is in it.

The corpus decided the extractors.  Four sources: three RSS/XML changelog feeds
and one HTML product-update page.  What both shapes actually carry, mechanically
and without interpretation, are absolute links -- and from a link, its host, its
path, and any version segment the path spells out.  Nothing here parses XML or
HTML structurally, and that is deliberate rather than lazy: the input is
untrusted third-party markup, an entity expander or a tag soup parser is a
liability on that path, and a bounded expression over decoded text finds the
same links in a feed and in a page without ever building a document.

This is an inventory, not a finding.  A surface is a string this document
mentions.  It is not an attack surface, not an exposure, not a vulnerability and
not evidence of one; those words need evidence a later phase would have to bring
of its own, and the vocabulary here is chosen so nothing downstream can quote it
as if it did.

Two failures are kept apart.  A source that could not be fetched never reaches
this module at all, because Technical Delta accepted no new snapshot -- the
previous surface state simply stands.  A document that could not be decoded is
different: it is here, it is retained, and it is refused without advancing the
baseline, so the same evidence can be tried again.
"""

import hashlib
import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit


SURFACE_STATE_SCHEMA_VERSION = 1
SURFACE_DELTA_SCHEMA_VERSION = 1

STATE_DIRECTORY = "source-surfaces"

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 512 * 1024
MAX_CONTENT_BYTES = 2 * 1024 * 1024

MAX_SURFACES = 2000
MAX_VALUE_CHARS = 300

# The two shapes the real corpus holds: RSS/XML feeds and one HTML page.
CONTENT_XML = "xml"
CONTENT_HTML = "html"
SUPPORTED_CONTENT_TYPES = {
    "application/atom+xml": CONTENT_XML,
    "application/rss+xml": CONTENT_XML,
    "application/xml": CONTENT_XML,
    "text/xml": CONTENT_XML,
    "text/html": CONTENT_HTML,
    "application/xhtml+xml": CONTENT_HTML,
}

# What a string is, mechanically.  No claim about what it means.
SURFACE_URL = "URL"
SURFACE_HOSTNAME = "HOSTNAME"
SURFACE_PATH = "PATH"
SURFACE_VERSION_REF = "VERSION_REF"
SURFACE_TYPES = (SURFACE_HOSTNAME, SURFACE_PATH, SURFACE_URL,
                 SURFACE_VERSION_REF)

# Additions and removals only.  A url that changed is a different url, and
# pairing two of them would be inventing a relationship the document never
# stated.
DELTA_ADDED = "SURFACE_ADDED"
DELTA_REMOVED = "SURFACE_REMOVED"
SURFACE_DELTA_TYPES = (DELTA_ADDED, DELTA_REMOVED)

SKIP_UNSUPPORTED_TYPE = "UNSUPPORTED_CONTENT_TYPE"
SKIP_NOT_UTF8 = "CONTENT_NOT_UTF8"
SKIP_CONTENT_MISSING = "CONTENT_EVIDENCE_MISSING"
SKIP_REASONS = (SKIP_CONTENT_MISSING, SKIP_NOT_UTF8, SKIP_UNSUPPORTED_TYPE)

STATE_FIELDS = (
    "content_sha256",
    "source_key",
    "surface_state_schema_version",
    "surfaces",
)

SURFACE_FIELDS = ("occurrences", "surface_type", "value")

DELTA_FIELDS = (
    "content_sha256",
    "delta_type",
    "occurrences",
    "previous_content_sha256",
    "source_key",
    "surface_delta_schema_version",
    "surface_type",
    "value",
)

# Absolute links only.  A relative reference means nothing without the document
# base, and guessing that base would be inventing an address.
URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~%:/?#\[\]@!$&'()*+,;=]+")
# A version segment as a path spells it: /v2/, /v1.3/.  Read from paths rather
# than prose, because prose says "version 2" about anything at all.
VERSION_RE = re.compile(r"^v\d+(?:\.\d+)*$", re.IGNORECASE)
TRAILING = ".,;:'\")]}>&"


class SurfaceExtractError(ValueError):
    """One closed failure type.  A document we cannot read is not empty."""


# ------------------------------------------------------------- extraction


def content_kind(content_type):
    """Which of the two shapes this is, or nothing."""

    if not isinstance(content_type, str) or not content_type:
        return None
    return SUPPORTED_CONTENT_TYPES.get(content_type.split(";")[0].strip().lower())


def _clean(url):
    value = url.strip()
    while value and value[-1] in TRAILING:
        value = value[:-1]
    return value


def extract_surfaces(body, content_type):
    """Every surface this document mentions, bounded and deduplicated.

    Structure is never parsed.  Both corpus shapes carry their links as text,
    so one expression finds them in a feed and in a page, and untrusted markup
    never becomes a document object.
    """

    kind = content_kind(content_type)
    if kind is None:
        raise SurfaceExtractError(SKIP_UNSUPPORTED_TYPE)
    if not isinstance(body, (bytes, bytearray)):
        raise SurfaceExtractError("content body is not bytes")
    if len(body) > MAX_CONTENT_BYTES:
        raise SurfaceExtractError("content exceeds its bound")
    try:
        text = bytes(body).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SurfaceExtractError(SKIP_NOT_UTF8) from exc

    counts = {}
    truncated = False
    for match in URL_RE.finditer(text):
        url = _clean(match.group(0))
        if not url or len(url) > MAX_VALUE_CHARS:
            continue
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host or "." not in host:
            continue
        for surface_type, value in _surfaces_of(url, parts, host):
            if value is None or not value or len(value) > MAX_VALUE_CHARS:
                continue
            key = (surface_type, value)
            if key not in counts and len(counts) >= MAX_SURFACES:
                truncated = True
                continue
            counts[key] = counts.get(key, 0) + 1

    surfaces = [{"occurrences": counts[key], "surface_type": key[0],
                 "value": key[1]}
                for key in sorted(counts)]
    for surface in surfaces:
        if set(surface) != set(SURFACE_FIELDS):
            raise SurfaceExtractError("surface schema mismatch")
    return surfaces, truncated


def _surfaces_of(url, parts, host):
    yield SURFACE_URL, url
    yield SURFACE_HOSTNAME, host
    path = parts.path or "/"
    yield SURFACE_PATH, path
    for segment in path.split("/"):
        if VERSION_RE.fullmatch(segment):
            yield SURFACE_VERSION_REF, segment.lower()


# ------------------------------------------------------------------ state


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise SurfaceExtractError("surface state root must be absolute")
    if path.is_symlink():
        raise SurfaceExtractError("surface state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise SurfaceExtractError("surface state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def state_path(root, source_key, *, create=False):
    if not isinstance(source_key, str) or len(source_key) != 64:
        raise SurfaceExtractError("source key is malformed")
    path = Path(root) / STATE_DIRECTORY
    if create:
        path = _secure_directory(path)
    return path / f"{source_key}.json"


def read_state(root, source_key):
    path = state_path(root, source_key)
    if path.is_symlink():
        raise SurfaceExtractError("surface state is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SurfaceExtractError("surface state is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise SurfaceExtractError("surface state exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise SurfaceExtractError("surface state is not strict JSON") from exc
    if not isinstance(document, dict) or set(document) != set(STATE_FIELDS):
        raise SurfaceExtractError("surface state schema mismatch")
    if document["surface_state_schema_version"] != SURFACE_STATE_SCHEMA_VERSION:
        raise SurfaceExtractError("surface state version mismatch")
    if document["source_key"] != source_key:
        raise SurfaceExtractError("surface state is of another source")
    if not isinstance(document["surfaces"], list):
        raise SurfaceExtractError("surface state is malformed")
    for surface in document["surfaces"]:
        if not isinstance(surface, dict) or set(surface) != set(SURFACE_FIELDS):
            raise SurfaceExtractError("surface state schema mismatch")
        if surface["surface_type"] not in SURFACE_TYPES:
            raise SurfaceExtractError("surface type is unreviewed")
    return document


def write_state(root, document):
    if set(document) != set(STATE_FIELDS):
        raise SurfaceExtractError("surface state schema mismatch")
    path = state_path(root, document["source_key"], create=True)
    payload = _canonical_bytes(document)
    if len(payload) > MAX_STATE_BYTES:
        raise SurfaceExtractError("surface state exceeds its bound")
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
    return document


# ------------------------------------------------------------------ deltas


def _index(surfaces):
    return {(row["surface_type"], row["value"]): row["occurrences"]
            for row in surfaces}


def surface_deltas(source_key, previous, current, content_sha256):
    """Additions and removals between two inventories of one source."""

    before = _index(previous["surfaces"]) if previous else {}
    after = _index(current)
    previous_content = previous["content_sha256"] if previous else None
    rows = []
    for key in sorted(set(before) | set(after)):
        if key in after and key not in before:
            kind, occurrences = DELTA_ADDED, after[key]
        elif key in before and key not in after:
            kind, occurrences = DELTA_REMOVED, before[key]
        else:
            # Present on both sides.  A different count is the same surface
            # mentioned more often, which is not a surface change.
            continue
        row = {
            "content_sha256": content_sha256,
            "delta_type": kind,
            "occurrences": occurrences,
            "previous_content_sha256": previous_content,
            "source_key": source_key,
            "surface_delta_schema_version": SURFACE_DELTA_SCHEMA_VERSION,
            "surface_type": key[0],
            "value": key[1],
        }
        if set(row) != set(DELTA_FIELDS):
            raise SurfaceExtractError("surface delta schema mismatch")
        rows.append(row)
    return rows


def extract(root, *, source_key, content_sha256, body, content_type):
    """One source, one accepted document.  Returns deltas and a verdict.

    Nothing is written here.  A first inventory is a baseline and announces
    nothing; a document already extracted is not extracted twice; a document
    that cannot be read leaves the baseline exactly where it was, so the
    retained evidence can be tried again.
    """

    previous = read_state(root, source_key)
    if previous is not None and previous["content_sha256"] == content_sha256:
        return {"deltas": [], "outcome": "ALREADY_EXTRACTED", "reason": None,
                "state": None, "truncated": False}
    if body is None:
        return {"deltas": [], "outcome": "SKIPPED",
                "reason": SKIP_CONTENT_MISSING, "state": None,
                "truncated": False}
    if hashlib.sha256(bytes(body)).hexdigest() != content_sha256:
        raise SurfaceExtractError("content does not match its address")
    try:
        surfaces, truncated = extract_surfaces(body, content_type)
    except SurfaceExtractError as exc:
        reason = str(exc)
        if reason not in SKIP_REASONS:
            raise
        return {"deltas": [], "outcome": "SKIPPED", "reason": reason,
                "state": None, "truncated": False}
    state = {
        "content_sha256": content_sha256,
        "source_key": source_key,
        "surface_state_schema_version": SURFACE_STATE_SCHEMA_VERSION,
        "surfaces": surfaces,
    }
    if previous is None:
        return {"deltas": [], "outcome": "BASELINE", "reason": None,
                "state": state, "truncated": truncated}
    return {"deltas": surface_deltas(source_key, previous, surfaces,
                                     content_sha256),
            "outcome": "EXTRACTED", "reason": None, "state": state,
            "truncated": truncated}


def reconcile(root, *, source_key, content_sha256, body, content_type,
              sink=None):
    """Extract, hand over, then remember -- in that order and no other."""

    result = extract(root, source_key=source_key,
                     content_sha256=content_sha256, body=body,
                     content_type=content_type)
    if sink is not None:
        for row in result["deltas"]:
            sink(row)
    if result["state"] is not None:
        write_state(root, result["state"])
    return result
