#!/usr/bin/env python3

"""Did an already-approved public source materially change since last time?

Source Intelligence already decided *which* sources are worth watching: eleven
manifests, each naming one enabled HTTPS page, all of them
``monitoring_allowed`` and ``public_sources_only``.  This module does not
rediscover anything and cannot -- it takes the manifest's sources exactly as
given, including their ids, and its only question is whether one of them moved.

Two separations carry the whole design.

*Observation is not interpretation.*  An observation is what the fetch
returned: a status, where it ended up, two hashes, a content type, a size, a
title.  An interpretation is the small, closed vocabulary of what those two
observations prove between them -- the status moved, the redirect moved, the
document moved, the title moved.  None of those words says "security
relevant", because bytes changing is not evidence of that and calling it so
would be inventing a finding.

*A failure is not an absence.*  A fetch that could not complete leaves the last
accepted snapshot exactly where it was and produces no delta, because a source
we could not reach has not told us anything.  A page that answers 404 is
different: that is the source speaking, and it is a status change.

Normalization is deliberately timid.  Line endings and trailing whitespace are
noise in every text format; anything beyond that would need evidence about a
specific source that we do not have, so the raw hash is kept beside the
normalized one and a document whose bytes moved while its normalized form did
not produces nothing at all.

The state is keyed by canonical URL rather than by manifest id on purpose: the
real corpus has eleven manifests naming only four distinct sources, so keying
on the id would fetch one page three times and remember it three ways.

Nothing here sends anything, and nothing here reads a clock -- an identical
observation has to be identical, and a timestamp would make sure it never was.
"""

import hashlib
import json
import os
import re
import stat
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit


SNAPSHOT_SCHEMA_VERSION = 1
DELTA_SCHEMA_VERSION = 1

STATE_DIRECTORY = "source-snapshots"

# The bytes that produced the hashes, kept because a later phase that refetched
# instead would be reading a different document: between noticing a change and
# reading it, the source is free to move again, and the thing it moved away
# from is exactly the thing worth reading.  Content-addressed, so one page
# named by three programmes -- the real corpus shape -- is stored once.
CONTENT_DIRECTORY = "source-content"

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
TIMEOUT_SECONDS = 20
USER_AGENT = "bb-monitor-source-delta/1"

MAX_URL_CHARS = 2000
MAX_TITLE_CHARS = 200
MAX_CONTENT_TYPE_CHARS = 120

# What this module is prepared to fetch.  The real corpus is entirely HTTPS
# pages and feeds; anything else is skipped by name rather than attempted.
SUPPORTED_SCHEMES = ("https",)
SUPPORTED_FETCH_MODES = ("feed", "page")

SKIP_DISABLED = "SOURCE_DISABLED"
SKIP_SCHEME = "UNSUPPORTED_SCHEME"
SKIP_FETCH_MODE = "UNSUPPORTED_FETCH_MODE"
SKIP_URL = "UNSUPPORTED_URL"
SKIP_REASONS = (SKIP_DISABLED, SKIP_FETCH_MODE, SKIP_SCHEME, SKIP_URL)

OUTCOME_OBSERVED = "OBSERVED"
OUTCOME_SKIPPED = "SKIPPED"
OUTCOME_FETCH_FAILED = "FETCH_FAILED"
OUTCOMES = (OUTCOME_FETCH_FAILED, OUTCOME_OBSERVED, OUTCOME_SKIPPED)

# What two observations prove between them.  Closed, and deliberately free of
# any word that would claim a security consequence.
CHANGE_STATUS = "STATUS_CHANGED"
CHANGE_REDIRECT = "REDIRECT_CHANGED"
CHANGE_CONTENT = "CONTENT_CHANGED"
CHANGE_TITLE = "TITLE_CHANGED"
CHANGE_CLASSES = (CHANGE_CONTENT, CHANGE_REDIRECT, CHANGE_STATUS, CHANGE_TITLE)

SNAPSHOT_FIELDS = (
    "byte_count",
    "canonical_url",
    "content_ref",
    "content_type",
    "final_url",
    "normalized_sha256",
    "raw_sha256",
    "snapshot_schema_version",
    "source_key",
    "status",
    "title",
)

DELTA_FIELDS = (
    "canonical_url",
    "change_classes",
    "current",
    "delta_schema_version",
    "fetch_mode",
    "platform",
    "previous",
    "program",
    "source_id",
    "source_key",
    "source_type",
)

MANIFEST_SOURCE_FIELDS = ("enabled", "fetch_mode", "hostname", "id", "type",
                          "url")

TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class SourceDeltaError(ValueError):
    """One closed failure type.  Nothing ambiguous becomes a change."""


# --------------------------------------------------------------- identity


def canonical_url(url):
    """One spelling per source, so an alias cannot become a second memory.

    Conservative on purpose: scheme and host are case-insensitive by the
    standard and a default port means the same thing as no port, so those are
    folded.  Path, query and case below the host are left exactly as written,
    because a server is free to care about all of them.
    """

    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS:
        raise SourceDeltaError("source url is unusable")
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise SourceDeltaError("source url scheme is unsupported")
    host = (parts.hostname or "").lower()
    if not host:
        raise SourceDeltaError("source url has no host")
    if parts.port is not None and parts.port != 443:
        host = f"{host}:{parts.port}"
    if parts.username or parts.password:
        raise SourceDeltaError("source url carries credentials")
    path = parts.path or "/"
    # The fragment never reaches the server, so it cannot be a difference.
    return urlunsplit((scheme, host, path, parts.query, ""))


def source_key(url):
    return hashlib.sha256(canonical_url(url).encode("utf-8")).hexdigest()


# --------------------------------------------------------------- manifests


def manifest_sources(manifest):
    """The sources this manifest already approved, and nothing else.

    Both permission flags are required to be exactly ``True``.  A manifest that
    does not say so is not a manifest this module may act on, and guessing
    would be acting on an approval nobody gave.
    """

    if not isinstance(manifest, dict):
        raise SourceDeltaError("manifest is not an object")
    if manifest.get("manifest_version") != 1:
        raise SourceDeltaError("manifest version is unsupported")
    if manifest.get("monitoring_allowed") is not True:
        raise SourceDeltaError("manifest does not allow monitoring")
    if manifest.get("public_sources_only") is not True:
        raise SourceDeltaError("manifest is not public-sources-only")
    program = manifest.get("program")
    platform = manifest.get("platform")
    if not isinstance(program, str) or not program:
        raise SourceDeltaError("manifest program is not text")
    sources = manifest.get("sources")
    if not isinstance(sources, list):
        raise SourceDeltaError("manifest sources are not a list")
    rows = []
    for source in sources:
        if not isinstance(source, dict):
            raise SourceDeltaError("manifest source is not an object")
        missing = set(MANIFEST_SOURCE_FIELDS) - set(source)
        if missing:
            raise SourceDeltaError("manifest source is missing fields")
        rows.append({"platform": platform, "program": program,
                     "source": source})
    return rows


def classify_source(source):
    """Supported, or skipped by name.  Never attempted and quietly dropped."""

    if source.get("enabled") is not True:
        return OUTCOME_SKIPPED, SKIP_DISABLED
    if source.get("fetch_mode") not in SUPPORTED_FETCH_MODES:
        return OUTCOME_SKIPPED, SKIP_FETCH_MODE
    url = source.get("url")
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS:
        return OUTCOME_SKIPPED, SKIP_URL
    scheme = urlsplit(url).scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        return OUTCOME_SKIPPED, SKIP_SCHEME
    try:
        canonical_url(url)
    except SourceDeltaError:
        return OUTCOME_SKIPPED, SKIP_URL
    return OUTCOME_OBSERVED, None


# ------------------------------------------------------------- observation


def _text(value, limit):
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def normalize_document(body):
    """Timid: line endings and trailing whitespace, and nothing else.

    Stripping anything content-aware -- nonces, dates, build ids -- needs
    evidence that the specific source emits it as noise.  We do not have that
    evidence, so the raw hash stays beside this one and a difference only the
    raw hash can see is reported as no difference at all.
    """

    if not isinstance(body, (bytes, bytearray)):
        raise SourceDeltaError("document body is not bytes")
    text = bytes(body)
    if text.startswith(b"\xef\xbb\xbf"):
        text = text[3:]
    text = text.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    lines = [line.rstrip() for line in text.split(b"\n")]
    while lines and not lines[-1]:
        lines.pop()
    return b"\n".join(lines)


def _title(body, content_type):
    if not content_type or "html" not in content_type.lower():
        return None
    match = TITLE_RE.search(bytes(body)[:MAX_RESPONSE_BYTES])
    if match is None:
        return None
    raw = match.group(1).decode("utf-8", "replace")
    collapsed = " ".join(raw.split())
    return _text(collapsed, MAX_TITLE_CHARS)


def default_fetcher(url, *, timeout=TIMEOUT_SECONDS):
    """One bounded HTTPS GET of an already-approved public source.

    No credential, no cookie, no body, no arbitrary method.  Redirects are
    followed by the opener and the address we ended at is reported, because
    where a source moved to is part of what changed.
    """

    if urlsplit(url).scheme.lower() not in SUPPORTED_SCHEMES:
        raise SourceDeltaError("fetch scheme is unsupported")
    request = urllib.request.Request(
        url, method="GET",
        headers={"Accept": "*/*", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return (response.status, response.geturl(),
                response.headers.get("Content-Type"),
                response.read(MAX_RESPONSE_BYTES))


def build_snapshot(url, *, status, final_url, content_type, body):
    """One observation.  Facts only: no verdict, no clock, no interpretation."""

    if not isinstance(status, int) or isinstance(status, bool):
        raise SourceDeltaError("status is not an integer")
    raw = bytes(body)
    document = {
        "byte_count": len(raw),
        "canonical_url": canonical_url(url),
        # Where the exact bytes live.  The address is the raw hash, so the
        # reference cannot drift from what it points at.
        "content_ref": f"{CONTENT_DIRECTORY}/{hashlib.sha256(raw).hexdigest()}.blob",
        "content_type": _text(content_type, MAX_CONTENT_TYPE_CHARS),
        "final_url": _text(final_url, MAX_URL_CHARS) or canonical_url(url),
        "normalized_sha256": hashlib.sha256(
            normalize_document(raw)).hexdigest(),
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "snapshot_schema_version": SNAPSHOT_SCHEMA_VERSION,
        "source_key": source_key(url),
        "status": status,
        "title": _title(raw, _text(content_type, MAX_CONTENT_TYPE_CHARS)),
    }
    if set(document) != set(SNAPSHOT_FIELDS):
        raise SourceDeltaError("snapshot schema mismatch")
    return document


# ------------------------------------------------------------------ state


def _canonical_bytes(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise SourceDeltaError("snapshot state root must be absolute")
    if path.is_symlink():
        raise SourceDeltaError("snapshot state path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise SourceDeltaError("snapshot state path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def content_path(root, raw_sha256, *, create=False):
    if not isinstance(raw_sha256, str) or len(raw_sha256) != 64:
        raise SourceDeltaError("content address is malformed")
    if any(character not in "0123456789abcdef" for character in raw_sha256):
        raise SourceDeltaError("content address is malformed")
    path = Path(root) / CONTENT_DIRECTORY
    if create:
        path = _secure_directory(path)
    return path / f"{raw_sha256}.blob"


def write_content(root, body):
    """Store the exact bytes once, addressed by their own hash.

    No-clobber by construction: identical content is the same file, and the
    link that publishes it fails in the kernel rather than overwriting an
    existing blob.  A blob without a snapshot is harmless -- it is evidence
    nobody has referenced yet -- so this runs before the snapshot that points
    at it, never after.
    """

    raw = bytes(body)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise SourceDeltaError("content exceeds its bound")
    digest = hashlib.sha256(raw).hexdigest()
    path = content_path(root, digest, create=True)
    if path.exists():
        return digest
    temporary = path.with_name(f".{digest}.tmp.{os.getpid()}")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            # Another writer got there first with the same bytes.
            pass
    finally:
        Path(temporary).unlink(missing_ok=True)
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return digest


def read_content(root, raw_sha256):
    """The exact bytes, or nothing.  A blob that does not hash to its own
    address is not evidence and is refused rather than returned."""

    path = content_path(root, raw_sha256)
    if path.is_symlink():
        raise SourceDeltaError("content blob is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SourceDeltaError("content blob is unreadable") from exc
    if len(payload) > MAX_RESPONSE_BYTES:
        raise SourceDeltaError("content blob exceeds its bound")
    if hashlib.sha256(payload).hexdigest() != raw_sha256:
        raise SourceDeltaError("content blob does not match its address")
    return payload


def snapshot_path(root, key, *, create=False):
    if not isinstance(key, str) or len(key) != 64:
        raise SourceDeltaError("source key is malformed")
    path = Path(root) / STATE_DIRECTORY
    if create:
        path = _secure_directory(path)
    return path / f"{key}.json"


def read_snapshot(root, key):
    path = snapshot_path(root, key)
    if path.is_symlink():
        raise SourceDeltaError("snapshot is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SourceDeltaError("snapshot is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise SourceDeltaError("snapshot exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise SourceDeltaError("snapshot is not strict JSON") from exc
    if not isinstance(document, dict) or set(document) != set(SNAPSHOT_FIELDS):
        raise SourceDeltaError("snapshot schema mismatch")
    if document["snapshot_schema_version"] != SNAPSHOT_SCHEMA_VERSION:
        raise SourceDeltaError("snapshot version mismatch")
    if document["source_key"] != key:
        raise SourceDeltaError("snapshot is of another source")
    if document["source_key"] != source_key(document["canonical_url"]):
        raise SourceDeltaError("snapshot identity is not derivable")
    if document["content_ref"] != (
            f"{CONTENT_DIRECTORY}/{document['raw_sha256']}.blob"):
        raise SourceDeltaError("snapshot content reference is not derivable")
    return document


def write_snapshot(root, document):
    if set(document) != set(SNAPSHOT_FIELDS):
        raise SourceDeltaError("snapshot schema mismatch")
    path = snapshot_path(root, document["source_key"], create=True)
    payload = _canonical_bytes(document)
    if len(payload) > MAX_STATE_BYTES:
        raise SourceDeltaError("snapshot exceeds its bound")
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


# ----------------------------------------------------------- interpretation


def change_classes(previous, current):
    """What two observations prove between them.  Sorted, closed, and small."""

    if previous is None:
        return []
    classes = set()
    if previous["status"] != current["status"]:
        classes.add(CHANGE_STATUS)
    if previous["final_url"] != current["final_url"]:
        classes.add(CHANGE_REDIRECT)
    if previous["normalized_sha256"] != current["normalized_sha256"]:
        classes.add(CHANGE_CONTENT)
    if previous["title"] != current["title"]:
        classes.add(CHANGE_TITLE)
    return sorted(classes)


def build_delta(row, previous, current, classes):
    delta = {
        "canonical_url": current["canonical_url"],
        "change_classes": classes,
        "current": current,
        "delta_schema_version": DELTA_SCHEMA_VERSION,
        "fetch_mode": row["source"]["fetch_mode"],
        "platform": row["platform"],
        "previous": previous,
        "program": row["program"],
        # Provenance exactly as the manifest supplied it.
        "source_id": row["source"]["id"],
        "source_key": current["source_key"],
        "source_type": row["source"]["type"],
    }
    if set(delta) != set(DELTA_FIELDS):
        raise SourceDeltaError("delta schema mismatch")
    return delta


# ------------------------------------------------------------------- cycle


def evaluate(root, manifests, *, fetcher=None, timeout=TIMEOUT_SECONDS):
    """One pass over already-approved sources.  Fetch once, compare once.

    Every manifest row is answered, but one canonical URL is fetched exactly
    once however many programmes name it -- and every programme that names it
    gets its own delta, because "this programme's source moved" is the unit a
    reader acts on.

    Snapshots are written only after the deltas that depend on them have been
    built, so a crash costs a repeated comparison rather than a change nobody
    was told about.
    """

    call = fetcher if fetcher is not None else default_fetcher
    rows = []
    for manifest in manifests:
        rows.extend(manifest_sources(manifest))

    observed = {}
    failures = {}
    skipped = {}
    summary = {name: 0 for name in OUTCOMES}
    summary.update({"baselines": 0, "deltas": 0, "presentation_only": 0,
                    "sources_fetched": 0, "rows": len(rows)})
    reasons = {}

    for row in rows:
        source = row["source"]
        outcome, reason = classify_source(source)
        if outcome == OUTCOME_SKIPPED:
            summary[OUTCOME_SKIPPED] += 1
            reasons[reason] = reasons.get(reason, 0) + 1
            skipped[id(row)] = reason
            continue
        key = source_key(source["url"])
        if key in observed or key in failures:
            # Already answered this cycle: one page, one request.
            continue
        try:
            status, final_url, content_type, body = call(source["url"],
                                                         timeout=timeout)
            snapshot = build_snapshot(
                source["url"], status=status, final_url=final_url,
                content_type=content_type, body=body)
            # Evidence first: the bytes are retained before anything references
            # them, so a snapshot can never point at a blob that is not there.
            write_content(root, body)
            observed[key] = snapshot
            summary["sources_fetched"] += 1
        except SourceDeltaError:
            raise
        except Exception as exc:
            # A source we could not reach has told us nothing.  The last
            # accepted snapshot stays exactly where it is.
            failures[key] = type(exc).__name__

    deltas = []
    for row in rows:
        source = row["source"]
        if id(row) in skipped:
            continue
        key = source_key(source["url"])
        if key in failures:
            summary[OUTCOME_FETCH_FAILED] += 1
            continue
        current = observed[key]
        previous = read_snapshot(root, key)
        summary[OUTCOME_OBSERVED] += 1
        if previous is None:
            summary["baselines"] += 1
            continue
        classes = change_classes(previous, current)
        if not classes:
            if previous["raw_sha256"] != current["raw_sha256"]:
                summary["presentation_only"] += 1
            continue
        deltas.append(build_delta(row, previous, current, classes))
        summary["deltas"] += 1

    summary["skipped_by_reason"] = {name: reasons[name]
                                    for name in sorted(reasons)}
    summary["fetch_failures"] = len(failures)
    ordered = sorted(deltas, key=lambda item: (item["program"],
                                               item["source_key"]))
    # The observations travel back with the deltas so the caller can remember
    # them without asking the network the same question twice.
    return ordered, [observed[key] for key in sorted(observed)], summary


def commit(root, observations):
    """Remember what was observed.  Idempotent; rewrites nothing unchanged."""

    written = 0
    for snapshot in observations:
        previous = read_snapshot(root, snapshot["source_key"])
        if previous == snapshot:
            continue
        write_snapshot(root, snapshot)
        written += 1
    return written


def reconcile(root, manifests, *, fetcher=None, timeout=TIMEOUT_SECONDS,
              sink=None):
    """Observe, hand over, then remember -- in that order and no other.

    Remembering first would leave the stored snapshot already agreeing with the
    world, so a change the sink never received could not be recomputed.  One
    pass, one request per canonical source.
    """

    deltas, observations, summary = evaluate(root, manifests, fetcher=fetcher,
                                             timeout=timeout)
    if sink is not None:
        for delta in deltas:
            sink(delta)
    summary["snapshots_written"] = commit(root, observations)
    return deltas, summary
