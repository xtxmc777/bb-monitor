#!/usr/bin/env python3
"""Take one complete snapshot of the authenticated Bugcrowd catalog.

The catalog answers one question — which programs this account can see —
and it answers it completely or not at all. There is no partial snapshot:
a page that fails, a count that moves while we are reading, or a slug that
appears twice all produce CATALOG_INCOMPLETE, and the previous complete
snapshot stays authoritative.

That strictness exists for one reason. Downstream, a program missing from
the inventory looks exactly like a program that was removed upstream, and
acting on that difference would mean dropping a program's accepted state
because a page timed out. This module would rather return nothing than
return an inventory that is quietly short.

It also never speaks the inventory out loud. The account may eventually
see private and invite-only programs, so names, slugs and brief URLs go
to an operator-private artifact and nowhere else. What callers and logs
get is a bounded summary: counts, a timestamp, and a digest over the
sorted slug list that can be compared without revealing what is in it.

What this module does not do: choose which programs to refresh, fetch any
program's scope, write the Observation Store, or emit an event.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from urllib.parse import urlsplit


REPOSITORY_ROOT = Path(__file__).resolve().parent
SHADOW_MODULE_PATH = REPOSITORY_ROOT / "provider_shadow.py"
COLLECTOR_MODULE_PATH = REPOSITORY_ROOT / "provider_auth_scope_collect.py"

CATALOG_SCHEMA_VERSION = 1

# The only mutable part of the URL is the page number.
CATALOG_URL_TEMPLATE = (
    "https://bugcrowd.com/engagements.json"
    "?category=bug_bounty&page={page}&sort_by=promoted&sort_direction=desc"
)
CATEGORY = "bug_bounty"

# One page of catalog metadata. The observed page of 24 entries is ~22 KB.
MAX_PAGE_BYTES = 4 * 1024 * 1024
MAX_CURL_STDOUT_BYTES = 32
MAX_CURL_STDERR_BYTES = 64 * 1024

CONNECT_TIMEOUT_SECONDS = 10
TOTAL_TIMEOUT_SECONDS = 30

# Sanity bounds. Metadata outside these is not a big catalog, it is a
# response we do not understand, and pagination must not act on it.
MAX_TOTAL_COUNT = 100_000
MAX_LIMIT = 1_000
MAX_PAGES = 1_000

DIR_MODE = 0o700
FILE_MODE = 0o600

STATUS_COMPLETE = "COMPLETE"
STATUS_INCOMPLETE = "CATALOG_INCOMPLETE"

# Closed set of run-level reasons. A catalog failure is never SOURCE_FAILED:
# this is not a per-program source, and it never removes anything.
REASON_CODES = frozenset(
    {
        "auth_profile_unavailable",
        "auth_required",
        "catalog_internal_error",
        "forbidden",
        "http_non_2xx",
        "not_found",
        "page_invalid",
        "pagination_drift",
        "pagination_metadata_invalid",
        # The exact same upstream row arrived twice. Native slug uniqueness
        # cannot see this: a repeated non-native row keeps the arithmetic
        # intact while a different row silently goes missing.
        "raw_row_duplicated",
        "redirect_not_followed",
        "slug_contract_violated",
        "slug_count_mismatch",
        "slug_duplicated",
        # Two different provider spellings fold to one internal identity.
        # Choosing between them, or merging them, would silently give one
        # program another program's accepted state.
        "slug_identity_collision",
        "snapshot_write_failed",
        "transport_error",
        "transport_output_too_large",
        "transport_timeout",
    }
)

HTML_PREFIXES = ("<!doctype html", "<html", "<head", "<body")

ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
# Bugcrowd routes by a case-preserving slug and real entries carry uppercase.
# Both cases are accepted; anything that could reshape a URL — slash, percent,
# whitespace, query separators, non-ASCII — is not.
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")

BRIEF_URL_PREFIX = "https://bugcrowd.com/engagements/"

# Reviewed catalog metadata worth carrying into AUTH-1B. Everything else the
# upstream object holds is presentation, and mirroring it would only grow the
# private artifact and the surface that has to stay out of logs.
PRESERVED_FIELDS = (
    "accessStatus",
    "endsAt",
    "isPrivate",
    "name",
    "productEngagementType",
    "serviceLevel",
)

# A non-native row is inventory evidence and nothing else: it is never
# dereferenced, so it needs only enough to be recognisable later.
NON_NATIVE_FIELDS = ("accessStatus", "briefUrl", "isPrivate", "name")

CLASS_NATIVE = "native"
CLASS_NON_NATIVE = "non_native"


class CatalogError(ValueError):
    """A bounded, operator-safe catalog contract failure."""


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise CatalogError("catalog arguments are invalid")


def _load_repository_module(path, private_name):
    """Import a sibling repository module without following a symlink."""

    import importlib.util

    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise CatalogError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise CatalogError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise CatalogError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(private_name, None)
        raise
    return module


_shadow = _load_repository_module(
    SHADOW_MODULE_PATH, "provider_shadow_auth_catalog_private"
)
# The session path is reused rather than reimplemented. `auth_profile_path`
# and `cookie_jar_from_profile` are the collector's public, tested security
# primitives, and a second cookie-filtering implementation is the last thing
# this repository needs. The transport below is deliberately not shared: it
# speaks this module's run-level vocabulary, and importing the collector's
# private fetch would rebuild exactly the cross-module private coupling
# AUTH-1A removed.
_collector = _load_repository_module(
    COLLECTOR_MODULE_PATH, "provider_auth_scope_collect_catalog_private"
)


def _utc_now():
    """One RFC3339 UTC stamp, to milliseconds, with an explicit Z."""

    moment = datetime.now(timezone.utc)

    return (
        moment.strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{moment.microsecond // 1000:03d}Z"
    )


def _minimal_environment():
    """A fixed environment. Nothing is inherited except what is named."""

    return {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": "/nonexistent",
    }


def catalog_url_for(page):
    """The only URL this module will ever build.

    Scheme, host, path and every query parameter except the page number are
    literals in the template. The page number is the single substitution and
    is checked here, so nothing a response says can widen the request.
    """

    if isinstance(page, bool) or not isinstance(page, int):
        raise CatalogError("catalog page must be an integer")
    if page < 1 or page > MAX_PAGES:
        raise CatalogError("catalog page is outside its bound")

    return CATALOG_URL_TEMPLATE.format(page=page)


# Closed enums. A failure report says which *class* of thing was wrong and
# never which value, so a report stays safe to paste into a ticket even when
# the catalog holds private programmes.
SCHEME_CLASSES = ("https", "http", "other", "missing")
HOST_CLASSES = ("bugcrowd.com", "other", "missing")
PATH_CLASSES = ("engagements_single_slug", "other")
SLUG_VIOLATIONS = (
    "none",
    "empty",
    "invalid_leading_char",
    "invalid_ascii_char",
    "non_ascii",
    "percent_present",
    "too_long",
)

SLUG_MAX_LENGTH = 100
SLUG_BODY_RE = re.compile(r"^[A-Za-z0-9._-]*$")
SLUG_LEADING_RE = re.compile(r"^[A-Za-z0-9]")


def _slug_violation(segment):
    """Which single class of slug problem this segment has.

    The order is the contract, not a convenience: a percent sign is reported
    as such rather than as some downstream character complaint, and a
    non-ASCII slug is reported as non-ASCII rather than as a stray byte.
    """

    if not segment:
        return "empty"
    if "%" in segment:
        return "percent_present"
    if not segment.isascii():
        return "non_ascii"
    if len(segment) > SLUG_MAX_LENGTH:
        return "too_long"
    if not SLUG_LEADING_RE.match(segment):
        return "invalid_leading_char"
    if not SLUG_BODY_RE.match(segment):
        return "invalid_ascii_char"
    return "none"


def brief_url_diagnostic(value):
    """Structural classification of a briefUrl that failed the contract.

    Every field is drawn from a closed enum or is a boolean. No host, no
    slug, no URL and no character value appears here, so this can travel
    into logs and tickets that the inventory itself must never reach.
    """

    if not isinstance(value, str) or not value:
        return {
            "fragment_present": False,
            "host_class": "missing",
            "path_class": "other",
            "port_present": False,
            "query_present": False,
            "scheme_class": "missing",
            "slug_violation": "none",
            "userinfo_present": False,
        }

    parts = urlsplit(value)
    scheme = parts.scheme if parts.scheme in ("https", "http") else (
        "missing" if not parts.scheme else "other"
    )
    host = parts.hostname
    host_class = (
        "missing" if not host else
        ("bugcrowd.com" if host == "bugcrowd.com" else "other")
    )
    segments = [segment for segment in parts.path.split("/") if segment]
    single = len(segments) == 2 and segments[0] == "engagements"

    return {
        "fragment_present": bool(parts.fragment),
        "host_class": host_class,
        "path_class": "engagements_single_slug" if single else "other",
        "port_present": parts.port is not None,
        "query_present": bool(parts.query),
        "scheme_class": scheme,
        # Only a path of the exact expected shape has a slug to complain
        # about; anything else fails earlier and reports "none".
        "slug_violation": _slug_violation(segments[1]) if single else "none",
        "userinfo_present": parts.username is not None,
    }


def _engagement_path_slug(path):
    """The raw slug in a path of exactly `/engagements/<slug>`, or None.

    Exact, not lenient. Splitting on "/" and discarding empty segments would
    also accept `/engagements/foo/` and `/engagements//foo`, and a path this
    module is about to treat as a program's identity should be the one shape
    or nothing. Nothing is decoded: a percent sequence is a character the
    slug pattern does not allow, not something to resolve first.
    """

    segments = path.split("/")
    if len(segments) != 3 or segments[0] or segments[1] != "engagements":
        return None
    if not SLUG_RE.fullmatch(segments[2]):
        return None

    return segments[2]


def slug_from_brief_url(value):
    """The slug a briefUrl identifies, or None if it is not a native shape.

    A separately supplied slug field is never trusted, because the URL is
    what the provider actually resolves. Two forms are native and no others:
    the absolute `https://bugcrowd.com/engagements/<slug>`, and the
    origin-relative `/engagements/<slug>` the catalog started returning.

    The origin-relative form is safe here for one reason: this response came
    from the fixed bugcrowd.com catalog endpoint, so its origin is something
    this module already knew rather than something the payload asserted. A
    protocol-relative `//host/engagements/<slug>` is refused for the mirror
    of that reason — there the host is content, and content does not get to
    name a host. Nothing is joined, resolved or fetched either way; the URL
    is parsed for a slug and that is all.
    """

    if not isinstance(value, str) or not value:
        return None

    parts = urlsplit(value)
    if parts.query or parts.fragment:
        return None
    if parts.username is not None or parts.password is not None:
        return None

    if parts.scheme == "https":
        if parts.hostname != "bugcrowd.com" or parts.port is not None:
            return None
    elif parts.scheme or parts.netloc:
        # Any other scheme, or an empty scheme with a netloc — which is the
        # protocol-relative shape.
        return None

    return _engagement_path_slug(parts.path)


def _fetch_page(page, *, jar_path, body_path, spool):
    """One bounded GET of one catalog page.

    Returns (reason_code_or_None, http_code). The argv mirrors the
    collector's: HTTPS only, no redirects — a redirect here is an expired
    session, and following it would turn "we lost access" into "the catalog
    is now a login page" — one GET, a hard size bound and a hard timeout.
    """

    url = catalog_url_for(page)
    body_path.touch(mode=FILE_MODE, exist_ok=False)
    body_path.chmod(FILE_MODE)
    metadata_path = spool / f"curl-status-{page}.txt"
    stderr_path = spool / f"curl-stderr-{page}.txt"
    argv = [
        str(_shadow.resolve_curl_path()),
        "--disable",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        str(CONNECT_TIMEOUT_SECONDS),
        "--max-time",
        str(TOTAL_TIMEOUT_SECONDS),
        "--max-filesize",
        str(MAX_PAGE_BYTES),
        "--request",
        "GET",
        "--header",
        "Accept: application/json",
        "--cookie",
        str(jar_path),
        "--output",
        str(body_path),
        "--write-out",
        "%{http_code}",
        url,
    ]
    outcome = _shadow.run_bounded_process(
        argv=argv,
        stdout_path=metadata_path,
        stderr_path=stderr_path,
        timeout_seconds=TOTAL_TIMEOUT_SECONDS + 1,
        stdout_limit=MAX_CURL_STDOUT_BYTES,
        stderr_limit=MAX_CURL_STDERR_BYTES,
        environment=_minimal_environment(),
        cwd=spool,
    )
    body_path.chmod(FILE_MODE)
    byte_count = body_path.stat().st_size

    http_code = None
    try:
        metadata = metadata_path.read_text(encoding="ascii")
        if re.fullmatch(r"[0-9]{3}", metadata.strip()):
            http_code = int(metadata.strip())
    except (OSError, UnicodeError, ValueError):
        http_code = None

    if byte_count > MAX_PAGE_BYTES or outcome.returncode == 63:
        return "transport_output_too_large", http_code
    if outcome.stdout_too_large or outcome.stderr_too_large:
        return "transport_output_too_large", http_code
    if outcome.timed_out or outcome.returncode == 28:
        return "transport_timeout", http_code
    if outcome.spawn_failed or http_code is None:
        return "transport_error", http_code

    if http_code == 401:
        return "auth_required", http_code
    if http_code == 403:
        return "forbidden", http_code
    if http_code == 404:
        return "not_found", http_code
    if 300 <= http_code < 400:
        return "redirect_not_followed", http_code
    if http_code != 200:
        return "http_non_2xx", http_code

    return None, http_code


def read_page(body_path):
    """Returns (reason_code_or_None, document_or_None). Never raises."""

    try:
        payload = body_path.read_bytes()
    except OSError:
        return "page_invalid", None

    if not payload:
        return "page_invalid", None

    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return "page_invalid", None

    if text.lstrip().lower().startswith(HTML_PREFIXES):
        return "page_invalid", None

    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return "page_invalid", None

    if not isinstance(document, dict):
        return "page_invalid", None

    return None, document


def _bounded_int(value, *, maximum):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > maximum:
        return None
    return value


def page_metadata(document):
    """Returns (reason_code_or_None, {"limit": int, "total_count": int}).

    Only `limit` and `totalCount` are required, because only those two are
    present in the observed response. `totalPages` and `currentPage` exist on
    other Bugcrowd list endpoints but *not* on this one, so this contract does
    not pretend to check them — and §"page fullness" below is what stands in
    for the page-identity check they would have given us.
    """

    meta = document.get("paginationMeta")
    if not isinstance(meta, dict):
        return "pagination_metadata_invalid", None

    limit = _bounded_int(meta.get("limit"), maximum=MAX_LIMIT)
    total = _bounded_int(meta.get("totalCount"), maximum=MAX_TOTAL_COUNT)
    if not limit or total is None:
        return "pagination_metadata_invalid", None

    return None, {"limit": limit, "total_count": total}


def page_entries(document):
    """Returns (reason_code_or_None, list_of_entries)."""

    entries = document.get("engagements")
    if not isinstance(entries, list):
        return "page_invalid", None
    for entry in entries:
        if not isinstance(entry, dict):
            return "page_invalid", None
    return None, entries


def raw_row_fingerprint(entry):
    """A byte-exact identity for one upstream row, used only to spot repeats.

    Deterministic serialization of the row exactly as parsed — no field is
    dropped and nothing is normalised, because the question is whether the
    provider handed us the identical object twice, not whether two objects
    mean the same thing.

    Internal only. This never reaches the artifact, the summary or a log.
    """

    material = json.dumps(
        entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")

    return hashlib.sha256(material).hexdigest()


def classify_row(entry):
    """Sort one catalog row into native, non-native, or refusal.

    The origin decides first, and it decides everything. A row Bugcrowd
    hosts itself — named absolutely, or origin-relative against the catalog
    endpoint this response came from — is a program this pipeline can
    address, so it is held to the strict path-and-slug contract: a malformed
    native row is a contract failure, never a quiet demotion to "not our
    problem". A row naming some other host is a real thing the account can
    see and is kept as inventory evidence — but it is never given a native
    identity and its URL is never fetched.

    Only an *empty* netloc counts as this origin. A protocol-relative
    `//host/...` is refused rather than treated either way, because there
    the host is something the payload said.

    Returns (CLASS_NATIVE, record) | (CLASS_NON_NATIVE, record) | (None, None).
    """

    value = entry.get("briefUrl")
    if not isinstance(value, str) or not value:
        return None, None

    parts = urlsplit(value)
    # A URL carrying credentials is refused whatever its host: it has no
    # business in an artifact, let alone in a request.
    if parts.username is not None or parts.password is not None:
        return None, None

    origin_relative = not parts.scheme and not parts.netloc
    if not origin_relative and (parts.scheme != "https" or not parts.hostname):
        return None, None

    if not origin_relative and parts.hostname != "bugcrowd.com":
        record = {
            field: entry[field] for field in NON_NATIVE_FIELDS if field in entry
        }
        record["briefUrl"] = value
        flag = entry.get("isExternalListing")
        if isinstance(flag, bool):
            # Recorded because it is already there, never consulted: the
            # classification above is by host, and one rejected correlation
            # is enough.
            record["isExternalListing"] = flag
        return CLASS_NON_NATIVE, record

    slug = slug_from_brief_url(value)
    if slug is None:
        return None, None

    record = {"slug": slug, "briefUrl": value}
    for field in PRESERVED_FIELDS:
        if field in entry:
            record[field] = entry[field]
    return CLASS_NATIVE, record


def slug_digest(slugs):
    """A comparable fingerprint of an inventory that reveals none of it."""

    material = "\n".join(sorted(slugs)).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def expected_page_count(total_count, limit):
    if total_count == 0:
        return 0
    return (total_count + limit - 1) // limit


def summary(document):
    """The only thing that may be printed or logged.

    Counts, a timestamp and a digest. No names, no slugs, no brief URLs and
    no foreign hosts: the account may see private and invite-only programs,
    and an inventory that is safe to log today would not stay safe the day
    one of those appears.
    """

    return {
        "catalog_schema_version": CATALOG_SCHEMA_VERSION,
        "category": document["category"],
        "native_program_count": document["native_program_count"],
        "non_native_count": document["non_native_count"],
        "observed_at": document["observed_at"],
        "page_count": document["page_count"],
        "raw_total_count": document["raw_total_count"],
        "slug_digest": document["slug_digest"],
        "status": STATUS_COMPLETE,
        "unique_slug_count": document["unique_slug_count"],
    }


def _failure(reason_code, *, page=None, http_code=None, diagnostic=None):
    if reason_code not in REASON_CODES:
        raise CatalogError("catalog produced an unreviewed reason code")
    if diagnostic is not None:
        if reason_code != "slug_contract_violated":
            raise CatalogError("catalog diagnostic attached to the wrong reason")
        if diagnostic["scheme_class"] not in SCHEME_CLASSES:
            raise CatalogError("catalog diagnostic scheme class is unreviewed")
        if diagnostic["host_class"] not in HOST_CLASSES:
            raise CatalogError("catalog diagnostic host class is unreviewed")
        if diagnostic["path_class"] not in PATH_CLASSES:
            raise CatalogError("catalog diagnostic path class is unreviewed")
        if diagnostic["slug_violation"] not in SLUG_VIOLATIONS:
            raise CatalogError("catalog diagnostic slug violation is unreviewed")
    return {
        "catalog_schema_version": CATALOG_SCHEMA_VERSION,
        "http_code": http_code,
        "page": page,
        # An incomplete catalog is not a set of removals. This module never
        # emits one, and no caller may read absence here as deletion.
        "programs_removed": None,
        "reason_code": reason_code,
        "status": STATUS_INCOMPLETE,
        **({"brief_url_diagnostic": diagnostic} if diagnostic is not None else {}),
    }


def snapshot(
    *,
    account_alias,
    auth_root,
    observed_at=None,
    max_pages=MAX_PAGES,
    _spool_root=None,
):
    """Fetch every page of the catalog, or report why it is incomplete.

    Returns (failure_summary, None) or (summary, private_document). The
    private document is the only thing that carries slugs and names.
    """

    if not isinstance(account_alias, str) or not ALIAS_RE.fullmatch(account_alias):
        raise CatalogError("account alias is invalid")

    stamp = observed_at if observed_at is not None else _utc_now()
    programs = []
    non_native = []
    seen = set()
    seen_canonical = set()
    seen_rows = set()
    raw_rows = 0
    limit = None
    total_count = None
    pages_read = 0

    with tempfile.TemporaryDirectory(dir=_spool_root) as raw_spool:
        spool = Path(raw_spool)
        spool.chmod(DIR_MODE)
        jar_path = spool / "cookies.txt"

        try:
            _collector.cookie_jar_from_profile(
                _collector.auth_profile_path(
                    account_alias, auth_root=Path(auth_root)
                ),
                jar_path=jar_path,
            )
        except Exception:
            # Nothing about the profile's contents may reach the report.
            return _failure("auth_profile_unavailable"), None

        try:
            page = 1
            while True:
                if page > max_pages:
                    return _failure("pagination_drift", page=page), None

                body_path = spool / f"page-{page}.json"
                reason, http_code = _fetch_page(
                    page, jar_path=jar_path, body_path=body_path, spool=spool
                )
                if reason is not None:
                    return _failure(reason, page=page, http_code=http_code), None

                reason, document = read_page(body_path)
                if reason is not None:
                    return _failure(reason, page=page, http_code=http_code), None

                reason, meta = page_metadata(document)
                if reason is not None:
                    return _failure(reason, page=page, http_code=http_code), None

                if limit is None:
                    limit, total_count = meta["limit"], meta["total_count"]
                    # An empty catalog still costs one page: we have to read a
                    # page to learn it is empty, and that page must be empty.
                    expected_pages = max(1, expected_page_count(total_count, limit))
                    if expected_pages > max_pages:
                        return _failure("pagination_drift", page=page), None
                elif (limit, total_count) != (meta["limit"], meta["total_count"]):
                    # The inventory moved while we were reading it. Arithmetic
                    # can still come out even when a program was missed, so a
                    # moving count ends the snapshot rather than being averaged.
                    return _failure("pagination_drift", page=page), None

                reason, entries = page_entries(document)
                if reason is not None:
                    return _failure(reason, page=page, http_code=http_code), None

                # Page fullness stands in for the page-identity check that a
                # `currentPage` field would have given us: this endpoint does
                # not return one. Every page before the last must be exactly
                # full, and the last must hold the remainder, so a server that
                # ignored `page` cannot go unnoticed.
                last_page = page == expected_pages
                wanted = (
                    total_count - limit * (expected_pages - 1)
                    if last_page
                    else limit
                )
                if len(entries) != wanted:
                    return _failure("pagination_drift", page=page), None

                for entry in entries:
                    raw_rows += 1
                    # Checked before classification, so it covers native and
                    # non-native rows alike. Without it a page could repeat a
                    # non-native row while dropping another one and every
                    # other count would still add up.
                    fingerprint = raw_row_fingerprint(entry)
                    if fingerprint in seen_rows:
                        return _failure("raw_row_duplicated", page=page), None
                    seen_rows.add(fingerprint)

                    kind, record = classify_row(entry)
                    if kind is None:
                        return (
                            _failure(
                                "slug_contract_violated",
                                page=page,
                                diagnostic=brief_url_diagnostic(
                                    entry.get("briefUrl")
                                ),
                            ),
                            None,
                        )
                    if kind == CLASS_NON_NATIVE:
                        # Counted towards raw completeness, given no identity,
                        # and never fetched.
                        non_native.append(record)
                        continue
                    if record["slug"] in seen:
                        return _failure("slug_duplicated", page=page), None
                    canonical = record["slug"].lower()
                    if canonical in seen_canonical:
                        # Distinct raw spellings, one internal identity. This
                        # is fail-closed on purpose: picking either one would
                        # decide which program owns a lineage by page order.
                        return (
                            _failure("slug_identity_collision", page=page),
                            None,
                        )
                    seen.add(record["slug"])
                    seen_canonical.add(canonical)
                    programs.append(record)

                pages_read = page
                if page >= expected_pages:
                    break
                page += 1
        except CatalogError:
            raise
        except Exception:
            return _failure("catalog_internal_error"), None
        finally:
            jar_path.unlink(missing_ok=True)

    # Raw completeness is what proves no page was dropped, and it counts every
    # row the account can see. Native identity is checked separately: both slug
    # views must agree with the native population, so no two programs can share
    # a lineage and no native row can go missing inside the total.
    if raw_rows != total_count:
        return _failure("slug_count_mismatch"), None
    if len(programs) + len(non_native) != raw_rows:
        return _failure("slug_count_mismatch"), None
    if len(seen) != len(programs) or len(seen_canonical) != len(programs):
        return _failure("slug_count_mismatch"), None

    document = {
        "account_alias": account_alias,
        "catalog_schema_version": CATALOG_SCHEMA_VERSION,
        "category": CATEGORY,
        "limit": limit,
        "native_program_count": len(programs),
        "non_native_count": len(non_native),
        # Inventory evidence only. Nothing here is ever addressed, so these
        # rows carry no slug and no identity.
        "non_native_entries": sorted(
            non_native, key=lambda row: row["briefUrl"]
        ),
        "observed_at": stamp,
        "page_count": pages_read,
        "programs": sorted(programs, key=lambda row: row["slug"]),
        "raw_total_count": total_count,
        # Native, raw and case-preserving. A provider that respells Example as
        # example has changed its catalog, and the digest has to show it even
        # though the canonical identity is unchanged. Non-native URLs are not
        # part of it: they have no native identity to fingerprint.
        "slug_digest": slug_digest(seen),
        "unique_slug_count": len(seen),
    }
    return summary(document), document


def write_private_snapshot(document, path):
    """Replace the operator-private snapshot atomically, 0600.

    Called only for a complete snapshot. An incomplete one never reaches
    here, so the previous complete catalog stays authoritative by virtue of
    not being touched.
    """

    path = Path(path)
    parent = path.parent
    try:
        status = parent.lstat()
    except OSError as exc:
        raise CatalogError("snapshot directory is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise CatalogError("snapshot directory is not a directory")
    if status.st_uid != os.geteuid():
        raise CatalogError("snapshot directory is not owned by this user")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise CatalogError("snapshot directory is group or world accessible")
    if path.is_symlink():
        raise CatalogError("snapshot path is a symlink")

    payload = json.dumps(document, indent=2, sort_keys=True) + "\n"
    descriptor, temporary = tempfile.mkstemp(dir=parent, prefix=".catalog-")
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
        raise CatalogError("snapshot could not be written") from exc


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--account-alias", required=True)
    parser.add_argument("--auth-root", required=True, type=Path)
    parser.add_argument("--snapshot-out", default=None, type=Path)
    parser.add_argument("--observed-at", default=None)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        report, document = snapshot(
            account_alias=args.account_alias,
            auth_root=args.auth_root,
            observed_at=args.observed_at,
        )
        if document is not None and args.snapshot_out is not None:
            try:
                write_private_snapshot(document, args.snapshot_out)
            except CatalogError:
                report = _failure("snapshot_write_failed")
    except CatalogError as exc:
        sys.stderr.write(f"BLOCKED: {exc}\n")
        return 2

    # Only the bounded summary is ever printed.
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report["status"] == STATUS_COMPLETE else 1


if __name__ == "__main__":
    sys.exit(main())
