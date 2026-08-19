#!/usr/bin/env python3
"""Collect authenticated Bugcrowd engagement briefs for watched programs.

One watched program is one Observation Store lineage. That is the whole
design: a program whose brief fails to fetch, whose UUID has rotated, or
which the operator quietly drops from the watch config, cannot move any
other program's accepted state, because it never shared one.

What this module refuses to do is as important as what it does.

It never decides that a source is HELD. Acceptance decides that, from a
receipt. A failure here produces *no receipt at all*, and the report says
exactly that: the source failed, nothing was written, the accepted state
of that program is untouched. Calling it SOURCE_HELD would be reporting
a decision that was never made.

It never treats an unexpected response as data. A redirect to a login
page, a 401, a 403, a 404 and an HTML body are all the same thing here:
this program produced no observation this run. An expired session must
never be able to empty a program's scope.

It never logs session material. The profile is read, converted into a
private cookie jar inside a 0700 spool, and the jar is unlinked before
the process exits. No cookie name, value, header or storage-state
content reaches stdout, stderr or the returned report.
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


REPOSITORY_ROOT = Path(__file__).resolve().parent
SHADOW_MODULE_PATH = REPOSITORY_ROOT / "provider_shadow.py"
STORE_HELPER_PATH = REPOSITORY_ROOT / "provider_shadow_store_observation.py"
PROVENANCE_MODULE_PATH = REPOSITORY_ROOT / "provider_auth_retrieval_provenance.py"

NORMALIZER_RELATIVE = Path("program-intelligence/bin/bb-provider-normalize-auth-scope")

COLLECT_SCHEMA_VERSION = 1
WATCH_SCHEMA_VERSION = 1

PROVIDER = "bugcrowd"
PARTITION = "bugcrowd-auth-scope"
SCHEMA_VARIANT = "bugcrowd-engagement-brief-v1"
OBJECT_KIND = "normalized_source_snapshot_v1"

BUGCROWD_HOST = "bugcrowd.com"
BRIEF_URL_TEMPLATE = (
    "https://bugcrowd.com/engagements/{slug}/changelog/{uuid}.json"
)
# The route the logged-in frontend itself uses to list a program's brief
# revisions. The query is fixed here, exactly as observed, and is never
# assembled from configuration: the only value a watch entry contributes to
# any URL this module builds is its validated slug.
CHANGELOG_LIST_URL_TEMPLATE = (
    "https://bugcrowd.com/engagements/{slug}/changelog.json"
    "?page=1&starts_at=&ends_at=&publishers=&publisher_types=&tags="
)

PYTHON = Path("/usr/bin/python3")

# A brief is a small document. A response far past this is not a brief.
MAX_BODY_BYTES = 8 * 1024 * 1024
# One page of revision metadata. The observed page of 24 records is ~6 KB.
MAX_CHANGELOG_LIST_BYTES = 2 * 1024 * 1024
MAX_NORMALIZER_STDOUT_BYTES = 32 * 1024 * 1024
MAX_NORMALIZER_STDERR_BYTES = 64 * 1024
MAX_HELPER_STDOUT_BYTES = 64 * 1024
# curl's transfer report, not the response.  Three bytes, as it has always
# been: when nobody asked for retrieval provenance the monitored fetch must be
# the monitored fetch, down to the bound its output is measured against.
MAX_CURL_STDOUT_BYTES = 32
MAX_CURL_STDERR_BYTES = 64 * 1024

# The larger bound belongs to the larger report, and only to it.  The effective
# URL alone is longer than 32 bytes, so asking the extra questions requires
# raising the bound -- but raising it for every fetch would mean the default
# path stopped being the baseline path, which is the whole point of the
# provenance gate being off by default.
MAX_CURL_PROVENANCE_STDOUT_BYTES = 8 * 1024

CURL_WRITE_OUT_BASELINE = "%{http_code}"

# One line per field, fixed order, newline-separated.  A header value cannot
# contain a bare newline -- CRLF is what ends a header -- so the framing cannot
# be forged from the response side, and a report that does not parse is treated
# as no report rather than as a wrong one.
CURL_WRITE_OUT_PROVENANCE = (
    "%{http_code}\\n%{content_type}\\n%{num_redirects}\\n%{url_effective}\\n"
)
CURL_WRITE_OUT_FIELDS = 4
MAX_CONFIG_BYTES = 256 * 1024
MAX_PROFILE_BYTES = 4 * 1024 * 1024
MAX_WATCH_ENTRIES = 64

CONNECT_TIMEOUT_SECONDS = 10
TOTAL_TIMEOUT_SECONDS = 30
NORMALIZER_TIMEOUT_SECONDS = 120
HELPER_TIMEOUT_SECONDS = 120

DIR_MODE = 0o700
FILE_MODE = 0o600

STATUS_OBSERVED = "OBSERVED"
STATUS_SOURCE_FAILED = "SOURCE_FAILED"

RECEIPT_NONE = "NONE"

# Bounded local telemetry for the shadow artifact. It is a separate axis from
# `status` on purpose: provenance is additive, so it must be able to fail
# loudly here without any of its values being reachable from the reason code
# that decides whether an observation happened.
PROVENANCE_NOT_REQUESTED = "NOT_REQUESTED"
PROVENANCE_WRITTEN = "WRITTEN"
# A retried run re-deriving byte-identical evidence. Success, and nothing on
# disk moved.
PROVENANCE_IDEMPOTENT = "IDEMPOTENT"
# Evidence disagreeing with itself at one key. Reported on its own value
# rather than folded into FAILED, because a disk error and a contradiction
# need different responses from whoever reads this.
PROVENANCE_COLLISION = "COLLISION"
PROVENANCE_FAILED = "FAILED"
PROVENANCE_STATES = frozenset(
    {PROVENANCE_NOT_REQUESTED, PROVENANCE_WRITTEN, PROVENANCE_IDEMPOTENT,
     PROVENANCE_COLLISION, PROVENANCE_FAILED}
)
ACCEPTED_STATE_UNCHANGED = "UNCHANGED"
ACCEPTED_STATE_NOT_EVALUATED = "NOT_EVALUATED_BY_COLLECTOR"

# Closed set. A reason that is not here is a bug, not a new string.
REASON_CODES = frozenset(
    {
        "auth_profile_unavailable",
        "auth_required",
        "body_too_large",
        # The changelog list arrived but is not a list this collector can
        # read: not JSON, not the expected shape, or a record without a
        # usable id or timestamp.
        "changelog_list_invalid",
        # The list could not be read at all. Transport failures keep their
        # own, more precise codes; this is the residue.
        "changelog_list_unavailable",
        # Something inside this collector failed in a way it does not model.
        # It is deliberately not "transport_error": calling a bug in our own
        # code a network problem would send the reader to the wrong place.
        "collector_internal_error",
        # Two records claim the newest timestamp, or the newest record is not
        # the one the provider put first. Either way the current brief is not
        # identifiable, and guessing it would mean guessing a program's scope.
        "current_record_ambiguous",
        "empty_body",
        "forbidden",
        "html_body",
        "http_non_2xx",
        "invalid_json",
        "invalid_utf8",
        "normalizer_execution_failed",
        "normalizer_output_invalid",
        "normalizer_rejected",
        # The normalizer refused the document, but its refusal did not arrive
        # in the closed form the reject protocol promises. The refusal itself
        # is still believed -- the document is not normalized either way --
        # but nothing may be reported about *why*, so it is not folded in with
        # the rejections whose reason is known.
        "normalizer_reject_evidence_invalid",
        "not_found",
        "persistence_failed",
        "redirect_not_followed",
        "transport_error",
        "transport_output_too_large",
        "transport_timeout",
    }
)

# Exit 3 from the normalizer means "refused", and the reject protocol renders
# exactly one of two closed lines to say which kind of refusal it was. Both are
# reproduced here rather than imported: the normalizer runs as a subprocess
# under its own pinned toolkit root, and this process does not load toolkit
# code. `test_the_mirrored_reject_table_matches_the_toolkit` reads the pinned
# toolkit's own table and fails if this copy drifts from it.
NORMALIZER_DRIFT_LINE = (
    "BLOCKED: FORMAT_DRIFT: reviewed_provider_schema_rejected"
)
BLOCKED_CODE_PREFIX = "BLOCKED_CODE: "

# The document no longer has the reviewed critical shape. It carries no
# subreason because drift is not attributed to one field.
NORMALIZER_FORMAT_DRIFT = "format_drift"

# reason -> the subreasons that reason may carry. A reason may also arrive
# alone: the renderer drops a subreason it cannot vouch for, and most
# reasons here never carry one.
#
# The four stage reasons name which part of normalization refused: binding
# the adapter, reading the document, parsing it, assembling the snapshot.
# `provider_contract_rejected` is what is left when a refusal happened
# outside all of them.
NORMALIZER_REJECTION_SUBREASONS = {
    NORMALIZER_FORMAT_DRIFT: frozenset(),
    "provider_adapter_binding_rejected": frozenset(),
    "provider_contract_rejected": frozenset(),
    "provider_document_contract_rejected": frozenset(),
    "provider_metadata_rejected": frozenset(
        {"metadata_control_rejected", "metadata_too_long"}
    ),
    "provider_program_identity_collision": frozenset(
        {"duplicate_provider_program_key"}
    ),
    "provider_record_contract_rejected": frozenset(),
    "provider_scope_membership_conflict": frozenset({"in_out_conflict"}),
    "provider_target_value_rejected": frozenset(
        {"target_value_control_characters"}
    ),
    "provider_snapshot_contract_rejected": frozenset(
        {"duplicate_scope_membership"}
    ),
    "provider_target_canonicalization_rejected": frozenset(
        {
            "invalid_dns_host",
            "invalid_host_label",
            "invalid_url_host",
            "unsupported_target_representation",
            "url_fragment_rejected",
            "url_scheme_missing",
        }
    ),
}

HTML_PREFIXES = ("<!doctype html", "<html", "<head", "<body")

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
# Bugcrowd routes engagements by a case-preserving slug, and real catalog
# entries do carry uppercase. The slug is therefore validated as ASCII with
# both cases; what must never appear is anything that could change the shape
# of a URL — slash, percent, whitespace, query separators, non-ASCII.
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TOOLKIT_HEAD_RE = re.compile(r"^[0-9a-f]{40}$")

WATCH_ENTRY_FIELDS = frozenset({"account_alias", "enabled", "slug", "uuid"})


class CollectError(ValueError):
    """A bounded, operator-safe collector contract failure."""


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise CollectError("collector arguments are invalid")


def _load_repository_module(path, private_name):
    """Import a sibling repository module without following a symlink."""

    import importlib.util

    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise CollectError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise CollectError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise CollectError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    # Registered before execution: the module defines frozen dataclasses, and
    # dataclasses resolves annotations through sys.modules while the class
    # body runs.
    sys.modules[private_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(private_name, None)
        raise
    return module


_shadow = _load_repository_module(
    SHADOW_MODULE_PATH, "provider_shadow_auth_collect_private"
)
_provenance = _load_repository_module(
    PROVENANCE_MODULE_PATH, "provider_auth_retrieval_provenance_private"
)


def _utc_now():
    """One RFC3339 UTC stamp, to milliseconds, with an explicit Z."""

    moment = datetime.now(timezone.utc)

    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _minimal_environment(*, python: bool = False, toolkit_root=None) -> dict:
    """A fixed environment. Nothing is inherited except what is named."""

    environment = {
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": "/nonexistent",
    }
    if python:
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        environment["PYTHONIOENCODING"] = "utf-8"
    if toolkit_root is not None:
        environment["BB_TOOLKIT_ROOT"] = str(toolkit_root)
    return environment


def _strict_json(text, *, label):
    def reject_duplicates(pairs):
        seen = {}
        for key, value in pairs:
            if key in seen:
                raise CollectError(f"{label} repeats an object key")
            seen[key] = value
        return seen

    try:
        return json.loads(text, object_pairs_hook=reject_duplicates)
    except (ValueError, RecursionError) as exc:
        raise CollectError(f"{label} is not strict JSON") from exc


def _read_private_file(path, *, maximum, label):
    """Read an operator-private file, refusing anything shared or linked."""

    try:
        status = path.lstat()
    except OSError as exc:
        raise CollectError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise CollectError(f"{label} is not a regular file")
    if status.st_uid != os.geteuid():
        raise CollectError(f"{label} is not owned by this user")
    if stat.S_IMODE(status.st_mode) & 0o077:
        raise CollectError(f"{label} is group or world accessible")
    if status.st_size > maximum:
        raise CollectError(f"{label} is too large")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise CollectError(f"{label} is unreadable") from exc


def load_watch_config(path):
    """Load and validate the operator's private watch config.

    The config names programs and their brief UUIDs. It must never carry
    session material, so any field beyond the four reviewed ones is a
    contract failure rather than something to ignore politely.
    """

    document = _strict_json(
        _read_private_file(
            path, maximum=MAX_CONFIG_BYTES, label="watch config"
        ),
        label="watch config",
    )
    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "watch",
    }:
        raise CollectError("watch config root contract changed")
    if document["schema_version"] != WATCH_SCHEMA_VERSION:
        raise CollectError("watch config schema_version must be 1")

    rows = document["watch"]
    if not isinstance(rows, list) or len(rows) > MAX_WATCH_ENTRIES:
        raise CollectError("watch config watch list is invalid")

    entries = []
    seen = set()
    canonical_seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != WATCH_ENTRY_FIELDS:
            raise CollectError("watch config entry contract changed")
        if not isinstance(row["enabled"], bool):
            raise CollectError("watch config enabled flag must be boolean")
        for field, pattern in (
            ("account_alias", ALIAS_RE),
            ("slug", SLUG_RE),
            ("uuid", UUID_RE),
        ):
            value = row[field]
            if not isinstance(value, str) or not pattern.fullmatch(value):
                raise CollectError(f"watch config {field} is invalid")

        identity = (row["account_alias"], row["slug"])
        if identity in seen:
            raise CollectError("watch config repeats a watched program")
        # Two different spellings of one slug fold to one source_id, so both
        # entries would write into a single Observation Store lineage and each
        # would overwrite the other within a run. Refused here, before any
        # request: which of the two owns the lineage is not ours to decide.
        canonical = (row["account_alias"], canonical_slug_for_identity(row["slug"]))
        if canonical in canonical_seen:
            raise CollectError(
                "watch config maps two program slugs to one identity"
            )
        seen.add(identity)
        canonical_seen.add(canonical)
        entries.append(dict(row))

    return tuple(
        sorted(entries, key=lambda item: (item["account_alias"], item["slug"]))
    )


def canonical_slug_for_identity(raw_slug):
    """The lowercase form used for identity, never for a request.

    Two spellings of one program must not become two Observation Store
    lineages, so identity is case-folded. The provider's own spelling is
    kept for routing: lowercasing a URL is not ours to do, and the store's
    source contract accepts lowercase only.
    """

    if not isinstance(raw_slug, str) or not SLUG_RE.fullmatch(raw_slug):
        raise CollectError("watched program slug is invalid")

    return raw_slug.lower()


def source_id_for(entry):
    """Identity is canonical; the raw spelling stays out of it.

    For a program whose slug was already lowercase this is byte-for-byte
    what it produced before, so existing lineages do not move.
    """

    canonical = canonical_slug_for_identity(entry["slug"])

    return f"bugcrowd:auth-scope:{entry['account_alias']}:{canonical}"


def _validated_slug(entry):
    """The raw, case-preserving slug used to address the provider."""

    slug = entry["slug"]
    if not SLUG_RE.fullmatch(slug):
        raise CollectError("watched program slug is invalid")
    return slug


def changelog_list_url_for(entry):
    """The revision-list URL for one watched program.

    Scheme, host, every fixed path segment and the whole query string are
    literals in the template. The slug is the single substitution and is
    re-matched here, so no watch entry can introduce a path segment or a
    query parameter.
    """

    return CHANGELOG_LIST_URL_TEMPLATE.format(slug=_validated_slug(entry))


def brief_url_for(entry, record_id):
    """The brief-document URL for one discovered record.

    `record_id` comes from the changelog list, never from configuration.
    Both substituted values are re-matched against their strict patterns
    here, not only where they were produced, so neither a watch entry nor a
    provider response can introduce a path segment.
    """

    if not UUID_RE.fullmatch(record_id):
        raise CollectError("discovered record id is invalid")
    return BRIEF_URL_TEMPLATE.format(slug=_validated_slug(entry), uuid=record_id)


def auth_profile_path(account_alias, *, auth_root):
    if not ALIAS_RE.fullmatch(account_alias):
        raise CollectError("account alias is invalid")
    return Path(auth_root) / f"{account_alias}.json"


def cookie_jar_from_profile(profile_path, *, jar_path):
    """Write a private Netscape cookie jar for exactly one host.

    Only bugcrowd.com cookies are copied. A profile captured for one site
    must not leak into a request to another, and a session file is not an
    invitation to send everything it holds.

    Nothing about the jar's contents is returned, logged or raised.

    Session material exists in process memory only for the duration of this
    function; Python does not guarantee memory zeroization, and this code
    does not pretend otherwise.
    """

    text = _read_private_file(
        profile_path, maximum=MAX_PROFILE_BYTES, label="auth profile"
    )
    # RecursionError as well as ValueError: a deeply nested document is a
    # parse failure like any other, and letting it escape would abort the
    # whole run instead of failing this one program.
    try:
        document = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise CollectError("auth profile is not strict JSON") from exc

    if not isinstance(document, dict) or not isinstance(
        document.get("cookies"), list
    ):
        raise CollectError("auth profile contract changed")

    lines = ["# Netscape HTTP Cookie File", ""]
    kept = 0
    for cookie in document["cookies"]:
        if not isinstance(cookie, dict):
            continue
        domain = cookie.get("domain")
        name = cookie.get("name")
        value = cookie.get("value")
        if not isinstance(domain, str) or not isinstance(name, str):
            continue
        if not isinstance(value, str):
            continue
        host = domain.lstrip(".")
        if host != BUGCROWD_HOST and not host.endswith(f".{BUGCROWD_HOST}"):
            continue
        if any(character in name or character in value for character in "\t\n\r"):
            continue
        path_value = cookie.get("path") if isinstance(cookie.get("path"), str) else "/"
        expires = cookie.get("expires")
        expiry = (
            str(int(expires))
            if isinstance(expires, (int, float)) and expires > 0
            else "0"
        )
        include_subdomains = "TRUE" if domain.startswith(".") else "FALSE"
        secure = "TRUE" if cookie.get("secure") is True else "FALSE"
        lines.append(
            "\t".join(
                (
                    domain,
                    include_subdomains,
                    path_value,
                    secure,
                    expiry,
                    name,
                    value,
                )
            )
        )
        kept += 1

    if not kept:
        raise CollectError("auth profile carries no bugcrowd session")

    descriptor = os.open(
        jar_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
        FILE_MODE,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")

    return kept


def _run(argv, *, stdout_path, stderr_path, timeout, stdout_limit, environment, spool):
    return _shadow.run_bounded_process(
        argv=argv,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        timeout_seconds=timeout,
        stdout_limit=stdout_limit,
        stderr_limit=MAX_NORMALIZER_STDERR_BYTES,
        environment=environment,
        cwd=spool,
    )


def _parse_transport_report(text, *, requested_url):
    """curl's own report of the request it just made, or None.

    Strict on purpose.  Every field here exists to answer "what did the
    transport actually do", so a report that does not parse exactly must
    become *no* metadata rather than a plausible guess -- and in particular
    the content type is never filled in from the URL suffix, from the
    ``Accept`` header we sent, or from the body having parsed as JSON.
    """

    lines = text.split("\n")
    if len(lines) < CURL_WRITE_OUT_FIELDS:
        return None
    status, content_type, redirects, final_url = lines[:CURL_WRITE_OUT_FIELDS]

    if not re.fullmatch(r"[0-9]{3}", status.strip()):
        return None
    if not re.fullmatch(r"[0-9]{1,3}", redirects.strip()):
        return None
    # curl reports an empty string when the response carried no Content-Type.
    # That absence is itself the observation and is recorded as such.
    observed_type = content_type.strip() or None

    return {
        "content_type": observed_type,
        "final_url": final_url.strip() or requested_url,
        "http_status": int(status.strip()),
        "redirect_count": int(redirects.strip()),
    }


def _fetch_bounded(url, *, jar_path, body_path, spool, max_bytes, label,
                   transport=None):
    """One bounded GET. Returns (reason_code_or_None, http_code, byte_count).

    Both authenticated requests a program needs — the changelog list and the
    brief document it points at — are the same request with a different URL
    and a different size bound, so they share this one argv and one mapping
    from HTTP status to a closed reason code. Two copies of that mapping
    would be two places for the redirect-to-login rule to drift.
    """

    body_path.touch(mode=FILE_MODE, exist_ok=False)
    body_path.chmod(FILE_MODE)
    # One program now makes two requests into the same spool, and the bounded
    # process runner refuses to reuse an output path. The label keeps them apart.
    metadata_path = spool / f"curl-status-{label}.txt"
    stderr_path = spool / f"curl-stderr-{label}.txt"
    argv = [
        str(_shadow.resolve_curl_path()),
        "--disable",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        # A redirect is never followed: a redirect to the login page is the
        # normal shape of an expired session, and following it would turn
        # "we lost access" into "the scope is now an HTML document".
        "--max-redirs",
        "0",
        "--connect-timeout",
        str(CONNECT_TIMEOUT_SECONDS),
        "--max-time",
        str(TOTAL_TIMEOUT_SECONDS),
        "--max-filesize",
        str(max_bytes),
        "--request",
        "GET",
        "--header",
        "Accept: application/json",
        "--cookie",
        str(jar_path),
        "--output",
        str(body_path),
        "--write-out",
        # The only thing the gate changes about this request. Everything above
        # -- URL, method, headers, jar, redirect policy, timeouts, size bound,
        # body destination -- is identical in both modes, and a test pins that
        # the two argv lists differ at exactly this one position.
        (CURL_WRITE_OUT_PROVENANCE if transport is not None
         else CURL_WRITE_OUT_BASELINE),
        url,
    ]
    outcome = _shadow.run_bounded_process(
        argv=argv,
        stdout_path=metadata_path,
        stderr_path=stderr_path,
        timeout_seconds=TOTAL_TIMEOUT_SECONDS + 1,
        stdout_limit=(MAX_CURL_PROVENANCE_STDOUT_BYTES if transport is not None
                      else MAX_CURL_STDOUT_BYTES),
        stderr_limit=MAX_CURL_STDERR_BYTES,
        environment=_minimal_environment(),
        cwd=spool,
    )
    body_path.chmod(FILE_MODE)
    byte_count = body_path.stat().st_size

    http_code = None
    try:
        report = metadata_path.read_bytes()
    except OSError:
        report = b""

    # The status is read from the first line on its own, byte-for-byte as it
    # was before this report grew: a Content-Type that is not ASCII must not be
    # able to turn a readable status into `transport_error`.
    first_line = report.split(b"\n", 1)[0]
    try:
        candidate = first_line.decode("ascii").strip()
    except UnicodeError:
        candidate = ""
    if re.fullmatch(r"[0-9]{3}", candidate):
        http_code = int(candidate)

    if transport is not None:
        observed = _parse_transport_report(
            report.decode("utf-8", "replace"), requested_url=url
        )
        if observed is not None:
            transport.update(observed)
        # Recorded whether or not it parsed, and after the update so a report
        # can never set it: "no metadata" and "metadata saying nothing" are
        # different answers, and only this flag separates them downstream.
        transport["report_parsed"] = observed is not None

    if byte_count > max_bytes or outcome.returncode == 63:
        return "body_too_large", http_code, byte_count
    if outcome.stdout_too_large or outcome.stderr_too_large:
        return "transport_output_too_large", http_code, byte_count
    if outcome.timed_out or outcome.returncode == 28:
        return "transport_timeout", http_code, byte_count
    if outcome.spawn_failed or http_code is None:
        return "transport_error", http_code, byte_count

    if http_code == 401:
        return "auth_required", http_code, byte_count
    if http_code == 403:
        return "forbidden", http_code, byte_count
    if http_code == 404:
        return "not_found", http_code, byte_count
    if 300 <= http_code < 400:
        return "redirect_not_followed", http_code, byte_count
    if http_code != 200:
        return "http_non_2xx", http_code, byte_count

    return None, http_code, byte_count


def fetch_changelog_list(entry, *, jar_path, body_path, spool):
    """Fetch page 1 of one program's changelog list."""

    return _fetch_bounded(
        changelog_list_url_for(entry),
        jar_path=jar_path,
        body_path=body_path,
        spool=spool,
        max_bytes=MAX_CHANGELOG_LIST_BYTES,
        label="changelog-list",
    )


def fetch_brief(entry, *, record_id, jar_path, body_path, spool, transport=None):
    """Fetch the one brief document the changelog list selected.

    The record id is the discovered one, never the configured one: a watch
    entry's `uuid` is deprecated and is not consulted here.

    `transport` is an optional dictionary that receives what curl reported
    about *this* request.  It is an out-parameter rather than a fourth return
    value so the reason-code contract every caller unpacks stays exactly three
    elements wide: retrieval provenance is additive, and additive has to mean
    callers that do not ask for it are not touched.
    """

    return _fetch_bounded(
        brief_url_for(entry, record_id),
        jar_path=jar_path,
        body_path=body_path,
        spool=spool,
        max_bytes=MAX_BODY_BYTES,
        label="brief",
        transport=transport,
    )


def _parse_published_at(value):
    """One RFC3339 UTC instant, or None.

    Deliberately local and deliberately small. The two existing parsers in
    reach are `provider_shadow._parse_timestamp`, which is another module's
    private name, and the toolkit's `bbprogram.clock`, which lives behind
    the subprocess boundary this module keeps. Ten lines cost less than
    breaking either.

    Only an explicit UTC instant is accepted. A naive timestamp, or one
    carrying a non-UTC offset, is refused rather than converted: a provider
    that starts stating local time is a change we want to notice, not
    silently normalise.
    """

    if not isinstance(value, str) or not value:
        return None

    # `Z` is spelled out for Python 3.10, where fromisoformat does not take it.
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None

    if moment.utcoffset() is None or moment.utcoffset() != timezone.utc.utcoffset(None):
        return None

    return moment


def read_changelog_list(body_path):
    """Returns (reason_code_or_None, document_or_None). Never raises."""

    try:
        payload = body_path.read_bytes()
    except OSError:
        return "changelog_list_unavailable", None

    if not payload:
        return "changelog_list_invalid", None

    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return "changelog_list_invalid", None

    if text.lstrip().lower().startswith(HTML_PREFIXES):
        # A login page where a revision list was expected.
        return "changelog_list_invalid", None

    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return "changelog_list_invalid", None

    if not isinstance(document, dict):
        return "changelog_list_invalid", None

    return None, document


def select_current_record_id(document):
    """The one record the provider currently presents. Returns (reason, id).

    Two independent criteria have to agree. The newest `publishedAt` decides
    on content; position zero decides on the order the provider chose. When
    they disagree — or when two records tie for newest — the current brief
    is not identifiable, and this returns a reason instead of a guess. A
    wrong guess here would not be a wrong field: it would be a program's
    whole scope taken from the wrong revision.

    History pages 2..N are never fetched. The newest record is on page 1 by
    the provider's own ordering, and reading the rest would cost requests
    without changing the answer.
    """

    changelogs = document.get("changelogs")
    if not isinstance(changelogs, list) or not changelogs:
        return "changelog_list_invalid", None

    meta = document.get("paginationMeta")
    if not isinstance(meta, dict) or meta.get("currentPage") != 1:
        return "changelog_list_invalid", None

    candidates = []
    for record in changelogs:
        if not isinstance(record, dict):
            return "changelog_list_invalid", None
        record_id = record.get("id")
        if not isinstance(record_id, str) or not UUID_RE.fullmatch(record_id):
            return "changelog_list_invalid", None
        published_at = _parse_published_at(record.get("publishedAt"))
        if published_at is None:
            return "changelog_list_invalid", None
        candidates.append((published_at, record_id))

    newest = max(moment for moment, _ in candidates)
    winners = [record_id for moment, record_id in candidates if moment == newest]
    if len(winners) != 1:
        return "current_record_ambiguous", None

    if winners[0] != candidates[0][1]:
        return "current_record_ambiguous", None

    return None, winners[0]


def validate_body(body_path):
    """Returns (reason_code_or_None, raw_sha256_or_None)."""

    try:
        payload = body_path.read_bytes()
    except OSError:
        return "transport_error", None

    if not payload:
        return "empty_body", None

    digest = hashlib.sha256(payload).hexdigest()

    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return "invalid_utf8", digest

    stripped = text.lstrip()
    if stripped.lower().startswith(HTML_PREFIXES):
        # The login page, almost always. Never an observation.
        return "html_body", digest

    # This is the one place the parent parses provider input, and it is a
    # deliberate exception to the rule the rest of the pipeline follows: it
    # buys a precise reason code before a subprocess is spawned, on a body
    # already bounded to MAX_BODY_BYTES. RecursionError is caught alongside
    # ValueError because a deeply nested body is a parse failure, not a
    # reason to abandon every other watched program.
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return "invalid_json", digest

    if not isinstance(document, dict):
        return "invalid_json", digest

    return None, digest


AUTH_OK = "AUTH_OK"
AUTH_REQUIRED = "AUTH_REQUIRED"
# This engagement could not answer the question. It says nothing about the
# session, so a caller must ask a different one rather than conclude.
AUTH_CANDIDATE_UNAVAILABLE = "AUTH_CANDIDATE_UNAVAILABLE"


def probe_entry_auth(entry, *, auth_root, spool_root=None):
    """Ask one engagement whether we are logged in. Never raises.

    The catalog listing cannot answer this: it serves the same usable JSON
    to a request carrying no valid session, so a successful page proves the
    endpoint is up and nothing about who is asking. A brief document does
    answer it, in a top-level boolean the provider sets from the session
    behind the request -- verified both ways, and both answers arrive as a
    plain 200, so the field is the signal and the status code is not.

    Read-only by construction: this discovers the current record and fetches
    the brief exactly as a collection would, then reads one boolean and
    throws the document away. Nothing is normalised, no receipt is written,
    the Observation Store is never opened, and no rotation state is touched.

    Returns AUTH_OK, AUTH_REQUIRED, or AUTH_CANDIDATE_UNAVAILABLE. Only an
    explicit boolean is evidence; anything else -- an unreachable
    engagement, an unparsable body, a missing or non-boolean field -- is
    unavailability, because none of them distinguish a dead session from a
    program this account simply cannot read today.
    """

    with tempfile.TemporaryDirectory(dir=spool_root) as raw_spool:
        spool = Path(raw_spool)
        spool.chmod(DIR_MODE)
        jar_path = spool / "cookies.txt"
        list_path = spool / "changelog-list.json"
        body_path = spool / "brief.json"

        try:
            cookie_jar_from_profile(
                auth_profile_path(entry["account_alias"], auth_root=auth_root),
                jar_path=jar_path,
            )
        except Exception:
            # Nothing about the profile's contents may reach the caller, and
            # an unreadable profile is not this engagement's fault.
            return AUTH_CANDIDATE_UNAVAILABLE

        try:
            reason, _http, _bytes = fetch_changelog_list(
                entry, jar_path=jar_path, body_path=list_path, spool=spool
            )
            if reason is not None:
                return AUTH_CANDIDATE_UNAVAILABLE

            reason, document = read_changelog_list(list_path)
            if reason is not None:
                return AUTH_CANDIDATE_UNAVAILABLE

            reason, record_id = select_current_record_id(document)
            if reason is not None:
                return AUTH_CANDIDATE_UNAVAILABLE

            reason, _http, _bytes = fetch_brief(
                entry,
                record_id=record_id,
                jar_path=jar_path,
                body_path=body_path,
                spool=spool,
            )
            if reason is not None:
                return AUTH_CANDIDATE_UNAVAILABLE

            reason, _digest = validate_body(body_path)
            if reason is not None:
                return AUTH_CANDIDATE_UNAVAILABLE

            try:
                brief = json.loads(body_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, ValueError, RecursionError):
                return AUTH_CANDIDATE_UNAVAILABLE

            flag = brief.get("isLoggedIn")
            if flag is True:
                return AUTH_OK
            if flag is False:
                return AUTH_REQUIRED
            # Missing, or some other type. The provider changed its envelope
            # and this module will not guess what the change meant.
            return AUTH_CANDIDATE_UNAVAILABLE
        except Exception:
            # Fail closed: an unmodelled failure is never proof of a session.
            return AUTH_CANDIDATE_UNAVAILABLE
        finally:
            jar_path.unlink(missing_ok=True)


def read_rejection_evidence(stderr_path):
    """Read one refusal from normalizer stderr. Returns (reason, subreason).

    Returns None when the evidence is anything other than exactly one
    reviewed line. That is the whole point: the caller may report only what
    the closed protocol promised, so an unrecognised line, a second
    conflicting line, or an unknown code is not narrowed down, guessed at, or
    passed through -- it is refused, and the caller says only that the reason
    is unavailable. No text read here ever reaches a return value.
    """

    try:
        text = stderr_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None

    found = None
    for line in text.splitlines():
        line = line.strip()
        if line == NORMALIZER_DRIFT_LINE:
            candidate = (NORMALIZER_FORMAT_DRIFT, None)
        elif line.startswith(BLOCKED_CODE_PREFIX):
            payload = line[len(BLOCKED_CODE_PREFIX):]
            reason, separator, subreason = payload.partition(";")
            if not separator:
                subreason = None
            elif not subreason or ";" in subreason:
                # `reason;` and `reason;a;b` are both malformed. Reading the
                # first field of a line whose shape is unknown would be
                # reading a line this parser does not understand.
                return None
            if reason not in NORMALIZER_REJECTION_SUBREASONS:
                return None
            if (
                subreason is not None
                and subreason not in NORMALIZER_REJECTION_SUBREASONS[reason]
            ):
                return None
            candidate = (reason, subreason)
        else:
            # Ordinary noise: the protocol reserves these two prefixes and
            # says nothing about the rest of the stream.
            continue

        if found is not None and found != candidate:
            # Two refusals that disagree. Neither is the reason.
            return None
        found = candidate

    return found


def normalize_brief(entry, *, body_path, output_path, fetched_at, spool, toolkit_root):
    """Run the offline normalizer as a bounded subprocess.

    Returns `(reason_code, normalizer_reason, normalizer_subreason)`. The
    last two are set only for a refusal whose closed reason was readable.
    """

    normalizer = toolkit_root / NORMALIZER_RELATIVE
    if not normalizer.is_file():
        return "normalizer_execution_failed", None, None

    argv = [
        str(PYTHON),
        str(normalizer),
        "--source-id",
        source_id_for(entry),
        "--slug",
        entry["slug"],
        "--fetched-at",
        fetched_at,
        "--schema-variant",
        SCHEMA_VARIANT,
        str(body_path),
    ]
    stderr_path = spool / "normalizer-stderr.txt"
    outcome = _run(
        argv,
        stdout_path=output_path,
        stderr_path=stderr_path,
        timeout=NORMALIZER_TIMEOUT_SECONDS,
        stdout_limit=MAX_NORMALIZER_STDOUT_BYTES,
        environment=_minimal_environment(python=True),
        spool=spool,
    )
    if outcome.timed_out or outcome.spawn_failed:
        return "normalizer_execution_failed", None, None
    if outcome.stdout_too_large:
        return "normalizer_output_invalid", None, None
    if outcome.returncode == 3:
        # The closed provider reject protocol: drift or a controlled reject.
        # Which of the two, and on what grounds, is the one thing an operator
        # cannot otherwise learn without looking at a program, so it is read
        # here -- and only from the reviewed line.
        if outcome.stderr_too_large:
            # The stream was cut at its bound, so any line in it may be a
            # fragment. Nothing read from it can be trusted to be whole.
            return "normalizer_reject_evidence_invalid", None, None
        evidence = read_rejection_evidence(stderr_path)
        if evidence is None:
            return "normalizer_reject_evidence_invalid", None, None
        return "normalizer_rejected", evidence[0], evidence[1]
    if outcome.returncode != 0:
        return "normalizer_execution_failed", None, None

    try:
        output_path.chmod(FILE_MODE)
        document = _strict_json(
            output_path.read_text(encoding="utf-8"),
            label="normalizer output",
        )
    except (OSError, UnicodeError, CollectError):
        return "normalizer_output_invalid", None, None

    if (
        not isinstance(document, dict)
        or document.get("provider") != PROVIDER
        or document.get("partition") != PARTITION
        or document.get("source_id") != source_id_for(entry)
        or document.get("schema_variant") != SCHEMA_VARIANT
    ):
        return "normalizer_output_invalid", None, None

    return None, None, None


def persist_observation(
    entry,
    *,
    observation_path,
    store_root,
    run_id,
    toolkit_head,
    raw_byte_count,
    spool,
    toolkit_root,
):
    """Hand the validated snapshot to the existing store helper.

    The store verifies that its toolkit checkout sits on the pinned commit
    with a clean worktree, and it means it. One checkout serves both the
    normalizer and the store, so a receipt's toolkit_head always describes
    the code that produced the document it belongs to.
    """

    argv = [
        str(PYTHON),
        str(STORE_HELPER_PATH),
        "put",
        "--store-root",
        str(store_root),
        "--run-id",
        run_id,
        "--toolkit-head",
        toolkit_head,
        "--raw-byte-count",
        str(raw_byte_count),
        "--expected-object-kind",
        OBJECT_KIND,
        "--expected-provider",
        PROVIDER,
        "--expected-source-id",
        source_id_for(entry),
        "--expected-partition",
        PARTITION,
        str(observation_path),
    ]
    stdout_path = spool / "store-put.json"
    outcome = _run(
        argv,
        stdout_path=stdout_path,
        stderr_path=spool / "store-put-stderr.txt",
        timeout=HELPER_TIMEOUT_SECONDS,
        stdout_limit=MAX_HELPER_STDOUT_BYTES,
        environment=_minimal_environment(python=True, toolkit_root=toolkit_root),
        spool=spool,
    )
    if outcome.returncode != 0 or outcome.timed_out or outcome.spawn_failed:
        return "persistence_failed", None

    try:
        acknowledgement = _strict_json(
            stdout_path.read_text(encoding="utf-8"),
            label="store acknowledgement",
        )
    except (OSError, UnicodeError, CollectError):
        return "persistence_failed", None

    receipt_id = acknowledgement.get("receipt_id")
    if not isinstance(receipt_id, str) or not SHA256_RE.fullmatch(receipt_id):
        return "persistence_failed", None

    return None, receipt_id


def prepare_store(store_root, *, spool, toolkit_root):
    argv = [
        str(PYTHON),
        str(STORE_HELPER_PATH),
        "prepare",
        "--store-root",
        str(store_root),
    ]
    outcome = _run(
        argv,
        stdout_path=spool / "store-prepare.json",
        stderr_path=spool / "store-prepare-stderr.txt",
        timeout=HELPER_TIMEOUT_SECONDS,
        stdout_limit=MAX_HELPER_STDOUT_BYTES,
        environment=_minimal_environment(python=True, toolkit_root=toolkit_root),
        spool=spool,
    )
    if outcome.returncode != 0:
        raise CollectError("shadow observation store could not be prepared")


def _failed(entry, *, reason_code, http_code=None, byte_count=0, raw_sha256=None,
            normalizer_reason=None, normalizer_subreason=None,
            provenance=PROVENANCE_NOT_REQUESTED):
    if reason_code not in REASON_CODES:
        raise CollectError("collector produced an unreviewed reason code")
    return {
        # No receipt was written, so acceptance never ran and never decided
        # anything. This is a source failure, not a HOLD.
        "accepted_state": ACCEPTED_STATE_UNCHANGED,
        "account_alias": entry["account_alias"],
        "byte_count": byte_count,
        "http_code": http_code,
        # Present on every result, set only for a refusal whose closed reason
        # was readable. Both are codes from the table above, never text.
        "normalizer_reason_code": normalizer_reason,
        "normalizer_subreason_code": normalizer_subreason,
        # Bounded local telemetry for the shadow artifact, on its own axis.
        "provenance": provenance,
        "raw_sha256": raw_sha256,
        "reason_code": reason_code,
        "receipt": RECEIPT_NONE,
        "receipt_id": None,
        "slug": entry["slug"],
        "source_id": source_id_for(entry),
        "status": STATUS_SOURCE_FAILED,
    }


def write_retrieval_provenance(
    entry, *, provenance_root, body_path, raw_sha256, transport, record_id,
    run_id, fetched_at,
):
    """Write the shadow provenance artifact. Returns a bounded state string.

    Every failure mode ends at this function. The collector's observation
    path has already succeeded by the time this runs, and nothing it does may
    reach back into that result -- so `Exception` is caught deliberately and
    widely, and what escapes is one of three fixed strings.
    """

    if provenance_root is None:
        return PROVENANCE_NOT_REQUESTED
    try:
        document = _provenance.build(
            account_alias=entry["account_alias"],
            body_bytes=body_path.read_bytes(),
            current_record_id=record_id,
            fetched_at=fetched_at,
            raw_response_sha256=raw_sha256,
            run_id=run_id,
            slug=entry["slug"],
            source_key=source_id_for(entry),
            source_url=brief_url_for(entry, record_id),
            transport=transport,
        )
        outcome, _path = _provenance.write(
            provenance_root, document,
            source_key=source_id_for(entry), run_id=run_id,
        )
    except _provenance.ProvenanceCollision:
        # An artifact for this source and run already exists and says something
        # else. The existing one is left exactly as it is: it was written when
        # the evidence was first observed, and a later disagreement is a reason
        # to look, never a reason to overwrite.
        return PROVENANCE_COLLISION
    except Exception:
        # Nothing about the failure -- message, type, or any provider value it
        # may carry -- reaches the report. The fixed state is the whole story.
        return PROVENANCE_FAILED
    if outcome == _provenance.WRITE_IDEMPOTENT:
        return PROVENANCE_IDEMPOTENT
    return PROVENANCE_WRITTEN


def collect_entry(
    entry,
    *,
    store_root,
    run_id,
    toolkit_head,
    toolkit_root,
    auth_root,
    fetched_at,
    spool_root,
    provenance_root=None,
):
    """Collect exactly one watched program. Never raises for its failures.

    `provenance_root` is optional and additive. When it is None this function
    behaves exactly as it did before retrieval provenance existed; when it is
    set, a shadow artifact describing the transport and the document's shape
    is written beside the observation, and a failure to write it is reported
    locally and changes nothing else.
    """

    with tempfile.TemporaryDirectory(dir=spool_root) as raw_spool:
        spool = Path(raw_spool)
        spool.chmod(DIR_MODE)
        jar_path = spool / "cookies.txt"
        list_path = spool / "changelog-list.json"
        body_path = spool / "brief.json"
        observation_path = spool / "observation.json"
        # None unless provenance was asked for. This is what keeps the default
        # fetch the baseline fetch: `_fetch_bounded` decides both the
        # `--write-out` format and the stdout bound from whether anyone wants
        # a transport report, so a dictionary created unconditionally here
        # would silently instrument every monitored request.
        transport = {} if provenance_root is not None else None
        provenance_state = PROVENANCE_NOT_REQUESTED
        record_id = None

        try:
            cookie_jar_from_profile(
                auth_profile_path(
                    entry["account_alias"], auth_root=auth_root
                ),
                jar_path=jar_path,
            )
        except CollectError:
            # Nothing about the profile's contents may reach the report.
            return _failed(entry, reason_code="auth_profile_unavailable")

        try:
            # Discovery first. The configured `uuid` is deprecated and is not
            # consulted: if discovery fails there is no fallback to it, because
            # falling back would quietly fetch a stale revision at exactly the
            # moment the current one became unreachable.
            reason, http_code, byte_count = fetch_changelog_list(
                entry, jar_path=jar_path, body_path=list_path, spool=spool
            )
            if reason is not None:
                return _failed(
                    entry,
                    reason_code=reason,
                    http_code=http_code,
                    byte_count=byte_count,
                )

            reason, listing = read_changelog_list(list_path)
            if reason is None:
                reason, record_id = select_current_record_id(listing)
            if reason is not None:
                # No scope request is made: without an identified record there
                # is nothing safe to ask for.
                return _failed(entry, reason_code=reason, http_code=http_code)

            reason, http_code, byte_count = fetch_brief(
                entry,
                record_id=record_id,
                jar_path=jar_path,
                body_path=body_path,
                spool=spool,
                transport=transport,
            )
        finally:
            # The jar exists for exactly the requests above.
            jar_path.unlink(missing_ok=True)

        if reason is not None:
            return _failed(
                entry,
                reason_code=reason,
                http_code=http_code,
                byte_count=byte_count,
            )

        reason, raw_sha256 = validate_body(body_path)
        if reason is not None:
            return _failed(
                entry,
                reason_code=reason,
                http_code=http_code,
                byte_count=byte_count,
                raw_sha256=raw_sha256,
            )

        # Provenance describes retrieval, so it is written once the brief has
        # been fetched and locally validated -- before normalization, and
        # independent of whether the store later accepts anything. The
        # artifact says so itself; see `acceptance_claim`.
        provenance_state = write_retrieval_provenance(
            entry,
            provenance_root=provenance_root,
            body_path=body_path,
            raw_sha256=raw_sha256,
            transport=transport,
            record_id=record_id,
            run_id=run_id,
            fetched_at=fetched_at,
        )

        reason, normalizer_reason, normalizer_subreason = normalize_brief(
            entry,
            body_path=body_path,
            output_path=observation_path,
            fetched_at=fetched_at,
            spool=spool,
            toolkit_root=toolkit_root,
        )
        if reason is not None:
            return _failed(
                entry,
                reason_code=reason,
                http_code=http_code,
                byte_count=byte_count,
                raw_sha256=raw_sha256,
                normalizer_reason=normalizer_reason,
                normalizer_subreason=normalizer_subreason,
                provenance=provenance_state,
            )

        reason, receipt_id = persist_observation(
            entry,
            observation_path=observation_path,
            store_root=store_root,
            run_id=run_id,
            toolkit_head=toolkit_head,
            raw_byte_count=byte_count,
            spool=spool,
            toolkit_root=toolkit_root,
        )
        if reason is not None:
            return _failed(
                entry,
                reason_code=reason,
                http_code=http_code,
                byte_count=byte_count,
                raw_sha256=raw_sha256,
                provenance=provenance_state,
            )

    return {
        # Acceptance has not run yet; this collector does not speak for it.
        "accepted_state": ACCEPTED_STATE_NOT_EVALUATED,
        "account_alias": entry["account_alias"],
        "byte_count": byte_count,
        "http_code": http_code,
        "normalizer_reason_code": None,
        "normalizer_subreason_code": None,
        "provenance": provenance_state,
        "raw_sha256": raw_sha256,
        "reason_code": None,
        "receipt": "WRITTEN",
        "receipt_id": receipt_id,
        "slug": entry["slug"],
        "source_id": source_id_for(entry),
        "status": STATUS_OBSERVED,
    }


def collect(
    *,
    config_path,
    store_root,
    run_id,
    toolkit_head,
    toolkit_root=None,
    auth_root=None,
    fetched_at=None,
    clock=None,
    provenance_root=None,
):
    """Collect every enabled watched program and report each one exactly."""

    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        raise CollectError("run id is invalid")
    if not isinstance(toolkit_head, str) or not TOOLKIT_HEAD_RE.fullmatch(
        toolkit_head
    ):
        raise CollectError("toolkit head is invalid")

    entries = load_watch_config(Path(config_path))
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
    stamp = fetched_at if fetched_at is not None else _utc_now()

    store_root = Path(store_root)
    store_root.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)

    results = []
    with tempfile.TemporaryDirectory() as raw_root:
        spool_root = Path(raw_root)
        spool_root.chmod(DIR_MODE)
        prepare_store(store_root, spool=spool_root, toolkit_root=resolved_toolkit)

        for entry in entries:
            if not entry["enabled"]:
                continue
            try:
                results.append(
                    collect_entry(
                        entry,
                        store_root=store_root,
                        run_id=run_id,
                        toolkit_head=toolkit_head,
                        toolkit_root=resolved_toolkit,
                        auth_root=resolved_auth,
                        fetched_at=stamp,
                        spool_root=spool_root,
                        provenance_root=provenance_root,
                    )
                )
            except CollectError:
                results.append(_failed(entry, reason_code="transport_error"))
            except Exception:
                # One watched program can never stop the rest of the run, and
                # that has to hold for failures this collector does not model
                # as well as the ones it does. Nothing about the exception —
                # message, type, traceback, or any payload value it may
                # carry — reaches the report; the fixed reason code is the
                # whole story an operator gets, and it is enough to know that
                # nothing was written and no accepted state moved.
                #
                # Exception, never BaseException: KeyboardInterrupt and
                # SystemExit must still stop the run.
                results.append(
                    _failed(entry, reason_code="collector_internal_error")
                )

    observed = sum(1 for row in results if row["status"] == STATUS_OBSERVED)
    return {
        "collect_schema_version": COLLECT_SCHEMA_VERSION,
        "entries": results,
        "failed_source_count": len(results) - observed,
        "fetched_at": stamp,
        "observed_source_count": observed,
        "run_id": run_id,
        "store_root": str(store_root),
        "watched_enabled_count": len(results),
    }


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--store-root", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--toolkit-head", required=True)
    parser.add_argument("--toolkit-root", default=None, type=Path)
    parser.add_argument("--auth-root", default=None, type=Path)
    parser.add_argument("--provenance-root", default=None, type=Path)
    parser.add_argument("--fetched-at", default=None)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        report = collect(
            config_path=args.config,
            store_root=args.store_root,
            run_id=args.run_id,
            toolkit_head=args.toolkit_head,
            toolkit_root=args.toolkit_root,
            auth_root=args.auth_root,
            provenance_root=args.provenance_root,
            fetched_at=args.fetched_at,
        )
    except CollectError as exc:
        sys.stderr.write(f"BLOCKED: {exc}\n")
        return 2

    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report["failed_source_count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
