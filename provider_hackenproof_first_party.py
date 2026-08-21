#!/usr/bin/env python3

"""First-party HackenProof source, account context, shadow only (slice 1).

The public ProjectDiscovery partition carries 95 HackenProof programmes and 86
hostname values with no scope semantics at all.  The authenticated preflight
showed what that costs: the aggregator lists ``coin98.com`` for Coin98, while
the provider itself says ``*.coin98.com``, ``search.``, ``blog.`` and
``campaign.`` are all out of scope and the in-scope web surface is a different
host entirely.  Watching the aggregator's value would have meant watching a
surface the programme excludes.  This module reads the provider instead.

It is a shadow.  It accepts nothing, publishes nothing and sends nothing.

The transport is not a plain GET and is not pretended to be one.  HackenProof
answers on an MCP Streamable HTTP endpoint: a JSON-RPC ``initialize`` opens a
session, ``notifications/initialized`` completes the handshake, and every read
is a ``tools/call``.  Only ``get_program_info`` is reachable from here; the tool
name is checked against a read-only allowlist before a request is built, so no
mutation tool can be reached even by mistake.  The account this key belongs to
owns no company, which makes every report and comment tool unusable anyway --
that is a property of the credential today, not a guarantee, so the allowlist
stands on its own.

Two kinds of failure are kept apart, and collapsing them would be the mistake
this file exists to avoid.

An *unknown asset* is tolerable.  ``title`` is the programme owner's own label,
observed as Web, iOS, Android, Smart Contract and Other, and nothing proves that
list is closed.  A title we have not reviewed, or a locator we cannot read, maps
to ``unknown`` with the provider's raw text preserved beside it.  We would
rather carry a target we cannot classify than invent a class for it, and a new
label must never cost us the rest of a valid programme.

An *unknown scope* is not tolerable.  ``out_of_scope`` is a real boolean on
every entry the provider has shown us, and it is the whole reason this source is
worth reading.  If it is missing, null, a string, an int, or if one target is
claimed both in and out of scope, then the document's meaning is gone and the
programme is HELD -- not partially accepted, not silently defaulted to in-scope,
and not defaulted to out-of-scope either.

A malformed target is dropped and counted in the shape the Bugcrowd and
Intigriti collectors settled on: never sanitized into a value the provider did
not say.  A document that cannot be read at all is a failure, and a failure is
never an empty success.

``target_description`` is preserved verbatim and is never promoted to the
canonical locator.  It is sometimes the real store URL for a prose target and
sometimes a restatement of the target itself, and no reviewed rule separates
those two cases yet -- so "IOS App MEW wallet" stays ``unknown`` rather than
becoming a mobile app on the strength of the sentence next to it.

Blockchain addresses and network identifiers are deliberately absent.  Both
"Smart Contract" targets observed so far were GitHub repositories, so that is
the only mapping this file claims for the class.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request

PROVIDER = "hackenproof"
SOURCE = "hackenproof-account"
PROGRAM_SCHEMA_VERSION = 1
RECORD_SCHEMA_VERSION = 1

API_URL = "https://mcp.hackenproof.com/mcp"
API_HOST = "mcp.hackenproof.com"
API_KEY_HEADER = "X-Api-Key"
SESSION_HEADER = "Mcp-Session-Id"
RETRY_AFTER_HEADER = "Retry-After"
READ_HEADERS = (SESSION_HEADER, RETRY_AFTER_HEADER)
STATUS_OK = 200
STATUS_RATE_LIMITED = 429
STATUS_UNAUTHORIZED = (401, 403)
MAX_RETRY_AFTER_SECONDS = 300
PROTOCOL_VERSION = "2025-06-18"
CLIENT_NAME = "bb-monitor-hackenproof-shadow"
CLIENT_VERSION = "1"
USER_AGENT = "bb-monitor-hackenproof-shadow/1"

TOOL_PROGRAM_INFO = "get_program_info"
READ_ONLY_TOOLS = frozenset({TOOL_PROGRAM_INFO})

TIMEOUT_SECONDS = 45
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_SCOPES_PER_PROGRAM = 2000
MAX_VALUE_CHARS = 1000
MAX_LABEL_CHARS = 200
MAX_SESSION_CHARS = 200

API_KEY_MIN_CHARS = 40
API_KEY_MAX_CHARS = 4096
DEFAULT_API_KEY_PATH = os.path.expanduser(
    "~/.config/bb-monitor/secrets/hackenproof-researcher-api-key"
)
API_KEY_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")
SESSION_RE = re.compile(r"^[A-Za-z0-9._~-]{1,200}$")

SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\.?$"
)
SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
ANY_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
REPOSITORY_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
# The forges the toolkit's reviewed repository canonicalization knows.  Naming
# any other host as a repository would claim a canonicalization that does not
# exist for it.
REPOSITORY_HOSTS = ("bitbucket.org", "github.com", "gitlab.com")
APPLE_STORE_HOST = "apps.apple.com"
PLAY_STORE_HOST = "play.google.com"
# The toolkit's mobile_app canonical form is `<platform>:<identifier>`, where the
# identifier is either a 4-12 digit store id or a reverse-DNS package name whose
# labels are alphanumerics and underscores.  These match it exactly.
MOBILE_PLATFORM_IOS = "ios"
MOBILE_PLATFORM_ANDROID = "android"
IOS_STORE_ID_RE = re.compile(r"/id([0-9]{4,12})(?:[/?#]|$)")
MOBILE_LABEL_RE = re.compile(r"^[A-Za-z0-9_]+$")
# A block explorer address page.  Matched on the path shape rather than a host
# allowlist, because a new chain brings a new explorer host every few months and
# the shape is what carries the meaning.
EXPLORER_ADDRESS_RE = re.compile(
    r"^https?://[^/]+/address/0x[0-9a-fA-F]{40}(?:[/?#].*)?$", re.IGNORECASE
)

# Canonical asset types, a subset of the toolkit's closed vocabulary.  "product"
# is deliberately unused: nothing observed here is a product.
ASSET_HOST = "host"
ASSET_MOBILE_APP = "mobile_app"
ASSET_REPOSITORY = "repository"
ASSET_UNKNOWN = "unknown"
ASSET_URL = "url"
ASSET_WILDCARD = "wildcard"
ASSET_TYPES = (
    ASSET_HOST,
    ASSET_MOBILE_APP,
    ASSET_REPOSITORY,
    ASSET_UNKNOWN,
    ASSET_URL,
    ASSET_WILDCARD,
)

SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"
SCOPE_STATUSES = (SCOPE_IN, SCOPE_OUT)

TITLE_WEB = "Web"
TITLE_IOS = "iOS"
TITLE_ANDROID = "Android"
TITLE_SMART_CONTRACT = "Smart Contract"

# Titles whose targets were inspected across the whole 62-programme shadow
# sweep and found to be plain locators: a host, a wildcard, a forge repository
# or a URL.  A title outside this set is still not guessed at.
LOCATOR_TITLES = (
    "API",
    "Code",
    "Infrastructure",
    "Other",
    "Protocol",
    TITLE_SMART_CONTRACT,
    TITLE_WEB,
    "Web3",
)
MOBILE_TITLES = (TITLE_ANDROID, TITLE_IOS)
REVIEWED_TITLES = tuple(sorted(LOCATOR_TITLES + MOBILE_TITLES))

DECISION_CANDIDATE = "CANDIDATE"
DECISION_HOLD = "HOLD"
DECISIONS = (DECISION_CANDIDATE, DECISION_HOLD)

HOLD_SCOPE_FIELD_MISSING = "scope_out_of_scope_missing"
HOLD_SCOPE_FIELD_NOT_BOOLEAN = "scope_out_of_scope_not_boolean"
HOLD_SCOPE_STATUS_CONFLICT = "scope_status_conflict"
HOLD_REASONS = (
    HOLD_SCOPE_FIELD_MISSING,
    HOLD_SCOPE_FIELD_NOT_BOOLEAN,
    HOLD_SCOPE_STATUS_CONFLICT,
)

REJECT_TARGET_MISSING = "target_value_missing"
REJECT_TARGET_TOO_LONG = "target_value_exceeds_bound"
REJECT_TARGET_CONTROL = "target_value_control_characters"
REJECT_DESCRIPTION_TOO_LONG = "target_description_exceeds_bound"
REJECT_DESCRIPTION_UNUSABLE = "target_description_unusable"
REJECT_DESCRIPTION_CONTROL = "target_description_control_characters"
REJECT_TITLE_UNUSABLE = "target_title_unusable"
REJECT_CRITICALITY_UNUSABLE = "target_criticality_unusable"
# Every structural rejection inside build_program names one field, from this
# closed set.  The provider's own text never travels with it: a document we
# refused is exactly the document we should be most careful about quoting.
STRUCTURAL_DOCUMENT_INVALID = "document_invalid"
STRUCTURAL_PROGRAM_INVALID = "program_invalid"
STRUCTURAL_TITLE_INVALID = "title_invalid"
STRUCTURAL_SCOPES_INVALID = "scopes_invalid"
STRUCTURAL_STATUS_INVALID = "status_invalid"
STRUCTURAL_STATUS_NAME_INVALID = "status_name_invalid"
STRUCTURAL_DOWNTIME_INVALID = "downtime_invalid"
STRUCTURAL_UNENDING_INVALID = "unending_program_invalid"
STRUCTURAL_LIFECYCLE_STATE_INVALID = "lifecycle_state_invalid"
STRUCTURAL_START_DATE_INVALID = "start_date_invalid"
STRUCTURAL_END_DATE_INVALID = "end_date_invalid"
STRUCTURAL_PUBLISHED_DATE_INVALID = "published_date_invalid"
STRUCTURAL_SCHEMA_INVALID = "artifact_schema_invalid"
STRUCTURAL_REASONS = (
    STRUCTURAL_DOCUMENT_INVALID,
    STRUCTURAL_DOWNTIME_INVALID,
    STRUCTURAL_END_DATE_INVALID,
    STRUCTURAL_LIFECYCLE_STATE_INVALID,
    STRUCTURAL_PROGRAM_INVALID,
    STRUCTURAL_PUBLISHED_DATE_INVALID,
    STRUCTURAL_SCHEMA_INVALID,
    STRUCTURAL_SCOPES_INVALID,
    STRUCTURAL_START_DATE_INVALID,
    STRUCTURAL_STATUS_INVALID,
    STRUCTURAL_STATUS_NAME_INVALID,
    STRUCTURAL_TITLE_INVALID,
    STRUCTURAL_UNENDING_INVALID,
)

REJECT_REASONS = (
    REJECT_CRITICALITY_UNUSABLE,
    REJECT_DESCRIPTION_CONTROL,
    REJECT_DESCRIPTION_TOO_LONG,
    REJECT_DESCRIPTION_UNUSABLE,
    REJECT_TARGET_CONTROL,
    REJECT_TARGET_MISSING,
    REJECT_TARGET_TOO_LONG,
    REJECT_TITLE_UNUSABLE,
)

RECORD_FIELDS = (
    "asset_type",
    "criticality",
    "provider_program_key",
    "raw_target",
    "raw_target_description",
    "record_id",
    "record_schema_version",
    "scope_status",
)

# Excluded from the semantic digest.  ``status.downtime`` was measured moving
# between two reads of the same completed programme -- it counts elapsed time,
# not anything the provider decided -- and ``raw_document_sha256`` covers that
# same counter plus the programme's prose.  Including either would turn the
# clock into a change signal, which is the one thing a change source must not
# invent.  Both stay in the artifact as evidence; neither votes on identity.
SEMANTIC_EXCLUDED_FIELDS = (
    "raw_document_sha256",
    "semantic_sha256",
    "status_downtime",
)

PROGRAM_FIELDS = (
    "end_date",
    "lifecycle_state",
    "program_schema_version",
    "provider",
    "provider_program_key",
    "published_date",
    "raw_document_sha256",
    "raw_scopes",
    "records",
    "rejected_target_counts",
    "semantic_sha256",
    "source",
    "start_date",
    "status_downtime",
    "status_name",
    "title",
    "unending_program",
)

# Discovery slug states.  The public partition holds two URL shapes and only one
# of them is evidence of a programme slug.
SLUG_EXACT = "EXACT_PROGRAM_SLUG"
SLUG_UNRESOLVED = "UNRESOLVED_PROGRAM_SLUG"
SLUG_STATES = (SLUG_EXACT, SLUG_UNRESOLVED)
PUBLIC_URL_RE = re.compile(
    r"^https://hackenproof\.com/(?P<first>[^/?#]+)(?:/(?P<second>[^/?#]+))?/?$"
)


class HackenProofSourceError(ValueError):
    """One closed failure type.  A failure is never an empty success."""


class HackenProofRateLimitError(HackenProofSourceError):
    """The provider asked us to wait.  Carries its own hint, bounded."""

    def __init__(self, retry_after=None):
        super().__init__("provider rate limited the request")
        self.retry_after = retry_after


class HackenProofAuthError(HackenProofSourceError):
    """The credential or session was refused.

    Separate from every other failure because the answer is different: one
    programme can fail and the sweep goes on, but a refused credential means
    every remaining request would be refused too, and retrying it is hammering.
    """


class HackenProofDocumentError(HackenProofSourceError):
    """The document was read but does not have the shape we can normalize.

    Carries one code from :data:`STRUCTURAL_REASONS` and nothing else.  Sixteen
    programmes sat in a single "we could not read it" bucket for two sweeps
    because the reason lived only in a human sentence; the code is what makes
    the next answer to "why" cost nothing.
    """

    def __init__(self, structural_reason, message=None):
        if structural_reason not in STRUCTURAL_REASONS:
            raise HackenProofSourceError("structural reason is unsupported")
        super().__init__(message or structural_reason)
        self.structural_reason = structural_reason


class HackenProofStatusError(HackenProofSourceError):
    """The provider answered with a status we do not accept."""


class HackenProofProtocolError(HackenProofSourceError):
    """The JSON-RPC / MCP envelope was not the shape the protocol promises."""


class HackenProofToolError(HackenProofSourceError):
    """The tool itself reported a failure.

    Distinct from a protocol error because the transport worked and the server
    answered: this is the provider declining the call, and it must never be
    read as the programme being absent.
    """


class HackenProofSessionError(HackenProofProtocolError):
    """The handshake produced no usable session.

    A subclass of the protocol error because that is what it is, and its own
    type because "the server answered but named no session" is the one startup
    failure an operator most needs told apart from the rest.
    """


class HackenProofTransportError(HackenProofSourceError):
    """The request never produced an answer."""


class HackenProofScopeContractError(ValueError):
    """Scope semantics are unreadable, so the programme is HELD.

    Deliberately not a subclass of :class:`HackenProofSourceError`: a HOLD is a
    decision about a document we did read, and folding it into the failure type
    would let a caller's ``except`` turn a held programme into a fetch error.
    """

    def __init__(self, hold_reason):
        if hold_reason not in HOLD_REASONS:
            raise HackenProofSourceError("hold reason is unsupported")
        super().__init__(hold_reason)
        self.hold_reason = hold_reason


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(body):
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


# --------------------------------------------------------------------- secret


def load_api_key(path=None):
    """Read the API key from its private file, at the moment it is needed.

    Never accepted from an argument vector or an environment variable: both are
    world-readable on this host through /proc.  The value is returned to the
    caller that immediately builds a header from it and is not retained here,
    and no failure message quotes any part of it.
    """

    location = path or DEFAULT_API_KEY_PATH
    try:
        mode = stat.S_IMODE(os.stat(location).st_mode)
        with open(location, "rb") as handle:
            raw = handle.read(API_KEY_MAX_CHARS + 1)
    except OSError:
        raise HackenProofSourceError("api key file unreadable") from None
    if mode & 0o077:
        raise HackenProofSourceError("api key file is not private")
    if len(raw) > API_KEY_MAX_CHARS:
        raise HackenProofSourceError("api key exceeds its bound")
    try:
        key = raw.decode("ascii").strip()
    except UnicodeError:
        raise HackenProofSourceError("api key is not ascii") from None
    if not API_KEY_MIN_CHARS <= len(key) <= API_KEY_MAX_CHARS:
        raise HackenProofSourceError("api key length is implausible")
    if not API_KEY_RE.match(key):
        raise HackenProofSourceError("api key has unexpected characters")
    return key


# ------------------------------------------------------------------ transport


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would resend the key to an origin we did not review."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _read_headers(response):
    """Only the two response headers this module acts on."""

    return {
        name: response.headers.get(name)
        for name in READ_HEADERS
        if response.headers.get(name) is not None
    }


def _default_transport(body, *, api_key, session=None, timeout=TIMEOUT_SECONDS):
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
        API_KEY_HEADER: api_key,
    }
    if session is not None:
        headers[SESSION_HEADER] = session
    request = urllib.request.Request(
        API_URL, data=_canonical_bytes(body), method="POST", headers=headers
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.geturl() != API_URL:
                raise HackenProofSourceError("first-party request was redirected")
            payload = response.read(MAX_RESPONSE_BYTES + 1)
            return response.status, _read_headers(response), payload
    except urllib.error.HTTPError as error:
        # A 429 or a 401 is an answer with a header we need, not a dead socket.
        return error.code, _read_headers(error), error.read(MAX_RESPONSE_BYTES + 1)


def _post(body, *, api_key, session=None, transport=None, label):
    """Every transport failure becomes one closed type, quoting nothing."""

    call = transport if transport is not None else _default_transport
    try:
        return call(body, api_key=api_key, session=session)
    except HackenProofSourceError:
        raise
    except Exception as exc:
        raise HackenProofTransportError(
            f"{label} transport failed ({type(exc).__name__})"
        ) from None


def _decode_body(payload, *, label):
    """Read one JSON-RPC response, through SSE framing when it is used."""

    if not isinstance(payload, (bytes, bytearray)):
        raise HackenProofProtocolError(f"{label} response is not bytes")
    if len(payload) > MAX_RESPONSE_BYTES:
        raise HackenProofProtocolError(f"{label} response exceeds its bound")
    try:
        text = bytes(payload).decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise HackenProofProtocolError(f"{label} response is not utf-8") from exc
    stripped = text.lstrip()
    if stripped.startswith("event:") or stripped.startswith("data:"):
        text = "\n".join(
            line[len("data:"):].strip()
            for line in text.splitlines()
            if line.startswith("data:")
        )
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise HackenProofProtocolError(
            f"{label} response is not strict JSON"
        ) from exc
    if not isinstance(document, dict):
        raise HackenProofProtocolError(f"{label} response is not an object")
    if "error" in document:
        raise HackenProofToolError(f"{label} answered with a JSON-RPC error")
    result = document.get("result")
    if not isinstance(result, dict):
        raise HackenProofProtocolError(f"{label} response has no result")
    return result


def retry_after_seconds(headers):
    """Delta-seconds only, bounded.  An HTTP-date is treated as no hint."""

    if not isinstance(headers, dict):
        return None
    raw = headers.get(RETRY_AFTER_HEADER)
    if not isinstance(raw, str) or not raw.strip().isdigit():
        return None
    return min(int(raw.strip()), MAX_RETRY_AFTER_SECONDS)


def _check_status(status, *, headers=None, label):
    if isinstance(status, bool) or not isinstance(status, int):
        raise HackenProofSourceError(f"{label} answered with an unexpected status")
    if status == STATUS_RATE_LIMITED:
        raise HackenProofRateLimitError(retry_after_seconds(headers))
    if status in STATUS_UNAUTHORIZED:
        raise HackenProofAuthError(f"{label} credential or session was refused")
    if status != STATUS_OK:
        raise HackenProofStatusError(f"{label} answered with an unexpected status")


def open_session(*, api_key, transport=None):
    """initialize, then notifications/initialized.  Returns the session id.

    The id is a session credential: it is returned to the caller, never logged
    and never written to an artifact.
    """

    status, headers, payload = _post(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": CLIENT_NAME, "version": CLIENT_VERSION},
            },
        },
        api_key=api_key,
        transport=transport,
        label="initialize",
    )
    _check_status(status, headers=headers, label="initialize")
    _decode_body(payload, label="initialize")
    session = (headers or {}).get(SESSION_HEADER)
    if not isinstance(session, str) or not SESSION_RE.match(session or ""):
        raise HackenProofSessionError("initialize returned no usable session")
    status, headers, _payload = _post(
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        api_key=api_key,
        session=session,
        transport=transport,
        label="initialized",
    )
    # A notification has no result to read, so its status is the only evidence
    # the handshake completed.  Ignoring it would hide a half-open session.
    if status == STATUS_RATE_LIMITED:
        raise HackenProofRateLimitError(retry_after_seconds(headers))
    if status in STATUS_UNAUTHORIZED:
        raise HackenProofAuthError("initialized credential or session was refused")
    if isinstance(status, bool) or not isinstance(status, int) or not (
        200 <= status < 300
    ):
        raise HackenProofSourceError("initialized answered with an unexpected status")
    return session


def _tool_document(result, *, label):
    """The tool's payload is the JSON text it returned, not its envelope."""

    if result.get("isError"):
        raise HackenProofToolError(f"{label} tool reported an error")
    content = result.get("content")
    if not isinstance(content, list) or len(content) != 1:
        raise HackenProofProtocolError(f"{label} tool returned no single content")
    item = content[0]
    if not isinstance(item, dict) or item.get("type") != "text":
        raise HackenProofProtocolError(f"{label} tool content is not text")
    text = item.get("text")
    if not isinstance(text, str) or len(text) > MAX_RESPONSE_BYTES:
        raise HackenProofProtocolError(f"{label} tool text is unusable")
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise HackenProofProtocolError(
            f"{label} tool text is not strict JSON"
        ) from exc
    if not isinstance(document, dict):
        raise HackenProofProtocolError(f"{label} tool text is not an object")
    if "error" in document and "scopes" not in document:
        # The tool answers ``{"program": ..., "error": ...}`` with isError unset
        # when its own upstream refuses the programme.  That is the provider
        # declining the call, not a document we failed to parse and not evidence
        # the programme is gone -- and the error string carries an upstream URL,
        # so it is recognised here and never travels any further.
        raise HackenProofToolError(f"{label} tool answered with an error payload")
    return document


def fetch_program_document(slug, *, api_key, session, transport=None):
    """One read-only tool call.  The tool name is allowlisted before use."""

    if TOOL_PROGRAM_INFO not in READ_ONLY_TOOLS:
        raise HackenProofSourceError("tool is not read-only")
    if not isinstance(slug, str) or not SLUG_RE.match(slug or ""):
        raise HackenProofSourceError("program slug is invalid")
    if not isinstance(session, str) or not SESSION_RE.match(session or ""):
        raise HackenProofSourceError("session is invalid")
    status, headers, payload = _post(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": TOOL_PROGRAM_INFO, "arguments": {"program": slug}},
        },
        api_key=api_key,
        session=session,
        transport=transport,
        label="program",
    )
    _check_status(status, headers=headers, label="program")
    result = _decode_body(payload, label="program")
    return _tool_document(result, label="program")


# ---------------------------------------------------------------- normalizing


def _bounded_text(value, *, label, reason, maximum=MAX_LABEL_CHARS):
    if not isinstance(value, str) or not value:
        raise HackenProofDocumentError(reason, f"{label} is missing")
    if len(value) > maximum:
        raise HackenProofDocumentError(reason, f"{label} exceeds its bound")
    if CONTROL_RE.search(value):
        raise HackenProofDocumentError(
            reason, f"{label} contains control characters"
        )
    return value


def _optional_text(value, *, label, reason, maximum=MAX_LABEL_CHARS):
    if value is None:
        return None
    return _bounded_text(value, label=label, reason=reason, maximum=maximum)


def _is_url(value):
    if SCHEME_RE.match(value):
        return True
    head = value.split("/", 1)
    return len(head) == 2 and bool(HOSTNAME_RE.match(head[0]))


def store_identifier(value):
    """The toolkit's ``<platform>:<identifier>`` form, or None.

    Derived from the store URL the provider actually gave -- the numeric id in
    an App Store path, the ``id`` query parameter of a Play Store listing.  A
    URL we cannot read an identifier out of returns None, and the target stays
    unknown rather than being called a mobile app we could not name.
    """

    if not isinstance(value, str) or not SCHEME_RE.match(value):
        return None
    try:
        parts = urllib.parse.urlsplit(value)
        host = (parts.hostname or "").lower()
    except ValueError:
        return None
    if host == APPLE_STORE_HOST:
        found = IOS_STORE_ID_RE.search(parts.path)
        if found is None:
            return None
        return f"{MOBILE_PLATFORM_IOS}:{found.group(1)}"
    if host == PLAY_STORE_HOST:
        values = urllib.parse.parse_qs(parts.query).get("id") or []
        if len(values) != 1:
            return None
        identifier = values[0].strip()
        labels = identifier.split(".")
        if len(labels) < 2:
            return None
        if not all(MOBILE_LABEL_RE.match(label) for label in labels):
            return None
        return f"{MOBILE_PLATFORM_ANDROID}:{identifier}"
    return None


def _canonicalizable_url(value):
    """True when the toolkit's reviewed URL canonicalization would accept this.

    Two refusals matter here and both are honoured rather than worked around.
    A missing scheme is not repaired: prepending https because it is likely
    would invent a fact the provider did not state.  A fragment is not stripped:
    the toolkit refuses it precisely so that two different raw values cannot
    collapse without a trace, and doing the stripping one layer earlier would
    defeat the same rule from the outside.
    """

    if not SCHEME_RE.match(value):
        return False
    try:
        parts = urllib.parse.urlsplit(value)
        if parts.scheme.lower() not in ("http", "https"):
            return False
        if parts.fragment:
            return False
        if parts.username is not None or parts.password is not None:
            return False
        if not parts.hostname:
            return False
    except ValueError:
        return False
    return True


def _is_repository(value):
    """A forge URL naming exactly ``<owner>/<repo>`` and nothing deeper.

    The toolkit's repository canonicalization keeps only the owner and the
    repository, so a ``/tree/<branch>/<path>`` target cannot be called a
    repository here: the subtree is the whole point of such a target, and the
    canonical form would either refuse it or drop the part that distinguishes
    an in-scope directory from an out-of-scope one inside the same repository.
    Those stay URLs, where their identity survives intact.
    """

    if SCHEME_RE.match(value):
        rest = value.split("://", 1)[1]
    elif ANY_SCHEME_RE.match(value):
        return False
    else:
        rest = value
    host, _, path = rest.partition("/")
    if host.lower() not in REPOSITORY_HOSTS:
        return False
    segments = [segment for segment in path.split("/") if segment]
    if len(segments) != 2:
        return False
    owner, repository = segments
    if repository.endswith(".git"):
        repository = repository[: -len(".git")]
    return bool(
        REPOSITORY_SEGMENT_RE.match(owner)
        and REPOSITORY_SEGMENT_RE.match(repository)
    )


def classify_target(title, target):
    """Map one provider target onto the canonical vocabulary, or to unknown.

    Classification reads the value with surrounding whitespace removed; the raw
    text is preserved untouched on the record.  A leading space is not part of
    a URL's identity, and several programmes ship one.

    Only evidence-supported shapes are claimed.  Everything else is ``unknown``
    with the provider's own text kept beside it -- an unrecognised label costs
    one target's classification and nothing more.
    """

    value = target.strip() if isinstance(target, str) else ""
    if not value:
        return ASSET_UNKNOWN
    if title in MOBILE_TITLES:
        # The locator must be the target itself.  target_description often holds
        # a store URL for a prose target, but nothing proves the description is
        # the target rather than a note about it, so it is not promoted here.
        if store_identifier(value) is not None:
            return ASSET_MOBILE_APP
        return ASSET_UNKNOWN
    if title not in LOCATOR_TITLES:
        return ASSET_UNKNOWN
    if EXPLORER_ADDRESS_RE.match(value):
        # The provider's target is a contract deployed on a chain; the explorer
        # URL is one way of writing it down.  The same address string appears
        # under two different explorers naming two different contracts, so the
        # identity is the pair and not the address, and certainly not the
        # explorer host.  Calling it a URL would make the host part of the
        # identity, so it stays unknown until the shared vocabulary can say
        # what it is.
        return ASSET_UNKNOWN
    if _is_repository(value):
        return ASSET_REPOSITORY
    if value.startswith("*.") and HOSTNAME_RE.match(value[2:]):
        return ASSET_WILDCARD
    if HOSTNAME_RE.match(value):
        return ASSET_HOST
    if _canonicalizable_url(value):
        return ASSET_URL
    # Everything left is URL-shaped but not something the reviewed URL type can
    # hold: ws:// and wss:// endpoints, values with no scheme at all, values
    # carrying a fragment.  Naming them url would claim a canonical form that
    # does not exist for them, so they keep their raw text and stay unknown.
    return ASSET_UNKNOWN


def record_id_for(provider_program_key, asset_type, scope_status, raw_target,
                  raw_target_description):
    """Deterministic identity: what the target is, not what it currently pays.

    ``criticality`` is excluded on purpose.  A tier change is a change to a
    target's metadata, not a different target, and folding it in would make
    every reward edit look like an added and a removed asset.
    """

    return _digest(
        {
            "asset_type": asset_type,
            "provider": PROVIDER,
            "provider_program_key": provider_program_key,
            "raw_target": raw_target,
            "raw_target_description": raw_target_description,
            "scope_status": scope_status,
        }
    )


def _scope_status(entry):
    """The one field whose absence ends the programme."""

    if "out_of_scope" not in entry:
        raise HackenProofScopeContractError(HOLD_SCOPE_FIELD_MISSING)
    flag = entry["out_of_scope"]
    if not isinstance(flag, bool):
        raise HackenProofScopeContractError(HOLD_SCOPE_FIELD_NOT_BOOLEAN)
    return SCOPE_OUT if flag else SCOPE_IN


def _reject_reason(target, description, title, criticality):
    if not isinstance(target, str) or not target:
        return REJECT_TARGET_MISSING
    if len(target) > MAX_VALUE_CHARS:
        return REJECT_TARGET_TOO_LONG
    if CONTROL_RE.search(target):
        return REJECT_TARGET_CONTROL
    if description is not None:
        if not isinstance(description, str):
            return REJECT_DESCRIPTION_UNUSABLE
        if len(description) > MAX_VALUE_CHARS:
            return REJECT_DESCRIPTION_TOO_LONG
        if CONTROL_RE.search(description):
            return REJECT_DESCRIPTION_CONTROL
    if not isinstance(title, str) or not title or len(title) > MAX_LABEL_CHARS:
        return REJECT_TITLE_UNUSABLE
    if CONTROL_RE.search(title):
        return REJECT_TITLE_UNUSABLE
    if not isinstance(criticality, str) or not criticality:
        return REJECT_CRITICALITY_UNUSABLE
    if len(criticality) > MAX_LABEL_CHARS or CONTROL_RE.search(criticality):
        return REJECT_CRITICALITY_UNUSABLE
    return None


def build_program(document):
    """One programme's current scope, normalized.  Deterministic, clock-free.

    Raises :class:`HackenProofScopeContractError` when scope semantics cannot be
    trusted, and :class:`HackenProofSourceError` when the document itself cannot
    be read.  A held programme and a failed fetch are different answers.
    """

    if not isinstance(document, dict):
        raise HackenProofDocumentError(
            STRUCTURAL_DOCUMENT_INVALID, "program response is not an object"
        )
    slug = _bounded_text(
        document.get("program"), label="program slug",
        reason=STRUCTURAL_PROGRAM_INVALID,
    )
    if not SLUG_RE.match(slug):
        raise HackenProofDocumentError(
            STRUCTURAL_PROGRAM_INVALID, "program slug is invalid"
        )
    title = _bounded_text(
        document.get("title"), label="program title",
        reason=STRUCTURAL_TITLE_INVALID,
    )
    scopes = document.get("scopes")
    if not isinstance(scopes, list):
        raise HackenProofDocumentError(
            STRUCTURAL_SCOPES_INVALID, "program has no scopes list"
        )
    if len(scopes) > MAX_SCOPES_PER_PROGRAM:
        raise HackenProofDocumentError(
            STRUCTURAL_SCOPES_INVALID, "program exceeds its scope bound"
        )
    status = document.get("status")
    if status is None:
        status = {}
    if not isinstance(status, dict):
        raise HackenProofDocumentError(
            STRUCTURAL_STATUS_INVALID, "program status is not an object"
        )
    downtime = status.get("downtime")
    if downtime is not None and (
        isinstance(downtime, bool) or not isinstance(downtime, (int, float))
    ):
        raise HackenProofDocumentError(
            STRUCTURAL_DOWNTIME_INVALID, "program downtime is malformed"
        )
    unending = document.get("unending_program")
    if unending is not None and not isinstance(unending, bool):
        raise HackenProofDocumentError(
            STRUCTURAL_UNENDING_INVALID, "program recurrence flag is malformed"
        )

    records = []
    rejected = {}
    seen = {}
    claimed = {}
    for entry in scopes:
        if not isinstance(entry, dict):
            raise HackenProofDocumentError(
                STRUCTURAL_SCOPES_INVALID, "scope entry is not an object"
            )
        # Scope first: a target we would have dropped for a bad label must not
        # hide a document whose scope semantics are already broken.
        scope_status = _scope_status(entry)
        target = entry.get("target")
        description = entry.get("target_description")
        entry_title = entry.get("title")
        criticality = entry.get("criticality")
        reason = _reject_reason(target, description, entry_title, criticality)
        if reason is not None:
            rejected[reason] = rejected.get(reason, 0) + 1
            continue
        asset_type = classify_target(entry_title, target)
        # The conflict is keyed on the raw target alone.  Two entries for one
        # target that disagree about scope are ambiguous however differently
        # their descriptions or labels are written, and a differing note must
        # not let the contradiction through.
        if claimed.setdefault(target, scope_status) != scope_status:
            raise HackenProofScopeContractError(HOLD_SCOPE_STATUS_CONFLICT)
        identity = (asset_type, target, description or "")
        if identity in seen:
            continue
        seen[identity] = scope_status
        record = {
            "asset_type": asset_type,
            "criticality": criticality,
            "provider_program_key": slug,
            "raw_target": target,
            "raw_target_description": description if description is not None else "",
            "record_id": record_id_for(
                slug, asset_type, scope_status, target,
                description if description is not None else "",
            ),
            "record_schema_version": RECORD_SCHEMA_VERSION,
            "scope_status": scope_status,
        }
        if set(record) != set(RECORD_FIELDS):
            raise HackenProofDocumentError(
                STRUCTURAL_SCHEMA_INVALID, "scope record schema mismatch"
            )
        records.append(record)

    records.sort(key=lambda row: row["record_id"])
    artifact = {
        "end_date": _optional_text(
            document.get("end_date"), label="end date",
            reason=STRUCTURAL_END_DATE_INVALID,
        ),
        "lifecycle_state": _optional_text(
            document.get("state"), label="lifecycle state",
            reason=STRUCTURAL_LIFECYCLE_STATE_INVALID,
        ),
        "program_schema_version": PROGRAM_SCHEMA_VERSION,
        "provider": PROVIDER,
        "provider_program_key": slug,
        "published_date": _optional_text(
            document.get("published_date"), label="published date",
            reason=STRUCTURAL_PUBLISHED_DATE_INVALID,
        ),
        # The complete raw scope array travels with the artifact: review has to
        # be able to see what the provider said, not only what we made of it.
        "raw_document_sha256": _digest(document),
        "raw_scopes": scopes,
        "records": records,
        "rejected_target_counts": {
            reason: rejected[reason] for reason in sorted(rejected)
        },
        "semantic_sha256": None,
        "source": SOURCE,
        "start_date": _optional_text(
            document.get("start_date"), label="start date",
            reason=STRUCTURAL_START_DATE_INVALID,
        ),
        "status_downtime": downtime,
        "status_name": _optional_text(
            status.get("name"), label="status name",
            reason=STRUCTURAL_STATUS_NAME_INVALID,
        ),
        "title": title,
        "unending_program": unending,
    }
    body = {
        k: v for k, v in artifact.items() if k not in SEMANTIC_EXCLUDED_FIELDS
    }
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(PROGRAM_FIELDS):
        raise HackenProofDocumentError(
            STRUCTURAL_SCHEMA_INVALID, "program artifact schema mismatch"
        )
    return artifact


def normalize_program(document):
    """CANDIDATE or HOLD.  A transport or structure failure still raises."""

    try:
        program = build_program(document)
    except HackenProofScopeContractError as exc:
        return {"decision": DECISION_HOLD, "hold_reason": exc.hold_reason,
                "program": None}
    return {"decision": DECISION_CANDIDATE, "hold_reason": None,
            "program": program}


# ------------------------------------------------------------------ discovery


def classify_public_url(url):
    """Is this public catalogue row evidence of a programme slug, or not?

    ``/<company>/<program>`` names a programme.  ``/<company>`` names one
    segment whose role the provider has not told us, and guessing that it is
    also the slug would be exactly the kind of probing this slice refuses.
    """

    if not isinstance(url, str) or len(url) > MAX_VALUE_CHARS:
        return SLUG_UNRESOLVED, None
    match = PUBLIC_URL_RE.match(url)
    if match is None:
        return SLUG_UNRESOLVED, None
    second = match.group("second")
    if second is None:
        return SLUG_UNRESOLVED, None
    if not SLUG_RE.match(second):
        return SLUG_UNRESOLVED, None
    return SLUG_EXACT, second


# ------------------------------------------------------------------------ CLI


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise HackenProofSourceError("hackenproof source arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--program-document", required=True)
    return parser


def main(argv=None):
    """Validate one saved programme document.  Fetches nothing."""

    try:
        args = build_parser().parse_args(argv)
        with open(args.program_document, "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
        outcome = normalize_program(document)
    except (HackenProofSourceError, OSError, ValueError) as exc:
        print(f"HACKENPROOF_SOURCE: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    program = outcome["program"]
    print(
        json.dumps(
            {
                "decision": outcome["decision"],
                "hold_reason": outcome["hold_reason"],
                "records": None if program is None else len(program["records"]),
                "semantic_sha256": (
                    None if program is None else program["semantic_sha256"]
                ),
            },
            sort_keys=True,
        )
    )
    return 0 if outcome["decision"] == DECISION_CANDIDATE else 4


if __name__ == "__main__":
    raise SystemExit(main())
