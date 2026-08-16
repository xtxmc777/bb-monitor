#!/usr/bin/env python3

"""First-party Intigriti source, account context, via the Researcher API.

Slice 1 read Intigriti anonymously and could see 180 programmes.  The account
catalog holds 218, and the 38 it adds are exactly the ones no anonymous view
and no public mirror will ever show us.  That is the whole reason this file
exists: it is the only source we have that sees them.

This is the primary account-visible Intigriti source.  The browser session
captured earlier is a fallback and is not used here; the anonymous source stays
independent, because the only way to keep saying "an account sees this and an
anonymous visitor does not" is to keep observing both separately.  arkadiyt is
a comparison mirror and deliberately not a dependency -- its outage is what
started all of this, and a first-party source that needs it has learned nothing.

It is still a shadow.  It accepts nothing, publishes nothing, removes nothing
and sends nothing.

Three provider signals could tell us a programme changed: the catalog row, the
activities feed, and the scope version id.  None of them is an oracle yet.  We
have not proven that every scope change raises an activity, nor that every
scope change moves the version id, and a design that assumes either one would
go quiet in exactly the way the mirror did.  So this module measures all three
against the scope digest and lets a later slice promote one on evidence.  Until
then, an activity is a *reason to look*, never a licence to stop looking.

The token never leaves memory.  It is read from a private file at the moment a
request is built, becomes an Authorization header, and appears in no artifact,
no argument vector, no log line and no exception -- transport failures are
re-raised as a closed type carrying only an exception class name, because a
urllib error string can contain the request it failed on.

Two provider details shape the failure contract.  The documented rate limit
answers **403**, the same status as a rejected token, so 403 cannot be read as
"forbidden" alone and is recorded as an ambiguous degradation rather than a
verdict.  And ``ActivityViewModel`` is declared abstract and empty in the
provider's own schema, so the activity payload's shape is measured rather than
assumed -- a seven-day window showed it carrying ``fromVersionId`` /
``toVersionId`` for scope edits and ``fromStatus`` / ``toStatus`` for status
changes, which is why the feed is a genuinely useful signal and still not a
proven one.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


CATALOG_SCHEMA_VERSION = 1
ACTIVITY_SCHEMA_VERSION = 1
SCOPE_SCHEMA_VERSION = 1

PROVIDER = "intigriti"
CONTEXT_ACCOUNT = "account"

# The documented base.  Measured working; the app.intigriti.com variant was
# never needed and is deliberately not a fallback -- an origin we did not
# validate is not a place to send a token.
API_HOST = "api.intigriti.com"
API_BASE = f"https://{API_HOST}/external/researcher"
ALLOWED_HOSTS = frozenset({API_HOST})

USER_AGENT = "bb-monitor-intigriti-account-shadow/1"
TIMEOUT_SECONDS = 30

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_PAGE_SIZE = 500
MAX_CATALOG_PROGRAMS = 5000
MAX_ACTIVITY_RECORDS = 5000
MAX_ASSETS_PER_PROGRAM = 5000
MAX_CATALOG_PAGES = 40
MAX_ACTIVITY_PAGES = 40
MAX_TEXT_CHARS = 1000
MAX_ALIAS_CHARS = 64
MAX_REJECTED_ASSETS = 50
# Asset descriptions are prose written by programme owners and are routinely
# far longer than any identifier.  They get their own, generous bound: the
# first live sample failed an entire readable programme because one description
# ran past the identifier limit, which is exactly backwards -- a verbose
# description is not an unreadable scope.
MAX_DESCRIPTION_CHARS = 20000

# The provider allows 600 GET / 5 min.  We take a small fraction of it: a
# shadow that consumes the account's whole allowance would break the account's
# real work, and there is nothing here worth that.
DEFAULT_REQUEST_BUDGET = 40

TOKEN_MIN_CHARS = 20
TOKEN_MAX_CHARS = 4096
TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]+$")

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ALIAS_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# One closed set of failure reasons.  Every one of them means the same thing to
# the state machine -- do not move anything -- but they are distinguished so a
# report can say which, and 403 is deliberately not called "forbidden".
FAIL_TRANSPORT = "TRANSPORT"
FAIL_UNAUTHORIZED = "HTTP_401_UNAUTHORIZED"
FAIL_FORBIDDEN_OR_RATE_LIMITED = "HTTP_403_FORBIDDEN_OR_RATE_LIMITED"
FAIL_HTTP_STATUS = "HTTP_STATUS"
FAIL_TOO_LARGE = "RESPONSE_EXCEEDS_BOUND"
FAIL_MALFORMED_JSON = "MALFORMED_JSON"
FAIL_SCHEMA_DRIFT = "SCHEMA_DRIFT"
FAIL_BUDGET = "REQUEST_BUDGET_EXHAUSTED"
FAIL_SECRET = "SECRET_UNUSABLE"
FAIL_PAGINATION = "PAGINATION_INCONSISTENT"
FAIL_REDIRECT = "REDIRECT_REFUSED"
FAIL_REASONS = (
    FAIL_BUDGET,
    FAIL_FORBIDDEN_OR_RATE_LIMITED,
    FAIL_HTTP_STATUS,
    FAIL_MALFORMED_JSON,
    FAIL_PAGINATION,
    FAIL_REDIRECT,
    FAIL_SCHEMA_DRIFT,
    FAIL_SECRET,
    FAIL_TOO_LARGE,
    FAIL_TRANSPORT,
    FAIL_UNAUTHORIZED,
)

SOURCE_HEALTHY = "ACCOUNT_SOURCE_HEALTHY"
SOURCE_FAILED = "ACCOUNT_SOURCE_FAILED"

# Provider vocabulary, preserved rather than translated.  Membership here is
# not validated against the provider -- an unknown value is carried verbatim,
# because the provider is allowed to add one and we are not allowed to guess.
KNOWN_CONFIDENTIALITY = ("Application", "InviteOnly", "Public", "Registered")
KNOWN_STATUSES = ("Open", "Suspended")

# Canonical in/out stays PROVISIONAL, and the reason is not that we have never
# seen an out-of-scope tier -- we have, in this API's own data -- but that the
# provider publishes no enumeration, so the set of tiers remains open.  A value
# we recognise maps; anything else is left undetermined rather than assumed.
#
# The two first-party endpoints spell the same tier differently: the anonymous
# client's table says "Out of scope", the Researcher API says "Out Of Scope".
# Same concept, two spellings, so the comparison folds case -- and the
# provider's own string is still carried verbatim beside the canonical one.
OUT_OF_SCOPE_TIER = "Out Of Scope"
IN_SCOPE_TIERS = ("Tier 1", "Tier 2", "Tier 3", "No Bounty")
SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"
SCOPE_UNDETERMINED = "undetermined"
TIER_MAPPING_PROVISIONAL = True

REJECT_MISSING_FIELD = "asset_missing_required_field"
REJECT_IDENTITY_MALFORMED = "asset_identity_malformed"
REJECT_CONTROL_CHARACTERS = "asset_endpoint_control_characters"
REJECT_VALUE_TOO_LONG = "asset_endpoint_exceeds_bound"
REJECT_REASONS = (
    REJECT_CONTROL_CHARACTERS,
    REJECT_IDENTITY_MALFORMED,
    REJECT_MISSING_FIELD,
    REJECT_VALUE_TOO_LONG,
)

# A dropped field is not a rejected asset.  The target survives -- losing a
# real in-scope target over its prose would be the worse error -- and the loss
# is counted so it is never mistaken for the provider having said nothing.
DROP_DESCRIPTION_TOO_LONG = "description_exceeds_bound"
DROP_DESCRIPTION_UNREADABLE = "description_unreadable"
DROP_REASONS = (DROP_DESCRIPTION_TOO_LONG, DROP_DESCRIPTION_UNREADABLE)

CATALOG_PROGRAM_FIELDS = (
    "confidentiality_level",
    "following",
    "handle",
    "max_bounty",
    "min_bounty",
    "name",
    "program_id",
    "status",
    "type",
)

CATALOG_FIELDS = (
    "account_alias",
    "catalog_schema_version",
    "programs",
    "provider",
    "semantic_sha256",
    "source_context",
    "source_id",
    "total_program_count",
)

# The payload fields observed over a seven-day live window, recorded so that
# drift is visible rather than inferred.  The set is descriptive, not enforced:
# an activity carrying something new must still be accepted and stored, because
# refusing an unfamiliar activity would turn a working feed into a failure.
OBSERVED_ACTIVITY_PAYLOAD_FIELDS = (
    "fromStatus",
    "fromVersionId",
    "toStatus",
    "toVersionId",
)
OBSERVED_ACTIVITY_TYPES = {
    1: "New domains version added",
    2: "New rules of engagement version added",
    3: "New program status available",
}
# The activity type whose payload names a new scope version.  Used to prioritise
# a refresh; never used to decide that other types cannot matter.
ACTIVITY_TYPE_DOMAINS_VERSION = 1

ACTIVITY_RECORD_FIELDS = (
    "activity_identity",
    "activity_payload",
    "created_at",
    "program_id",
    "type_id",
    "type_value",
)

ACTIVITY_FIELDS = (
    "account_alias",
    "activity_payload_fields",
    "activity_schema_version",
    "identity_collision_count",
    "provider",
    "records",
    "semantic_sha256",
    "source_context",
    "source_id",
    "total_activity_count",
    "window_created_since",
)

SCOPE_ASSET_FIELDS = (
    "description",
    "provider_asset_id",
    "provider_asset_type",
    "provider_tier",
    "raw_value",
    "required_skills",
    "scope_status_provisional",
)

SCOPE_FIELDS = (
    "account_alias",
    "assets",
    "confidentiality_level",
    "dropped_field_counts",
    "handle",
    "program_id",
    "provider",
    "rejected_asset_counts",
    "scope_schema_version",
    "scope_status_mapping_provisional",
    "scope_version_created_at",
    "scope_version_id",
    "semantic_sha256",
    "source_context",
    "source_id",
    "status",
)


class IntigritiAccountError(ValueError):
    """One closed failure type.  A failure is never an empty success.

    ``reason`` is one of FAIL_REASONS.  The message never carries a URL, a
    header, a token or a provider identity -- it is written to be safe to log.
    """

    def __init__(self, reason, detail=""):
        if reason not in FAIL_REASONS:
            raise ValueError("unsupported failure reason")
        self.reason = reason
        super().__init__(f"{reason}: {detail}" if detail else reason)


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(body):
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


# --------------------------------------------------------------------- secret


DEFAULT_TOKEN_PATH = os.path.expanduser(
    "~/.config/bb-monitor/secrets/intigriti-researcher-pat"
)


def load_token(path=None):
    """Read the PAT from its private file, at the moment it is needed.

    Never accepted from an argument vector or an environment variable: both are
    world-readable on this host through /proc.  The value is returned to the
    caller that immediately builds a header from it and is not retained here.
    """

    location = path or DEFAULT_TOKEN_PATH
    try:
        with open(location, "rb") as handle:
            raw = handle.read(TOKEN_MAX_CHARS + 1)
    except OSError:
        raise IntigritiAccountError(FAIL_SECRET, "token file unreadable") from None
    if len(raw) > TOKEN_MAX_CHARS:
        raise IntigritiAccountError(FAIL_SECRET, "token exceeds its bound")
    try:
        token = raw.decode("ascii").strip()
    except UnicodeError:
        raise IntigritiAccountError(FAIL_SECRET, "token is not ascii") from None
    if not TOKEN_MIN_CHARS <= len(token) <= TOKEN_MAX_CHARS:
        raise IntigritiAccountError(FAIL_SECRET, "token length is implausible")
    if not TOKEN_RE.match(token):
        raise IntigritiAccountError(FAIL_SECRET, "token has unexpected characters")
    return token


def authorization_header(token):
    """Bearer, measured working against the documented base.

    The provider's Configuration page still describes HTTP Basic; the
    Authentication page describes Bearer, and Bearer is what answered 200.  We
    implement the one we observed and do not fall back to the other, because a
    fallback would send the token twice, in two encodings, on a failure path.
    """

    if not isinstance(token, str) or not TOKEN_RE.match(token or ""):
        raise IntigritiAccountError(FAIL_SECRET, "token is unusable")
    return f"Bearer {token}"


# ------------------------------------------------------------------- transport


class RequestBudget:
    """An explicit, hard ceiling on provider requests for one run.

    The provider's allowance is shared with the account's real use of the
    platform, so the shadow takes a small, declared slice of it and stops --
    rather than discovering the limit by being refused.
    """

    def __init__(self, limit=DEFAULT_REQUEST_BUDGET):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise IntigritiAccountError(FAIL_BUDGET, "budget is not a count")
        self.limit = limit
        self.spent = 0

    def remaining(self):
        return self.limit - self.spent

    def take(self):
        if self.spent >= self.limit:
            raise IntigritiAccountError(FAIL_BUDGET, "run budget is exhausted")
        self.spent += 1
        return self.spent


def _assert_allowed(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise IntigritiAccountError(FAIL_TRANSPORT, "endpoint is not https")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise IntigritiAccountError(FAIL_TRANSPORT, "endpoint host is not allowed")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect carries the Authorization header to an origin we did not
    review.  Refuse it rather than follow it."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _default_transport(url, *, header, timeout=TIMEOUT_SECONDS,
                       maximum=MAX_RESPONSE_BYTES):
    _assert_allowed(url)
    request = urllib.request.Request(
        url, method="GET",
        headers={
            "Accept": "application/json",
            "Authorization": header,
            "User-Agent": USER_AGENT,
        },
    )
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            if response.geturl() != url:
                raise IntigritiAccountError(FAIL_REDIRECT, "request was redirected")
            return response.status, response.read(maximum + 1)
    except urllib.error.HTTPError as exc:
        body = exc.read(maximum + 1)
        return exc.code, body


def _get(url, *, token, transport, budget, maximum=MAX_RESPONSE_BYTES):
    """One request.  Budget first, then the call, then a closed failure type."""

    budget.take()
    call = transport if transport is not None else _default_transport
    try:
        status, payload = call(
            url, header=authorization_header(token), maximum=maximum
        )
    except IntigritiAccountError:
        raise
    except Exception as exc:
        # The exception's own text can echo the request, which carries the
        # Authorization header in some stacks.  Keep the class name only, and
        # suppress the cause so no traceback re-attaches the original message.
        raise IntigritiAccountError(
            FAIL_TRANSPORT, type(exc).__name__
        ) from None
    return status, payload


def _read_json(status, payload, *, maximum=MAX_RESPONSE_BYTES):
    if status == 401:
        raise IntigritiAccountError(FAIL_UNAUTHORIZED, "token was rejected")
    if status == 403:
        # The provider documents 403 for BOTH a forbidden request and exceeding
        # the read rate limit.  Without distinguishing evidence this is one
        # ambiguous degradation, never a verdict about the token.
        raise IntigritiAccountError(
            FAIL_FORBIDDEN_OR_RATE_LIMITED,
            "403 is ambiguous between forbidden and rate limited",
        )
    if not isinstance(status, int) or status != 200:
        raise IntigritiAccountError(FAIL_HTTP_STATUS, f"status {status}")
    if not isinstance(payload, (bytes, bytearray)):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "response is not bytes")
    if len(payload) > maximum:
        raise IntigritiAccountError(FAIL_TOO_LARGE, "response exceeds its bound")
    try:
        document = json.loads(bytes(payload).decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError):
        raise IntigritiAccountError(
            FAIL_MALFORMED_JSON, "response is not strict JSON"
        ) from None
    if not isinstance(document, dict):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "response is not an object")
    return document


# ------------------------------------------------------------------- identity


def canonical_program_key(program_id):
    """One programme, one key, whichever context saw it.

    Deliberately identical to the anonymous source's key and to the identity
    the mirror uses, so the three views join on the provider's own UUID and
    never on display text.
    """

    if not isinstance(program_id, str) or not UUID_RE.match(program_id):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "program identity malformed")
    return f"{PROVIDER}:{program_id}"


def source_id(account_alias):
    """The alias identifies the *source*.  It never enters a programme key."""

    if not isinstance(account_alias, str) or not ALIAS_RE.match(account_alias or ""):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "account alias is invalid")
    return f"{PROVIDER}:{CONTEXT_ACCOUNT}:{account_alias}"


def _text(value, *, maximum=MAX_TEXT_CHARS, required=True):
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "field is not text")
    if required and not value:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "field is empty")
    if len(value) > maximum:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "field exceeds its bound")
    if CONTROL_RE.search(value):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "field has control characters")
    return value


def _enumeration_value(node, *, required=True):
    """The provider's ``{id, value}`` pair, carried as its value string.

    Membership is not checked.  A value we have never seen is preserved, not
    rejected: the provider may add one, and refusing it would turn a catalog we
    could read into a source failure.
    """

    if node is None and not required:
        return None
    if not isinstance(node, dict):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "enumeration is not an object")
    return _text(node.get("value"))


def _integer(value, *, required=True):
    if value is None and not required:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "field is not an integer")
    return value


def _number(value):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "field is not a number")
    return value


# -------------------------------------------------------------------- catalog


def _bounty(node):
    """``minBounty``/``maxBounty`` are money objects on this API."""

    if node is None:
        return None
    if isinstance(node, (int, float)) and not isinstance(node, bool):
        return {"currency": None, "value": node}
    if not isinstance(node, dict):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "bounty is not an object")
    return {
        "currency": _text(node.get("currency"), maximum=16, required=False),
        "value": _number(node.get("value")),
    }


def build_catalog_program(record, *, label):
    program_id = record.get("id")
    if not isinstance(program_id, str) or not UUID_RE.match(program_id):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, f"{label} identity malformed")
    following = record.get("following")
    if not isinstance(following, bool):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, f"{label} following malformed")
    program = {
        "confidentiality_level": _enumeration_value(
            record.get("confidentialityLevel")
        ),
        "following": following,
        "handle": _text(record.get("handle"), maximum=MAX_ALIAS_CHARS),
        "max_bounty": _bounty(record.get("maxBounty")),
        "min_bounty": _bounty(record.get("minBounty")),
        "name": _text(record.get("name")),
        "program_id": program_id,
        "status": _enumeration_value(record.get("status")),
        "type": _enumeration_value(record.get("type")),
    }
    if set(program) != set(CATALOG_PROGRAM_FIELDS):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog program schema")
    return program


def build_catalog(pages, *, account_alias):
    """One versioned, bounded, deterministic catalog artifact.

    ``pages`` is every page the client read, in order.  The count the provider
    declared is checked against what it actually delivered: a catalog short of
    its own ``maxCount`` is a pagination failure, not a smaller account -- and
    an account that silently shrank is exactly the shape of a missed programme.
    """

    if not isinstance(pages, list) or not pages:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog has no pages")
    declared = None
    programs = []
    seen = set()
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog page malformed")
        count = _integer(page.get("maxCount"))
        if count < 0 or count > MAX_CATALOG_PROGRAMS:
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog count implausible")
        if declared is None:
            declared = count
        elif count != declared:
            # The total moved underneath the pagination.  We cannot tell a page
            # we missed from a page that moved, so we do not keep either.
            raise IntigritiAccountError(
                FAIL_PAGINATION, "declared count changed between pages"
            )
        records = page.get("records")
        if not isinstance(records, list):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog page has no records")
        for offset, record in enumerate(records):
            if not isinstance(record, dict):
                raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog record malformed")
            program = build_catalog_program(
                record, label=f"catalog page[{index}] record[{offset}]"
            )
            if program["program_id"] in seen:
                # Two rows for one programme make every count downstream a
                # guess.  Refuse the catalog rather than pick a row.
                raise IntigritiAccountError(
                    FAIL_PAGINATION, "catalog repeats a program identity"
                )
            seen.add(program["program_id"])
            programs.append(program)
    if len(programs) != declared:
        raise IntigritiAccountError(
            FAIL_PAGINATION, "delivered program count differs from declared"
        )
    if len(programs) > MAX_CATALOG_PROGRAMS:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog exceeds its bound")
    if not programs:
        # An account with no programmes is indistinguishable from an account we
        # failed to read.  Refuse to publish the ambiguity.
        raise IntigritiAccountError(
            FAIL_SCHEMA_DRIFT, "an empty catalog is not a successful catalog"
        )

    programs.sort(key=lambda row: row["program_id"])
    artifact = {
        "account_alias": account_alias,
        "catalog_schema_version": CATALOG_SCHEMA_VERSION,
        "programs": programs,
        "provider": PROVIDER,
        "semantic_sha256": None,
        "source_context": CONTEXT_ACCOUNT,
        "source_id": source_id(account_alias),
        "total_program_count": len(programs),
    }
    body = {k: v for k, v in artifact.items() if k != "semantic_sha256"}
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(CATALOG_FIELDS):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog artifact schema")
    return artifact


def catalog_url(*, limit, offset):
    if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog paging is invalid")
    query = urllib.parse.urlencode({"limit": limit, "offset": offset})
    return _assert_allowed(f"{API_BASE}/v1/programs?{query}")


def fetch_catalog(*, account_alias, token, transport=None, budget=None,
                  limit=MAX_PAGE_SIZE):
    """Read every page of the account catalog.

    The account fits in one page today.  Paginating anyway is not speculation:
    the account is expected to grow, and a client that only ever reads the
    first page would answer a truncated catalog as a complete one -- silently
    losing programmes at exactly the moment there are more of them.
    """

    budget = budget if budget is not None else RequestBudget()
    pages = []
    offset = 0
    while True:
        if len(pages) >= MAX_CATALOG_PAGES:
            raise IntigritiAccountError(FAIL_PAGINATION, "catalog page bound reached")
        status, payload = _get(
            catalog_url(limit=limit, offset=offset),
            token=token, transport=transport, budget=budget,
        )
        page = _read_json(status, payload)
        pages.append(page)
        declared = _integer(page.get("maxCount"))
        records = page.get("records")
        if not isinstance(records, list):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "catalog page has no records")
        offset += len(records)
        if offset >= declared:
            break
        if not records:
            # More was declared than delivered and the provider has stopped
            # delivering.  Looping would spin; accepting would truncate.
            raise IntigritiAccountError(
                FAIL_PAGINATION, "catalog page was empty before the declared count"
            )
    return build_catalog(pages, account_alias=account_alias)


# ----------------------------------------------------------------- activities


def activity_identity(record):
    """A deterministic identity for one activity, from provider fields only.

    The provider gives activities no id of their own, so one is derived.  Two
    fields are deliberately excluded.  ``following`` describes the reader, not
    the event -- start following a programme and every one of its historical
    activities would change identity and re-appear as new.  And ``createdAt``
    alone is not an identity: several activities can share a second, which is
    why the whole payload participates.

    The payload is included verbatim and canonically, because its shape is
    declared abstract by the provider and we do not know which of its fields
    carry meaning.
    """

    if not isinstance(record, dict):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity is not an object")
    body = {
        "activity_payload": record["activity_payload"],
        "created_at": record["created_at"],
        "program_id": record["program_id"],
        "type_id": record["type_id"],
        "type_value": record["type_value"],
    }
    return _digest(body)


def _payload(node):
    """Carry the abstract activity payload verbatim, bounded, JSON-safe."""

    if node is None:
        return None
    if isinstance(node, (str, int, float, bool)):
        if isinstance(node, str):
            return _text(node, required=False)
        return node
    if isinstance(node, list):
        if len(node) > MAX_ACTIVITY_RECORDS:
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity payload too long")
        return [_payload(item) for item in node]
    if isinstance(node, dict):
        if len(node) > 100:
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity payload too wide")
        return {
            _text(key, maximum=100): _payload(value)
            for key, value in sorted(node.items())
        }
    raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity payload is unsupported")


def build_activity_record(record, *, label):
    program_id = record.get("programId")
    if not isinstance(program_id, str) or not UUID_RE.match(program_id):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, f"{label} identity malformed")
    type_node = record.get("type")
    if not isinstance(type_node, dict):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, f"{label} has no type")
    built = {
        "activity_identity": None,
        "activity_payload": _payload(record.get("activity")),
        "created_at": _integer(record.get("createdAt")),
        "program_id": program_id,
        "type_id": _integer(type_node.get("id")),
        "type_value": _text(type_node.get("value")),
    }
    built["activity_identity"] = activity_identity(built)
    if set(built) != set(ACTIVITY_RECORD_FIELDS):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity record schema")
    return built


def build_activities(pages, *, account_alias, created_since):
    """One activity window, deterministic and clock-free.

    Identity collisions are counted, not resolved.  If two genuinely distinct
    activities hash alike, the honest consequence is a possible duplicate
    downstream, which is the trade we have taken everywhere else: a duplicate
    alert is noise, a suppressed one is a missed scope change.
    """

    if not isinstance(pages, list) or not pages:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activities have no pages")
    declared = None
    records = []
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity page malformed")
        count = _integer(page.get("maxCount"))
        if count < 0 or count > MAX_ACTIVITY_RECORDS:
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity count implausible")
        if declared is None:
            declared = count
        elif count != declared:
            raise IntigritiAccountError(
                FAIL_PAGINATION, "declared activity count changed between pages"
            )
        rows = page.get("records")
        if not isinstance(rows, list):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity page has no records")
        for offset, row in enumerate(rows):
            records.append(
                build_activity_record(
                    row, label=f"activity page[{index}] record[{offset}]"
                )
            )
    if len(records) != declared:
        raise IntigritiAccountError(
            FAIL_PAGINATION, "delivered activity count differs from declared"
        )
    if len(records) > MAX_ACTIVITY_RECORDS:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activities exceed their bound")

    # An empty window IS a valid answer here, unlike an empty catalog: "nothing
    # happened since" is a real state the provider can be in, and the request
    # that produced it succeeded.
    identities = {}
    for record in records:
        key = record["activity_identity"]
        identities[key] = identities.get(key, 0) + 1
    collisions = sum(count - 1 for count in identities.values())

    fields = set()
    for record in records:
        payload = record["activity_payload"]
        if isinstance(payload, dict):
            fields.update(payload)

    records.sort(
        key=lambda row: (row["created_at"], row["program_id"],
                         row["activity_identity"])
    )
    artifact = {
        "account_alias": account_alias,
        # What the abstract payload actually contained, so drift is visible.
        "activity_payload_fields": sorted(fields),
        "activity_schema_version": ACTIVITY_SCHEMA_VERSION,
        "identity_collision_count": collisions,
        "provider": PROVIDER,
        "records": records,
        "semantic_sha256": None,
        "source_context": CONTEXT_ACCOUNT,
        "source_id": source_id(account_alias),
        "total_activity_count": len(records),
        "window_created_since": created_since,
    }
    body = {k: v for k, v in artifact.items() if k != "semantic_sha256"}
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(ACTIVITY_FIELDS):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity artifact schema")
    return artifact


def activities_url(*, created_since, limit, offset):
    if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity paging is invalid")
    query = {"limit": limit, "offset": offset}
    if created_since is not None:
        if isinstance(created_since, bool) or not isinstance(created_since, int):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "createdSince is not epoch")
        if created_since < 0:
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "createdSince is negative")
        query["createdSince"] = created_since
    return _assert_allowed(
        f"{API_BASE}/v1/programs/activities?{urllib.parse.urlencode(query)}"
    )


def fetch_activities(*, account_alias, token, created_since=None, transport=None,
                     budget=None, limit=MAX_PAGE_SIZE):
    budget = budget if budget is not None else RequestBudget()
    pages = []
    offset = 0
    while True:
        if len(pages) >= MAX_ACTIVITY_PAGES:
            raise IntigritiAccountError(FAIL_PAGINATION, "activity page bound reached")
        status, payload = _get(
            activities_url(created_since=created_since, limit=limit, offset=offset),
            token=token, transport=transport, budget=budget,
        )
        page = _read_json(status, payload)
        pages.append(page)
        declared = _integer(page.get("maxCount"))
        rows = page.get("records")
        if not isinstance(rows, list):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "activity page has no records")
        offset += len(rows)
        if offset >= declared:
            break
        if not rows:
            raise IntigritiAccountError(
                FAIL_PAGINATION, "activity page was empty before the declared count"
            )
    return build_activities(
        pages, account_alias=account_alias, created_since=created_since
    )


# ---------------------------------------------------------------------- scope


def _skills(node):
    if node is None:
        return []
    if not isinstance(node, list):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "skills are not a list")
    names = []
    for item in node:
        if not isinstance(item, dict):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "skill is not an object")
        names.append(_text(item.get("name"), maximum=200))
    return sorted(names)


def provisional_scope_status(tier):
    """Provider tier -> canonical in/out, as a hypothesis, not a translation.

    A tier we recognise maps.  A tier we do not recognise is left
    ``undetermined`` and never assumed to be in scope -- an unrecognised tier
    quietly counted as in-scope is how a monitor starts reporting targets that
    are not targets, and the first live sample proved the risk is real: the API
    spells it ``Out Of Scope`` where the anonymous client's table says ``Out of
    scope``, so an exact match would have silently mislabelled eight assets.
    """

    if not isinstance(tier, str):
        return SCOPE_UNDETERMINED
    folded = tier.strip().casefold()
    if folded == OUT_OF_SCOPE_TIER.casefold():
        return SCOPE_OUT
    if folded in {value.casefold() for value in IN_SCOPE_TIERS}:
        return SCOPE_IN
    return SCOPE_UNDETERMINED


def build_scope(document, *, program_id, account_alias):
    """One programme's scope, in the provider's own vocabulary.

    A malformed asset is dropped and counted; it is never repaired into a value
    the provider did not say, and too many of them fail the programme rather
    than quietly shrink it.  A document we cannot read fails outright, because
    a scope we could not parse is not an empty scope -- but a programme whose
    scope is genuinely empty is a real state and is kept.
    """

    if not isinstance(program_id, str) or not UUID_RE.match(program_id):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "program identity malformed")
    identity = document.get("id")
    if identity != program_id:
        # The body must describe the programme we asked for.  Anything else is
        # a mix-up we must not persist under the requested identity.
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "program body identity differs")
    version = document.get("domains")
    if not isinstance(version, dict):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "program has no scope version")
    version_id = version.get("id")
    if not isinstance(version_id, str) or not UUID_RE.match(version_id):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "scope version id malformed")
    content = version.get("content")
    if not isinstance(content, list):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "scope version has no content")
    if len(content) > MAX_ASSETS_PER_PROGRAM:
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "scope exceeds its asset bound")

    assets = []
    rejected = {}
    dropped = {}
    by_identity = {}
    by_value = {}
    for entry in content:
        if not isinstance(entry, dict):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "scope asset is not an object")
        asset_id = entry.get("id")
        endpoint = entry.get("endpoint")
        reason = None
        if not isinstance(asset_id, str) or not UUID_RE.match(asset_id or ""):
            reason = REJECT_IDENTITY_MALFORMED
        elif not isinstance(endpoint, str) or not endpoint:
            reason = REJECT_MISSING_FIELD
        elif len(endpoint) > MAX_TEXT_CHARS:
            reason = REJECT_VALUE_TOO_LONG
        elif CONTROL_RE.search(endpoint):
            reason = REJECT_CONTROL_CHARACTERS
        if reason is not None:
            rejected[reason] = rejected.get(reason, 0) + 1
            continue

        asset_type = _enumeration_value(entry.get("type"), required=False)
        tier = _enumeration_value(entry.get("tier"), required=False)
        description = entry.get("description")
        if description is not None:
            if not isinstance(description, str) or CONTROL_RE.search(description):
                dropped[DROP_DESCRIPTION_UNREADABLE] = (
                    dropped.get(DROP_DESCRIPTION_UNREADABLE, 0) + 1
                )
                description = None
            elif len(description) > MAX_DESCRIPTION_CHARS:
                dropped[DROP_DESCRIPTION_TOO_LONG] = (
                    dropped.get(DROP_DESCRIPTION_TOO_LONG, 0) + 1
                )
                description = None
        asset = {
            "description": description,
            "provider_asset_id": asset_id,
            "provider_asset_type": asset_type,
            "provider_tier": tier,
            "raw_value": endpoint,
            "required_skills": _skills(entry.get("requiredSkills")),
            "scope_status_provisional": provisional_scope_status(tier),
        }
        if set(asset) != set(SCOPE_ASSET_FIELDS):
            raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "scope asset schema")

        previous = by_identity.get(asset_id)
        if previous is not None:
            if previous != asset:
                # One provider asset id described two different ways.  Which is
                # current is unknowable from here, so the programme fails.
                raise IntigritiAccountError(
                    FAIL_SCHEMA_DRIFT, "program describes one asset id two ways"
                )
            continue
        key = (asset_type, endpoint)
        if key in by_value and by_value[key] != asset["scope_status_provisional"]:
            raise IntigritiAccountError(
                FAIL_SCHEMA_DRIFT, "program claims one asset both in and out of scope"
            )
        by_identity[asset_id] = asset
        by_value[key] = asset["scope_status_provisional"]
        assets.append(asset)

    if sum(rejected.values()) > MAX_REJECTED_ASSETS:
        # Past this many, the document is not a scope with a bad row in it.
        raise IntigritiAccountError(
            FAIL_SCHEMA_DRIFT, "rejected asset count exceeds its bound"
        )

    assets.sort(key=lambda row: row["provider_asset_id"])
    artifact = {
        "account_alias": account_alias,
        "assets": assets,
        "confidentiality_level": _enumeration_value(
            document.get("confidentialityLevel"), required=False
        ),
        "dropped_field_counts": {
            reason: dropped[reason] for reason in sorted(dropped)
        },
        "handle": _text(document.get("handle"), maximum=MAX_ALIAS_CHARS,
                        required=False),
        "program_id": program_id,
        "provider": PROVIDER,
        "rejected_asset_counts": {
            reason: rejected[reason] for reason in sorted(rejected)
        },
        "scope_schema_version": SCOPE_SCHEMA_VERSION,
        # Stated in the artifact itself so no consumer can read the canonical
        # column as settled while the mapping is still a hypothesis.
        "scope_status_mapping_provisional": TIER_MAPPING_PROVISIONAL,
        "scope_version_created_at": _integer(version.get("createdAt"),
                                             required=False),
        "scope_version_id": version_id,
        "semantic_sha256": None,
        "source_context": CONTEXT_ACCOUNT,
        "source_id": source_id(account_alias),
        "status": _enumeration_value(document.get("status"), required=False),
    }
    body = {k: v for k, v in artifact.items() if k != "semantic_sha256"}
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(SCOPE_FIELDS):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "scope artifact schema")
    return artifact


def scope_url(program_id):
    """The identity is re-matched here, not only where it was produced."""

    if not isinstance(program_id, str) or not UUID_RE.match(program_id or ""):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "program identity malformed")
    return _assert_allowed(f"{API_BASE}/v1/programs/{program_id}")


def fetch_scope(program_id, *, account_alias, token, transport=None, budget=None):
    budget = budget if budget is not None else RequestBudget()
    status, payload = _get(
        scope_url(program_id), token=token, transport=transport, budget=budget
    )
    return build_scope(
        _read_json(status, payload),
        program_id=program_id, account_alias=account_alias,
    )


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise IntigritiAccountError(FAIL_SCHEMA_DRIFT, "arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--catalog", required=True)
    parser.add_argument("--account-alias", required=True)
    return parser


def main(argv=None):
    """Validate one saved catalog page set offline.  Fetches nothing."""

    try:
        args = build_parser().parse_args(argv)
        with open(args.catalog, "rb") as handle:
            document = json.loads(handle.read().decode("utf-8"))
        pages = document if isinstance(document, list) else [document]
        artifact = build_catalog(pages, account_alias=args.account_alias)
    except (IntigritiAccountError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", FAIL_SCHEMA_DRIFT)
        print(f"INTIGRITI_ACCOUNT: {SOURCE_FAILED} ({reason})", file=sys.stderr)
        return 3
    print(
        json.dumps(
            {
                "programs": artifact["total_program_count"],
                "semantic_sha256": artifact["semantic_sha256"],
                "source_id": artifact["source_id"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
