#!/usr/bin/env python3

"""First-party Intigriti source, anonymous context, shadow only (2A-2e.1).

The arkadiyt outage proved that one third-party publisher standing between us
and four platforms is a single point of failure, and the heartbeat sentinel we
built in response only reports whether that publisher is alive -- not whether
Intigriti changed.  This reads Intigriti directly so that question can
eventually be answered without asking anybody's mirror.

It is a shadow.  It accepts nothing, publishes nothing, removes nothing and
sends nothing; the mirror remains the production input for Intigriti and this
module cannot affect it.

Two axes run through this file and must not be collapsed.  The *observation
context* is how we looked -- anonymous, or as an authenticated account -- and is
a property of the source.  The *confidentiality level* is Intigriti's own class
for a programme and is a property of the programme.  The anonymous catalog holds
160 ``public`` and 20 ``application`` programmes today, so "what an anonymous
visitor sees" and "what the provider calls public" are already different sets,
and naming this source after either one would be wrong.

The provider's enumeration also contains ``registered``, of which the anonymous
catalog currently returns none.  That is the whole claim: a declared class,
absent from this view.  Whether an authenticated catalog contains such
programmes, and whether login is the only reason they would appear, is not
something this module has observed.

Two endpoints, both first-party, both fixed in code.  The catalog
is Intigriti's own Algolia index and answers the whole programme list in one
request; the scope endpoint answers one programme.  Neither is given a URL from
outside: hosts are a static allowlist and every substituted value is re-matched
here, so no provider response can turn into a request.  Asset values that
happen to look like URLs are data and are never fetched.

The provider's own vocabulary is preserved rather than translated.  Intigriti
speaks in ``typeId`` and ``bountyTierId``; the toolkit's normalizer speaks in
canonical asset types and was written against the mirror's already-derived
shape.  Forcing one into the other here would either mislabel first-party data
as the mirror's or require a toolkit change that has not been reviewed, so this
slice keeps what Intigriti actually said and leaves canonicalization to a later,
reviewed schema variant.  That also makes the change signal independent of our
own canonicalization, which is exactly the property the incident needs.

A malformed target does not destroy a programme.  It is dropped and counted, in
the same shape the Bugcrowd authenticated collector settled on -- never
sanitized into a new identity.  A document whose own structure is ambiguous is a
different matter and fails the programme outright, because a scope we cannot
read is not an empty scope.  Nor is a fetch failure, a parse failure or schema
drift: those are failures, and an empty successful programme is something else.
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


CATALOG_SCHEMA_VERSION = 1
SCOPE_SCHEMA_VERSION = 1

PROVIDER = "intigriti"

# Axis one: how we looked.  A property of the source, never of the programme.
CONTEXT_ANONYMOUS = "anonymous"
CONTEXT_ACCOUNT = "account"
CONTEXTS = (CONTEXT_ACCOUNT, CONTEXT_ANONYMOUS)
SOURCE = "intigriti-anonymous"

# Presence, in terms of the contexts that witnessed a programme -- and nothing
# else.  ACCOUNT_ONLY says an account view held it and a healthy anonymous view
# did not; it says nothing about which class the provider assigned it.  The rule
# is the one Bugcrowd reconciliation had to learn: absence needs a healthy
# witness, and our own failure is not the provider's silence.
PRESENCE_BOTH = "ANON_AND_ACCOUNT"
PRESENCE_ANON_ONLY = "ANON_ONLY"
PRESENCE_ACCOUNT_ONLY = "ACCOUNT_ONLY"
PRESENCE_UNRESOLVED = "UNRESOLVED"
PRESENCES = (
    PRESENCE_ACCOUNT_ONLY,
    PRESENCE_ANON_ONLY,
    PRESENCE_BOTH,
    PRESENCE_UNRESOLVED,
)

HEALTH_OK = "HEALTHY"
HEALTH_UNUSABLE = "UNUSABLE"

# Axis two: the provider's own class for a programme, carried per programme and
# never folded into presence.  Declared in the provider's enumeration; the
# anonymous catalog currently returns none of this one, which is all we know.
REGISTERED_CONFIDENTIALITY = "registered"

# Static allowlist.  Nothing outside these two hosts is ever requested, and no
# host is ever taken from a response.
CATALOG_HOST = "aazuksyar4-dsn.algolia.net"
PROGRAM_HOST = "app.intigriti.com"
ALLOWED_HOSTS = frozenset({CATALOG_HOST, PROGRAM_HOST})

CATALOG_URL = (
    f"https://{CATALOG_HOST}/1/indexes/*/queries"
    "?x-algolia-api-key=70d8a3400477311f27ce002ec953aeb0"
    "&x-algolia-application-id=AAZUKSYAR4"
)
CATALOG_INDEX = "programs_prod"
PROGRAM_URL_TEMPLATE = (
    f"https://{PROGRAM_HOST}/api/core/public/programs/{{company}}/{{handle}}"
)

USER_AGENT = "bb-monitor-intigriti-shadow/1"
TIMEOUT_SECONDS = 30
MAX_CATALOG_BYTES = 8 * 1024 * 1024
MAX_PROGRAM_BYTES = 32 * 1024 * 1024
MAX_CATALOG_HITS = 5000
MAX_ASSETS_PER_PROGRAM = 5000
MAX_VALUE_CHARS = 1000
MAX_HANDLE_CHARS = 100

# Intigriti's own enumerations, read from the provider's public client.  The
# names are the provider's; the mapping is not ours to invent.
STATUSES = ("_", "wizard", "draft", "open", "suspended", "closing", "closed",
            "archived")
CONFIDENTIALITY = ("_", "inviteonly", "application", "registered", "public")
ASSET_TYPES = ("_", "url", "android", "ios", "iprange", "device", "other",
               "wildcard")
TIERS = ("", "No Bounty", "Tier 3", "Tier 2", "Tier 1", "Out of scope")
OUT_OF_SCOPE_TIER = "Out of scope"

SCOPE_IN = "in_scope"
SCOPE_OUT = "out_of_scope"

REJECT_MISSING_FIELD = "asset_missing_required_field"
REJECT_UNKNOWN_TYPE = "asset_type_id_unknown"
REJECT_UNKNOWN_TIER = "asset_bounty_tier_unknown"
REJECT_CONTROL_CHARACTERS = "asset_value_control_characters"
REJECT_VALUE_TOO_LONG = "asset_value_exceeds_bound"
REJECT_REASONS = (
    REJECT_CONTROL_CHARACTERS,
    REJECT_MISSING_FIELD,
    REJECT_UNKNOWN_TIER,
    REJECT_UNKNOWN_TYPE,
    REJECT_VALUE_TOO_LONG,
)

HANDLE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,100}$")
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

CATALOG_PROGRAM_FIELDS = (
    "company_handle",
    "confidentiality_level",
    "handle",
    "last_updated_at",
    "max_bounty",
    "min_bounty",
    "name",
    "program_id",
    "program_type",
    "status",
    "tac_required",
    "two_factor_required",
)

CATALOG_FIELDS = (
    "catalog_schema_version",
    "programs",
    "provider",
    "semantic_sha256",
    "source",
    "total_program_count",
)

SCOPE_ASSET_FIELDS = (
    "provider_asset_type",
    "raw_value",
    "scope_status",
)

SCOPE_FIELDS = (
    "assets",
    "company_handle",
    "handle",
    "program_id",
    "provider",
    "rejected_asset_counts",
    "revision_created_at",
    "revision_count",
    "scope_schema_version",
    "semantic_sha256",
    "source",
)


class IntigritiSourceError(ValueError):
    """One closed failure type.  A failure is never an empty success."""


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _digest(body):
    return hashlib.sha256(_canonical_bytes(body)).hexdigest()


# ------------------------------------------------------------------ transport


def _assert_allowed(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise IntigritiSourceError("first-party endpoint is not https")
    if parsed.hostname not in ALLOWED_HOSTS:
        raise IntigritiSourceError("first-party endpoint host is not allowed")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an origin change we did not review.  Refuse it."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _default_transport(url, *, body=None, timeout=TIMEOUT_SECONDS, maximum):
    _assert_allowed(url)
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    data = None
    if body is not None:
        data = _canonical_bytes(body)
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url, data=data, method="POST" if data else "GET", headers=headers
    )
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        if response.geturl() != url:
            raise IntigritiSourceError("first-party request was redirected")
        return response.status, response.read(maximum + 1)


def _call(transport, url, *, maximum, body=None, label):
    """Every transport failure becomes one closed type.  A failure is a failure."""

    call = transport if transport is not None else _default_transport
    try:
        if body is None:
            return call(url, maximum=maximum)
        return call(url, body=body, maximum=maximum)
    except IntigritiSourceError:
        raise
    except Exception as exc:
        raise IntigritiSourceError(
            f"{label} transport failed ({type(exc).__name__})"
        ) from None


def _read_json(status, payload, *, maximum, label):
    if not isinstance(status, int) or status != 200:
        raise IntigritiSourceError(f"{label} answered with status {status}")
    if not isinstance(payload, (bytes, bytearray)):
        raise IntigritiSourceError(f"{label} response is not bytes")
    if len(payload) > maximum:
        raise IntigritiSourceError(f"{label} response exceeds its bound")
    try:
        document = json.loads(bytes(payload).decode("utf-8", errors="strict"))
    except (UnicodeError, ValueError) as exc:
        raise IntigritiSourceError(f"{label} response is not strict JSON") from exc
    if not isinstance(document, dict):
        raise IntigritiSourceError(f"{label} response is not an object")
    return document


# -------------------------------------------------------------------- catalog


def _bounded_text(value, *, label, maximum=MAX_VALUE_CHARS):
    if not isinstance(value, str) or not value:
        raise IntigritiSourceError(f"{label} is missing")
    if len(value) > maximum:
        raise IntigritiSourceError(f"{label} exceeds its bound")
    if CONTROL_RE.search(value):
        raise IntigritiSourceError(f"{label} contains control characters")
    return value


def _enumerated(index, table, *, label):
    if isinstance(index, bool) or not isinstance(index, int):
        raise IntigritiSourceError(f"{label} is not an index")
    if not 0 <= index < len(table):
        raise IntigritiSourceError(f"{label} is outside its enumeration")
    return table[index]


def build_catalog(document):
    """One versioned, bounded catalog artifact.  Deterministic, clock-free."""

    results = document.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise IntigritiSourceError("catalog response has no single result")
    result = results[0]
    if not isinstance(result, dict):
        raise IntigritiSourceError("catalog result is not an object")
    if result.get("index") != CATALOG_INDEX:
        raise IntigritiSourceError("catalog result is of another index")
    hits = result.get("hits")
    if not isinstance(hits, list):
        raise IntigritiSourceError("catalog result has no hits")
    if len(hits) > MAX_CATALOG_HITS:
        raise IntigritiSourceError("catalog exceeds its program bound")
    pages = result.get("nbPages")
    if isinstance(pages, int) and pages > 1:
        # A partial catalog is not a catalog: presence answers derived from it
        # would silently omit whatever the later pages hold.
        raise IntigritiSourceError("catalog did not fit in one page")

    programs = []
    seen = set()
    for index, hit in enumerate(hits):
        label = f"catalog hit[{index}]"
        if not isinstance(hit, dict):
            raise IntigritiSourceError(f"{label} is not an object")
        program_id = hit.get("programId")
        if not isinstance(program_id, str) or not UUID_RE.match(program_id):
            raise IntigritiSourceError(f"{label} identity is malformed")
        if program_id in seen:
            raise IntigritiSourceError("catalog repeats a program identity")
        seen.add(program_id)
        updated = hit.get("lastUpdatedAt")
        if isinstance(updated, bool) or not isinstance(updated, int):
            raise IntigritiSourceError(f"{label} has no update stamp")
        programs.append(
            {
                "company_handle": _bounded_text(
                    hit.get("companyHandle"), label=f"{label} companyHandle",
                    maximum=MAX_HANDLE_CHARS,
                ),
                "confidentiality_level": _enumerated(
                    hit.get("confidentialityLevel"), CONFIDENTIALITY,
                    label=f"{label} confidentialityLevel",
                ),
                "handle": _bounded_text(
                    hit.get("handle"), label=f"{label} handle",
                    maximum=MAX_HANDLE_CHARS,
                ),
                # Provider-owned stamp, carried as a refresh *candidate*: it
                # can order the work, and has not been shown to bound it.
                "last_updated_at": updated,
                "max_bounty": hit.get("maxBounty"),
                "min_bounty": hit.get("minBounty"),
                "name": _bounded_text(hit.get("name"), label=f"{label} name"),
                "program_id": program_id,
                "program_type": hit.get("programType"),
                "status": _enumerated(
                    hit.get("status"), STATUSES, label=f"{label} status"
                ),
                "tac_required": bool(hit.get("tacRequired")),
                "two_factor_required": bool(hit.get("twoFactorRequired")),
            }
        )
        if set(programs[-1]) != set(CATALOG_PROGRAM_FIELDS):
            raise IntigritiSourceError("catalog program schema mismatch")

    programs.sort(key=lambda row: row["program_id"])
    artifact = {
        "catalog_schema_version": CATALOG_SCHEMA_VERSION,
        "programs": programs,
        "provider": PROVIDER,
        "semantic_sha256": None,
        "source": SOURCE,
        "total_program_count": len(programs),
    }
    body = {k: v for k, v in artifact.items() if k != "semantic_sha256"}
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(CATALOG_FIELDS):
        raise IntigritiSourceError("catalog artifact schema mismatch")
    return artifact


def fetch_catalog(*, transport=None, page_size=1000):
    status, payload = _call(
        transport,
        CATALOG_URL,
        label="catalog",
        body={
            "requests": [
                {
                    "hitsPerPage": page_size,
                    "indexName": CATALOG_INDEX,
                    "page": 0,
                    "query": "",
                }
            ]
        },
        maximum=MAX_CATALOG_BYTES,
    )
    return build_catalog(
        _read_json(status, payload, maximum=MAX_CATALOG_BYTES, label="catalog")
    )


# ---------------------------------------------------------------------- scope


def _flatten(entries):
    assets = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise IntigritiSourceError("scope entry is not an object")
        nested = entry.get("assets")
        if nested is None:
            assets.append(entry)
            continue
        if not isinstance(nested, list):
            raise IntigritiSourceError("scope group is not a list")
        for member in nested:
            if not isinstance(member, dict):
                raise IntigritiSourceError("scope group member is not an object")
            assets.append(member)
    return assets


def build_scope(document, *, program_id, company_handle, handle):
    """One programme's current scope, in the provider's own vocabulary.

    A malformed asset is omitted and counted; it is never repaired into a value
    the provider did not say.  A document that cannot be read at all fails
    instead, because a scope we could not parse is not an empty scope.
    """

    if not UUID_RE.match(program_id or ""):
        raise IntigritiSourceError("program identity is malformed")
    collection = document.get("assetsCollection")
    if not isinstance(collection, list) or not collection:
        raise IntigritiSourceError("program has no assets collection")
    if len(collection) > MAX_ASSETS_PER_PROGRAM:
        raise IntigritiSourceError("assets collection exceeds its bound")
    for revision in collection:
        if not isinstance(revision, dict) or "createdAt" not in revision:
            raise IntigritiSourceError("scope revision is malformed")
        if isinstance(revision["createdAt"], bool) or not isinstance(
            revision["createdAt"], int
        ):
            raise IntigritiSourceError("scope revision stamp is malformed")
    latest = max(collection, key=lambda item: item["createdAt"])
    content = latest.get("content")
    if not isinstance(content, dict):
        raise IntigritiSourceError("scope revision has no content")
    entries = content.get("assetsAndGroups")
    if not isinstance(entries, list):
        raise IntigritiSourceError("scope revision has no assets")
    flattened = _flatten(entries)
    if len(flattened) > MAX_ASSETS_PER_PROGRAM:
        raise IntigritiSourceError("program exceeds its asset bound")

    assets = []
    rejected = {}
    seen = {}
    for asset in flattened:
        reason = None
        value = asset.get("name")
        if not isinstance(value, str) or not value:
            reason = REJECT_MISSING_FIELD
        elif len(value) > MAX_VALUE_CHARS:
            reason = REJECT_VALUE_TOO_LONG
        elif CONTROL_RE.search(value):
            reason = REJECT_CONTROL_CHARACTERS
        type_id = asset.get("typeId")
        tier_id = asset.get("bountyTierId")
        if reason is None:
            if isinstance(type_id, bool) or not isinstance(type_id, int) or not (
                0 <= type_id < len(ASSET_TYPES)
            ):
                reason = REJECT_UNKNOWN_TYPE
            elif isinstance(tier_id, bool) or not isinstance(tier_id, int) or not (
                0 <= tier_id < len(TIERS)
            ):
                reason = REJECT_UNKNOWN_TIER
        if reason is not None:
            rejected[reason] = rejected.get(reason, 0) + 1
            continue
        status = SCOPE_OUT if TIERS[tier_id] == OUT_OF_SCOPE_TIER else SCOPE_IN
        identity = (ASSET_TYPES[type_id], value)
        if identity in seen:
            if seen[identity] != status:
                # The provider claims one asset is both in and out of scope.
                # That is not a target we can drop -- it makes the document's
                # meaning ambiguous, so the programme fails.
                raise IntigritiSourceError(
                    "program claims one asset both in and out of scope"
                )
            continue
        seen[identity] = status
        assets.append(
            {
                "provider_asset_type": ASSET_TYPES[type_id],
                "raw_value": value,
                "scope_status": status,
            }
        )
        if set(assets[-1]) != set(SCOPE_ASSET_FIELDS):
            raise IntigritiSourceError("scope asset schema mismatch")

    assets.sort(key=lambda row: (row["provider_asset_type"], row["raw_value"]))
    artifact = {
        "assets": assets,
        "company_handle": company_handle,
        "handle": handle,
        "program_id": program_id,
        "provider": PROVIDER,
        "rejected_asset_counts": {
            reason: rejected[reason] for reason in sorted(rejected)
        },
        # The provider's own revision stamp: a second, independent change signal.
        "revision_created_at": latest["createdAt"],
        "revision_count": len(collection),
        "scope_schema_version": SCOPE_SCHEMA_VERSION,
        "semantic_sha256": None,
        "source": SOURCE,
    }
    body = {k: v for k, v in artifact.items() if k != "semantic_sha256"}
    artifact["semantic_sha256"] = _digest(body)
    if set(artifact) != set(SCOPE_FIELDS):
        raise IntigritiSourceError("scope artifact schema mismatch")
    return artifact


def program_url(company_handle, handle):
    """Both substituted values are re-matched here, not only where produced."""

    for value in (company_handle, handle):
        if not isinstance(value, str) or not HANDLE_RE.match(value):
            raise IntigritiSourceError("program handle is invalid")
    return PROGRAM_URL_TEMPLATE.format(
        company=urllib.parse.quote(company_handle, safe=""),
        handle=urllib.parse.quote(handle, safe=""),
    )


def fetch_scope(company_handle, handle, *, program_id, transport=None):
    status, payload = _call(
        transport, program_url(company_handle, handle),
        maximum=MAX_PROGRAM_BYTES, label="program",
    )
    document = _read_json(
        status, payload, maximum=MAX_PROGRAM_BYTES, label="program"
    )
    return build_scope(
        document, program_id=program_id, company_handle=company_handle,
        handle=handle,
    )


# ------------------------------------------------------------------ freshness


def refresh_candidates(previous_catalog, current_catalog):
    """Which programmes to fetch first, from the provider's own stamps.

    ``lastUpdatedAt`` is present on every programme and is a cheap way to
    *prioritize* a refresh, which matters because a full sweep is hundreds of
    megabytes.  It is not yet an oracle: nobody has measured whether every
    scope change moves it, so "unchanged stamp" must never become "scope
    definitely unchanged" or a licence to stop fetching a programme.  Proving
    or disproving that needs stamps compared against scope digests over real
    observations, which this slice does not have.
    """

    before = {
        row["program_id"]: row["last_updated_at"]
        for row in (previous_catalog or {}).get("programs", [])
    }
    after = {
        row["program_id"]: row["last_updated_at"]
        for row in current_catalog["programs"]
    }
    appeared = sorted(set(after) - set(before))
    disappeared = sorted(set(before) - set(after))
    updated = sorted(
        key for key in set(before) & set(after) if before[key] != after[key]
    )
    return {
        "appeared": appeared,
        "disappeared": disappeared,
        "refresh_required": sorted(set(appeared) | set(updated)),
        "updated": updated,
    }


def canonical_program_key(program_id):
    """One programme, one key, whichever context saw it.

    The provider's own UUID, which the mirror already uses as its identity too,
    so first-party and mirror observations join without touching display text.
    """

    if not isinstance(program_id, str) or not UUID_RE.match(program_id):
        raise IntigritiSourceError("program identity is malformed")
    return f"{PROVIDER}:{program_id}"


def source_id(context, *, account_alias=None):
    """Source identity carries the context; program identity never does."""

    if context == CONTEXT_ANONYMOUS:
        if account_alias is not None:
            raise IntigritiSourceError("an anonymous source has no account")
        return f"{PROVIDER}:{CONTEXT_ANONYMOUS}"
    if context == CONTEXT_ACCOUNT:
        if not isinstance(account_alias, str) or not HANDLE_RE.match(
            account_alias or ""
        ):
            raise IntigritiSourceError("an account source needs an account")
        return f"{PROVIDER}:{CONTEXT_ACCOUNT}:{account_alias}"
    raise IntigritiSourceError("source context is unsupported")


def classify_presence(key, *, anonymous_keys, account_keys, anonymous_health,
                      account_health):
    """Which contexts saw this programme.  Provisional until both can be read.

    This answers one question and refuses the neighbouring one.  ACCOUNT_ONLY
    means an account view positively held the programme and a healthy anonymous
    view did not -- it is not a synonym for ``registered``, and it is certainly
    not a synonym for private, invite-only or confidential.  The provider's
    class travels beside this on the programme itself.
    """

    for health in (anonymous_health, account_health):
        if health not in (HEALTH_OK, HEALTH_UNUSABLE):
            raise IntigritiSourceError("source health is unsupported")
    in_anonymous = key in anonymous_keys
    in_account = key in account_keys
    if in_anonymous and in_account:
        return PRESENCE_BOTH
    if in_anonymous:
        if account_health != HEALTH_OK:
            return PRESENCE_UNRESOLVED
        return PRESENCE_ANON_ONLY
    if in_account:
        if anonymous_health != HEALTH_OK:
            return PRESENCE_UNRESOLVED
        return PRESENCE_ACCOUNT_ONLY
    raise IntigritiSourceError("program belongs to neither view")


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise IntigritiSourceError("intigriti source arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--catalog", required=True)
    return parser


def main(argv=None):
    """Validate one saved catalog document.  Fetches nothing."""

    try:
        args = build_parser().parse_args(argv)
        with open(args.catalog, "rb") as handle:
            artifact = build_catalog(json.loads(handle.read().decode("utf-8")))
    except (IntigritiSourceError, OSError, ValueError) as exc:
        print(f"INTIGRITI_SOURCE: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(
        json.dumps(
            {
                "programs": artifact["total_program_count"],
                "semantic_sha256": artifact["semantic_sha256"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
