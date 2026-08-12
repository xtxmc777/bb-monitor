#!/usr/bin/env python3
"""Bounded provider transport and summary-only shadow evidence.

This command is deliberately separate from monitor.sh.  It fetches the active
reviewed public sources, invokes one exact offline bb-toolkit normalizer, and
publishes only bounded receipts outside both repositories.  It does not read
or write production state and has no alert/event execution path.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


REPOSITORY_ROOT = Path(__file__).resolve().parent
REGISTRY_PATH = REPOSITORY_ROOT / "provider_shadow_sources.json"

STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"
TOOLKIT_ROOT_ENV = "BB_TOOLKIT_ROOT"
TOOLKIT_HEAD = "17596611a298397eb26e01b14a6fe0264cc29492"
SNAPSHOT_NORMALIZER_RELATIVE = Path(
    "program-intelligence/bin/bb-provider-normalize"
)
RESULT_NORMALIZER_RELATIVE = Path(
    "program-intelligence/bin/bb-provider-normalize-result"
)
RESULT_VALIDATOR_RELATIVE = Path(
    "program-intelligence/bbprogram/normalization_result.py"
)
RESULT_RECEIPT_HELPER = REPOSITORY_ROOT / "provider_shadow_result_receipt.py"
STORE_OBSERVATION_HELPER = (
    REPOSITORY_ROOT / "provider_shadow_store_observation.py"
)

CONTRACT_SNAPSHOT_V1 = "normalized_source_snapshot_v1"
CONTRACT_RESULT_V1 = "provider_normalization_result_v1"
NORMALIZER_BY_CONTRACT = {
    CONTRACT_SNAPSHOT_V1: SNAPSHOT_NORMALIZER_RELATIVE,
    CONTRACT_RESULT_V1: RESULT_NORMALIZER_RELATIVE,
}

PYTHON = Path("/usr/bin/python3")
CURL_PATH_ENV = "BB_CURL_PATH"
# The only fallback, kept so an unset environment behaves exactly as before.
CURL = Path("/usr/bin/curl")
GIT = Path("/usr/bin/git")
MINIMUM_CURL_VERSION = (8, 4, 0)

# Source of truth: bb-toolkit 57df062, bbprogram/provider_base.py.
MAX_RAW_BYTES = 64 * 1024 * 1024
MAX_NORMALIZER_STDOUT_BYTES = 256 * 1024 * 1024
MAX_NORMALIZER_STDERR_BYTES = 64 * 1024
MAX_RESULT_RECEIPT_STDOUT_BYTES = 64 * 1024
MAX_STORE_ACK_STDOUT_BYTES = 64 * 1024
MAX_CURL_STDOUT_BYTES = 32
MAX_CURL_STDERR_BYTES = 64 * 1024

CONNECT_TIMEOUT_SECONDS = 10
TOTAL_TIMEOUT_SECONDS = 60
NORMALIZER_TIMEOUT_SECONDS = 120
STORE_HELPER_TIMEOUT_SECONDS = 120
POLL_INTERVAL_SECONDS = 0.02

DIR_MODE = 0o700
FILE_MODE = 0o600

TRANSPORT_FETCHED = "FETCHED"
TRANSPORT_SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
TRANSPORT_STATUSES = frozenset(
    {TRANSPORT_FETCHED, TRANSPORT_SOURCE_UNAVAILABLE}
)

NORMALIZATION_NOT_RUN = "NOT_RUN"
NORMALIZATION_COMPLETE = "COMPLETE_CANDIDATE"
NORMALIZATION_INCOMPLETE = "INCOMPLETE_CANDIDATE"
NORMALIZATION_FORMAT_DRIFT = "FORMAT_DRIFT"
NORMALIZATION_REJECTED = "REJECTED"
NORMALIZATION_EXECUTION_FAILED = "EXECUTION_FAILED"
NORMALIZATION_STATUSES = frozenset(
    {
        NORMALIZATION_NOT_RUN,
        NORMALIZATION_COMPLETE,
        NORMALIZATION_INCOMPLETE,
        NORMALIZATION_FORMAT_DRIFT,
        NORMALIZATION_REJECTED,
        NORMALIZATION_EXECUTION_FAILED,
    }
)

DECISION_NOT_EVALUATED = "NOT_EVALUATED"
DECISION_HOLD = "HOLD"
DECISION_STATUSES = frozenset(
    {DECISION_NOT_EVALUATED, DECISION_HOLD}
)

REASON_CODES = frozenset(
    {
        "body_too_large",
        "complete_candidate_validation_only",
        "empty_body",
        "html_body",
        "http_non_2xx",
        "http_redirect",
        "incomplete_candidate_hold",
        "invalid_utf8",
        "normalizer_execution_failed",
        "normalizer_output_mismatch",
        "normalizer_output_too_large",
        "normalizer_rejected",
        "normalizer_timeout",
        "provider_format_drift",
        "toolkit_dirty",
        "toolkit_pin_mismatch",
        "toolkit_unavailable",
        "transport_error",
        "transport_interrupted",
        "transport_metadata_invalid",
        "transport_output_too_large",
        "transport_timeout",
    }
)

FORMAT_DRIFT_STDERR = (
    "BLOCKED: FORMAT_DRIFT: reviewed_provider_schema_rejected\n"
)
CLOSED_REJECT_SUBREASONS = {
    "provider_target_canonicalization_rejected": frozenset(
        {
            "url_scheme_missing",
            "invalid_dns_host",
            "invalid_host_label",
            "invalid_url_host",
            "url_fragment_rejected",
            "unsupported_target_representation",
        }
    ),
    "provider_scope_membership_conflict": frozenset({"in_out_conflict"}),
    "provider_program_identity_collision": frozenset(
        {"duplicate_provider_program_key"}
    ),
    "provider_metadata_rejected": frozenset(
        {"metadata_too_long", "metadata_control_rejected"}
    ),
    "provider_contract_rejected": frozenset(),
}
CLOSED_REJECT_CODES = frozenset(CLOSED_REJECT_SUBREASONS)

RECEIPT_FIELDS = frozenset(
    {
        "byte_count",
        "candidate_program_count",
        "candidate_scope_observation_count",
        "canonical_candidate_record_count",
        "completeness",
        "conflict_group_count",
        "conflict_scope_observation_count",
        "decision_status",
        "duration_seconds",
        "endpoint",
        "evidence_schema_version",
        "fetched_at",
        "hold_reason_counts",
        "http_code",
        "logical_provider",
        "normalization_contract",
        "normalization_status",
        "normalizer_version",
        "partition",
        "program_eligibility",
        "provider",
        "quarantine_reason_counts",
        "quarantine_record_count",
        "quarantined_scope_observation_count",
        "raw_sha256",
        "raw_program_count",
        "raw_scope_observation_count",
        "reason_code",
        "reject_code",
        "reject_subreason",
        "schema_variant",
        "scope_record_count",
        "semantics",
        "source_id",
        "transport_status",
        "trust_class",
        "upstream_id",
    }
)

SNAPSHOT_FIELDS = frozenset(
    {
        "asset_type_counts",
        "fetched_at",
        "normalizer_version",
        "partition",
        "program_count",
        "programs",
        "provider",
        "raw_sha256",
        "records",
        "schema_variant",
        "schema_version",
        "scope_record_count",
        "scope_status_counts",
        "semantic_sha256",
        "semantics",
        "source_id",
        "trust_class",
    }
)

SEMANTIC_FIELDS = (
    "normalizer_version",
    "partition",
    "programs",
    "provider",
    "records",
    "schema_variant",
    "schema_version",
    "semantics",
    "source_id",
    "trust_class",
)

ASSET_TYPES = (
    "host",
    "mobile_app",
    "product",
    "repository",
    "unknown",
    "url",
    "wildcard",
)
SCOPE_STATUSES = ("in_scope", "out_of_scope")
TRUST_CLASS = "untrusted_upstream"
NORMALIZER_VERSION = "bb-provider-normalize-v2"
STORE_ACK_SCHEMA_VERSION = 1
STORE_RECEIPT_SCHEMA_VERSION = 1
PERSISTENCE_PREPARED = "PREPARED"
PERSISTENCE_PERSISTED = "PERSISTED"
STORE_OBJECT_KIND_BY_CONTRACT = {
    CONTRACT_RESULT_V1: CONTRACT_RESULT_V1,
    CONTRACT_SNAPSHOT_V1: CONTRACT_SNAPSHOT_V1,
}
STORE_PREPARE_ACK_FIELDS = frozenset(
    {"ack_schema_version", "persistence_status"}
)
STORE_PUT_ACK_FIELDS = frozenset(
    {
        "ack_schema_version",
        "completeness",
        "decision_status",
        "normalization_status",
        "object_kind",
        "persistence_status",
        "receipt_id",
        "semantic_sha256",
        "source_key",
    }
)
RESULT_ACCOUNTING_FIELDS = (
    "candidate_program_count",
    "candidate_scope_observation_count",
    "canonical_candidate_record_count",
    "conflict_group_count",
    "conflict_scope_observation_count",
    "quarantine_record_count",
    "quarantined_scope_observation_count",
    "raw_program_count",
    "raw_scope_observation_count",
)
RESULT_RECEIPT_SOURCE_FIELDS = frozenset(
    {
        "fetched_at",
        "normalizer_version",
        "partition",
        "provider",
        "raw_sha256",
        "schema_variant",
        "semantics",
        "source_id",
        "trust_class",
    }
)
RESULT_RECEIPT_FIELDS = frozenset(
    {
        "accounting",
        "completeness",
        "hold_reason_counts",
        "program_eligibility",
        "quarantine_reason_counts",
        "receipt_schema_version",
        "source",
    }
)

RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HTML_PREFIXES = ("<!doctype html", "<html", "<head", "<body")

REGISTRY_FIELDS = frozenset(
    {
        "endpoint",
        "logical_provider",
        "normalization_contract",
        "normalizer_version",
        "partition",
        "provider",
        "schema_variant",
        "semantics",
        "source_id",
        "upstream_id",
    }
)

# Optional per-source fields. A source with "enabled": false stays fully
# configured and reviewed — identity, endpoint, schema variant and normalizer
# contract are unchanged — but it is left out of the active run set. The only
# current case is deferred_resource_limit: HackerOne needs more CPU and RAM
# than this deployment has. An absent flag means the source is active.
REGISTRY_OPTIONAL_FIELDS = frozenset({"enabled"})

EXPECTED_SOURCES = {
    ("arkadiyt/bounty-targets-data", "bugcrowd"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
        "logical_provider": "bugcrowd",
        "source_id": "arkadiyt:bounty-targets-data:bugcrowd",
        "schema_variant": "arkadiyt-bugcrowd-v2",
        "semantics": "program_scope",
        "normalization_contract": CONTRACT_RESULT_V1,
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "federacy"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/federacy_data.json",
        "logical_provider": "federacy",
        "source_id": "arkadiyt:bounty-targets-data:federacy",
        "schema_variant": "arkadiyt-federacy-v2",
        "semantics": "program_scope",
        "normalization_contract": CONTRACT_RESULT_V1,
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "hackerone"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
        "logical_provider": "hackerone",
        "source_id": "arkadiyt:bounty-targets-data:hackerone",
        "schema_variant": "arkadiyt-hackerone-v2",
        "semantics": "program_scope",
        "normalization_contract": CONTRACT_RESULT_V1,
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "intigriti"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
        "logical_provider": "intigriti",
        "source_id": "arkadiyt:bounty-targets-data:intigriti",
        "schema_variant": "arkadiyt-intigriti-v2",
        "semantics": "program_scope",
        "normalization_contract": CONTRACT_RESULT_V1,
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "yeswehack"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
        "logical_provider": "yeswehack",
        "source_id": "arkadiyt:bounty-targets-data:yeswehack",
        "schema_variant": "arkadiyt-yeswehack-v2",
        "semantics": "program_scope",
        "normalization_contract": CONTRACT_RESULT_V1,
        "upstream_id": "arkadiyt",
    },
    ("projectdiscovery/public-bugbounty-programs", "catalog"): {
        "endpoint": "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/dist/data.json",
        "logical_provider": "catalog",
        "source_id": "projectdiscovery:public-bugbounty-programs:catalog",
        "schema_variant": "projectdiscovery-dist-data-v2",
        "semantics": "catalog_discovery",
        "normalization_contract": CONTRACT_SNAPSHOT_V1,
        "upstream_id": "projectdiscovery",
    },
}


class ShadowError(ValueError):
    """A bounded, operator-safe contract failure."""


class ToolkitError(ShadowError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class PersistenceError(ShadowError):
    """A validated observation could not be durably persisted."""


@dataclass(frozen=True)
class Source:
    provider: str
    source_id: str
    partition: str
    endpoint: str
    schema_variant: str
    normalizer_version: str
    semantics: str
    upstream_id: str
    logical_provider: str
    normalization_contract: str
    # Deferred sources stay configured and reviewed but never join a run set.
    enabled: bool = True

    @property
    def source_key(self) -> str:
        material = _canonical_json(
            {
                "partition": self.partition,
                "provider": self.provider,
                "source_id": self.source_id,
            },
            indent=None,
            newline=False,
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ProcessOutcome:
    returncode: int | None
    timed_out: bool = False
    stdout_too_large: bool = False
    stderr_too_large: bool = False
    spawn_failed: bool = False


@dataclass(frozen=True)
class FetchOutcome:
    transport_status: str
    normalization_status: str
    reason_code: str | None
    http_code: int | None
    raw_sha256: str | None
    byte_count: int
    fetched_at: str


@dataclass(frozen=True)
class NormalizationOutcome:
    normalization_status: str
    reason_code: str
    summary: dict | None = None
    reject_code: str | None = None
    reject_subreason: str | None = None
    validated_output_path: Path | None = field(default=None, repr=False)


def _reject_constant(name: str):
    raise ShadowError(f"JSON contains unsupported constant {name}")


def _reject_duplicate_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ShadowError("JSON contains duplicate object keys")
        result[key] = value

    return result


def _strict_json(text: str, *, label: str):
    try:
        return json.loads(
            text,
            parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ShadowError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ShadowError(f"{label} is not strict JSON") from exc


def _valid_closed_reject_pair(
    reason_code: object, subreason: object
) -> bool:
    if not isinstance(reason_code, str) or reason_code not in CLOSED_REJECT_CODES:
        return False
    if subreason is None:
        return True
    return (
        isinstance(subreason, str)
        and subreason in CLOSED_REJECT_SUBREASONS[reason_code]
    )


def _parse_closed_reject(stderr: str) -> tuple[str, str | None] | None:
    """Parse exactly one allowlisted BLOCKED_CODE record."""

    line = stderr[:-1] if stderr.endswith("\n") else stderr
    if not line or "\n" in line or "\r" in line:
        return None
    prefix = "BLOCKED_CODE: "
    if not line.startswith(prefix):
        return None
    parts = line[len(prefix) :].split(";")
    if len(parts) == 1:
        reason_code, subreason = parts[0], None
    elif len(parts) == 2:
        reason_code, subreason = parts
    else:
        return None
    if not _valid_closed_reject_pair(reason_code, subreason):
        return None
    return reason_code, subreason


def _canonical_json(document, *, indent=2, newline=True) -> str:
    rendered = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        allow_nan=False,
        indent=indent,
        separators=None if indent is not None else (",", ":"),
    )
    return rendered + ("\n" if newline else "")


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _nonnegative_integer(value, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ShadowError(f"{label} is not a non-negative integer")
    return value


def _bounded_positive_number(value, *, maximum, label: str):
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
        or value > maximum
    ):
        raise ShadowError(f"{label} is outside its closed bound")
    return value


def _parse_timestamp(value, *, label: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ShadowError(f"{label} is not an RFC3339 timestamp")

    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ShadowError(f"{label} is not an RFC3339 timestamp") from exc

    if moment.tzinfo is None:
        raise ShadowError(f"{label} has no timezone")
    return moment.astimezone(timezone.utc)


def load_registry(path: Path = REGISTRY_PATH) -> tuple[Source, ...]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ShadowError("provider registry is unavailable") from exc

    document = _strict_json(text, label="provider registry")
    if not isinstance(document, dict) or set(document) != {
        "schema_version",
        "sources",
    }:
        raise ShadowError("provider registry root contract changed")
    if document["schema_version"] != 2:
        raise ShadowError("provider registry schema_version must be 2")

    rows = document["sources"]
    if not isinstance(rows, list) or len(rows) != 6:
        raise ShadowError("provider registry must contain exactly six sources")

    sources = []
    seen_keys = set()
    seen_ids = set()

    for row in rows:
        if (
            not isinstance(row, dict)
            or set(row) - REGISTRY_OPTIONAL_FIELDS != REGISTRY_FIELDS
        ):
            raise ShadowError("provider registry source contract changed")
        if not all(
            isinstance(row[field], str) and row[field]
            for field in REGISTRY_FIELDS
        ):
            raise ShadowError("provider registry source fields must be strings")
        if not isinstance(row.get("enabled", True), bool):
            raise ShadowError("provider registry enabled flag must be boolean")

        key = (row["provider"], row["partition"])
        expected = EXPECTED_SOURCES.get(key)
        if expected is None:
            raise ShadowError("provider registry contains an unreviewed source")
        for field, value in expected.items():
            if row[field] != value:
                raise ShadowError("provider registry reviewed source changed")
        if row["normalizer_version"] != NORMALIZER_VERSION:
            raise ShadowError("provider registry normalizer version changed")

        parsed = urlsplit(row["endpoint"])
        if (
            parsed.scheme != "https"
            or parsed.hostname != "raw.githubusercontent.com"
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ShadowError("provider registry endpoint is not reviewed HTTPS")

        if key in seen_keys or row["source_id"] in seen_ids:
            raise ShadowError("provider registry contains duplicate identity")
        seen_keys.add(key)
        seen_ids.add(row["source_id"])
        sources.append(Source(**row))

    if seen_keys != set(EXPECTED_SOURCES):
        raise ShadowError("provider registry does not contain the reviewed set")

    return tuple(sorted(sources, key=lambda item: item.source_key))


def _assert_reviewed_source(source: Source) -> None:
    expected = EXPECTED_SOURCES.get((source.provider, source.partition))
    if expected is None:
        raise ShadowError("transport received an unreviewed source")
    actual = {
        "endpoint": source.endpoint,
        "logical_provider": source.logical_provider,
        "normalization_contract": source.normalization_contract,
        "normalizer_version": source.normalizer_version,
        "schema_variant": source.schema_variant,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "upstream_id": source.upstream_id,
    }
    required = {
        **expected,
        "normalizer_version": NORMALIZER_VERSION,
    }
    if actual != required:
        raise ShadowError("transport reviewed source contract changed")
    if source.normalization_contract not in NORMALIZER_BY_CONTRACT:
        raise ShadowError("provider normalization contract is not reviewed")


def _load_store_module():
    """Import the store module solely for its shared toolkit-root resolver.

    The parent still never parses a provider Result and never splits an
    observation; that work stays behind the helper process boundary.  This
    import exists so that all five production consumers share exactly one
    resolution contract instead of five copies of it.  The module has no
    import-time side effects: it defines constants and classes only.
    """

    try:
        status = STORE_MODULE_PATH.lstat()
    except OSError as exc:
        raise ToolkitError(
            "toolkit_unavailable", "store module is unavailable"
        ) from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ToolkitError("toolkit_pin_mismatch", "store module is not regular")
    if STORE_MODULE_PATH.resolve().parent != REPOSITORY_ROOT.resolve():
        raise ToolkitError(
            "toolkit_pin_mismatch", "store module escaped repository"
        )
    try:
        module = importlib.import_module("provider_observation_store")
    except Exception as exc:
        raise ToolkitError(
            "toolkit_unavailable", "store module import failed"
        ) from exc
    if Path(module.__file__).resolve() != STORE_MODULE_PATH.resolve():
        raise ToolkitError(
            "toolkit_pin_mismatch", "store module resolved outside repository"
        )
    return module


def resolve_toolkit_root() -> Path:
    """Resolve the toolkit release lazily, through the one shared contract."""

    store_module = _load_store_module()
    try:
        return store_module.resolve_toolkit_root()
    except store_module.ObservationStoreError as exc:
        raise ToolkitError("toolkit_pin_mismatch", "toolkit root is invalid") from exc


def resolve_curl_path() -> Path:
    """Return the curl binary this run must use, fail-closed.

    ``BB_CURL_PATH`` selects *which* binary, never what the binary must
    satisfy: ``verify_curl_capability`` still refuses anything below
    ``MINIMUM_CURL_VERSION``.  A distribution may ship a curl too old to
    enforce ``--max-filesize`` during an unknown-size transfer, so a
    deployment can point at an isolated release without replacing the system
    binary.  Resolution is lazy and every invalid value is refused before any
    process is spawned.

    A symlinked component is refused so the binary cannot be swapped
    underneath a running fetch; point the variable at the exact release.
    """

    configured = os.environ.get(CURL_PATH_ENV)
    if configured is None:
        return CURL
    if not isinstance(configured, str) or not configured:
        raise ShadowError("curl path override is empty")
    if not os.path.isabs(configured):
        raise ShadowError("curl path override must be absolute")
    if os.path.normpath(configured) != configured:
        raise ShadowError("curl path override is not canonical")
    path = Path(configured)
    components = path.parts[1:]
    if not components:
        raise ShadowError("curl path override is a filesystem root")
    current = Path(path.parts[0])
    for index, component in enumerate(components):
        current = current / component
        try:
            status = os.lstat(current)
        except OSError as exc:
            raise ShadowError("curl path override is unavailable") from exc
        if stat.S_ISLNK(status.st_mode):
            raise ShadowError("curl path override traverses a symlink")
        final = index == len(components) - 1
        if not final:
            if not stat.S_ISDIR(status.st_mode):
                raise ShadowError("curl path override is not a directory path")
        else:
            if not stat.S_ISREG(status.st_mode):
                raise ShadowError("curl path override is not a regular file")
            if not os.access(current, os.X_OK):
                raise ShadowError("curl path override is not executable")
    return path


def _minimal_environment(*, python: bool = False, git: bool = False) -> dict:
    environment = {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
    }
    if python:
        environment.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONIOENCODING": "utf-8",
                "PYTHONNOUSERSITE": "1",
            }
        )
        configured = os.environ.get(TOOLKIT_ROOT_ENV)
        if configured is not None:
            # Pass on the validated canonical value only, never the caller's
            # raw string and never anything else from this process.
            environment[TOOLKIT_ROOT_ENV] = str(resolve_toolkit_root())
    if git:
        environment.update(
            {
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_OPTIONAL_LOCKS": "0",
            }
        )
    return environment


def verify_curl_capability(command_runner=subprocess.run) -> tuple[int, int, int]:
    """Require curl's transfer-time --max-filesize enforcement."""

    try:
        result = command_runner(
            [str(resolve_curl_path()), "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            env=_minimal_environment(),
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ShadowError("curl capability check failed") from exc
    if (
        result.returncode != 0
        or len(result.stdout) > 4096
        or len(result.stderr) > 4096
    ):
        raise ShadowError("curl capability check failed")
    first_line = result.stdout.splitlines()[0] if result.stdout else b""
    match = re.fullmatch(
        rb"curl ([0-9]+)\.([0-9]+)\.([0-9]+)(?:[ -].*)?",
        first_line,
    )
    if match is None:
        raise ShadowError("curl version output is unsupported")
    version = tuple(int(value) for value in match.groups())
    if version < MINIMUM_CURL_VERSION:
        raise ShadowError("curl is too old for bounded unknown-size transfers")
    return version


def _kill_process_group(process: subprocess.Popen) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def run_bounded_process(
    *,
    argv: list[str],
    stdout_path: Path,
    stderr_path: Path,
    timeout_seconds: float,
    stdout_limit: int,
    stderr_limit: int,
    environment: dict,
    cwd: Path,
) -> ProcessOutcome:
    """Run fixed argv without a shell and bound time plus output files."""

    _bounded_positive_number(
        timeout_seconds,
        maximum=max(CONNECT_TIMEOUT_SECONDS, NORMALIZER_TIMEOUT_SECONDS) + 1,
        label="process timeout",
    )
    for value, label in (
        (stdout_limit, "process stdout limit"),
        (stderr_limit, "process stderr limit"),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ShadowError(f"{label} is invalid")

    stdout_path.parent.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    stdout_path.touch(mode=FILE_MODE, exist_ok=False)
    stderr_path.touch(mode=FILE_MODE, exist_ok=False)
    stdout_path.chmod(FILE_MODE)
    stderr_path.chmod(FILE_MODE)

    with stdout_path.open("wb") as stdout_handle, stderr_path.open(
        "wb"
    ) as stderr_handle:
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                cwd=str(cwd),
                env=environment,
                shell=False,
                close_fds=True,
                start_new_session=True,
            )
        except OSError:
            return ProcessOutcome(returncode=None, spawn_failed=True)

        deadline = time.monotonic() + timeout_seconds
        timed_out = stdout_large = stderr_large = False

        while process.poll() is None:
            stdout_large = stdout_path.stat().st_size > stdout_limit
            stderr_large = stderr_path.stat().st_size > stderr_limit
            timed_out = time.monotonic() >= deadline
            if timed_out or stdout_large or stderr_large:
                _kill_process_group(process)
                break
            time.sleep(POLL_INTERVAL_SECONDS)

        if process.poll() is None:
            _kill_process_group(process)
        else:
            process.wait()

    stdout_large = stdout_large or stdout_path.stat().st_size > stdout_limit
    stderr_large = stderr_large or stderr_path.stat().st_size > stderr_limit

    return ProcessOutcome(
        returncode=process.returncode,
        timed_out=timed_out,
        stdout_too_large=stdout_large,
        stderr_too_large=stderr_large,
    )


def _git_output(root: Path, *arguments: str) -> str:
    try:
        result = subprocess.run(
            [
                str(GIT),
                # Same model as the store codec: a production release is owned
                # by root while the service runs as someone else, which git
                # refuses by default.  Trusting exactly this one root -- the
                # caller has already resolved and pinned it -- keeps the
                # release root-owned and needs no git configuration at all.
                "-c",
                f"safe.directory={root}",
                "-C",
                str(root),
                *arguments,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            timeout=20,
            env=_minimal_environment(git=True),
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise ToolkitError("toolkit_unavailable", "toolkit git check failed") from exc
    if result.returncode != 0:
        raise ToolkitError("toolkit_unavailable", "toolkit git check failed")
    if len(result.stdout.encode("utf-8")) > 1024 * 1024:
        raise ToolkitError("toolkit_dirty", "toolkit status is unbounded")
    return result.stdout.strip()


def verify_toolkit_pin(
    root: Path | None = None,
    *,
    expected_root: Path | None = None,
    expected_head: str = TOOLKIT_HEAD,
    normalizer_relative: Path = SNAPSHOT_NORMALIZER_RELATIVE,
) -> Path:
    if root is None or expected_root is None:
        resolved = resolve_toolkit_root()
        root = resolved if root is None else root
        expected_root = resolved if expected_root is None else expected_root
    root = Path(root)
    expected_root = Path(expected_root).resolve()

    if root.is_symlink() or not root.is_dir():
        raise ToolkitError("toolkit_unavailable", "toolkit root is unavailable")
    resolved = root.resolve()
    if resolved != expected_root:
        raise ToolkitError("toolkit_pin_mismatch", "toolkit root is not pinned")

    top = Path(_git_output(resolved, "rev-parse", "--show-toplevel")).resolve()
    if top != resolved:
        raise ToolkitError("toolkit_pin_mismatch", "toolkit git root differs")
    if _git_output(resolved, "rev-parse", "HEAD") != expected_head:
        raise ToolkitError("toolkit_pin_mismatch", "toolkit HEAD differs")
    if _git_output(resolved, "status", "--porcelain=v1", "-uall"):
        raise ToolkitError("toolkit_dirty", "toolkit worktree is not clean")

    normalizer = resolved / normalizer_relative
    try:
        status = normalizer.lstat()
    except OSError as exc:
        raise ToolkitError("toolkit_unavailable", "normalizer is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ToolkitError("toolkit_pin_mismatch", "normalizer path is not regular")
    resolved_normalizer = normalizer.resolve()
    if resolved != resolved_normalizer and resolved not in resolved_normalizer.parents:
        raise ToolkitError("toolkit_pin_mismatch", "normalizer escaped toolkit")
    return resolved_normalizer


def verify_normalization_tools() -> None:
    """Refuse a run before transport unless every reviewed tool is pinned."""

    for relative in (
        SNAPSHOT_NORMALIZER_RELATIVE,
        RESULT_NORMALIZER_RELATIVE,
        RESULT_VALIDATOR_RELATIVE,
    ):
        verify_toolkit_pin(normalizer_relative=relative)
    try:
        helper_status = RESULT_RECEIPT_HELPER.lstat()
    except OSError as exc:
        raise ToolkitError(
            "toolkit_unavailable", "result receipt helper is unavailable"
        ) from exc
    if stat.S_ISLNK(helper_status.st_mode) or not stat.S_ISREG(
        helper_status.st_mode
    ):
        raise ToolkitError(
            "toolkit_pin_mismatch", "result receipt helper is not regular"
        )
    if RESULT_RECEIPT_HELPER.resolve().parent != REPOSITORY_ROOT.resolve():
        raise ToolkitError(
            "toolkit_pin_mismatch", "result receipt helper escaped repository"
        )


def _read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ShadowError("bounded file exceeded its limit")
    return data


def _verify_store_helper() -> Path:
    try:
        status = STORE_OBSERVATION_HELPER.lstat()
    except OSError as exc:
        raise PersistenceError("observation store helper is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise PersistenceError("observation store helper is not regular")
    resolved = STORE_OBSERVATION_HELPER.resolve()
    if resolved.parent != REPOSITORY_ROOT.resolve():
        raise PersistenceError("observation store helper escaped repository")
    return resolved


def _expected_store_receipt_id(source_key: str, run_id: str) -> str:
    payload = _canonical_json(
        {
            "receipt_schema_version": STORE_RECEIPT_SCHEMA_VERSION,
            "run_id": run_id,
            "source_key": source_key,
        },
        indent=None,
        newline=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _run_store_helper(
    *,
    argv: list[str],
    spool: Path,
    process_runner=run_bounded_process,
) -> dict:
    stdout_path = spool / "store-helper-stdout.json"
    stderr_path = spool / "store-helper-stderr.txt"
    outcome = process_runner(
        argv=[str(PYTHON), "-I", "-B", str(_verify_store_helper()), *argv],
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        timeout_seconds=STORE_HELPER_TIMEOUT_SECONDS,
        stdout_limit=MAX_STORE_ACK_STDOUT_BYTES,
        stderr_limit=MAX_NORMALIZER_STDERR_BYTES,
        environment=_minimal_environment(python=True),
        cwd=spool,
    )
    if (
        outcome.returncode != 0
        or outcome.timed_out
        or outcome.stdout_too_large
        or outcome.stderr_too_large
        or outcome.spawn_failed
    ):
        raise PersistenceError("provider observation persistence failed")
    try:
        stderr = _read_bounded(
            stderr_path, MAX_NORMALIZER_STDERR_BYTES
        ).decode("utf-8")
        stdout = _read_bounded(
            stdout_path, MAX_STORE_ACK_STDOUT_BYTES
        ).decode("utf-8")
        if stderr:
            raise PersistenceError("observation store helper wrote stderr")
        ack = _strict_json(stdout, label="observation store ACK")
    except (OSError, UnicodeError, ShadowError) as exc:
        raise PersistenceError("observation store ACK is invalid") from exc
    if not isinstance(ack, dict):
        raise PersistenceError("observation store ACK is not an object")
    return ack


def prepare_observation_store(
    store_root: Path,
    *,
    temp_parent: Path | None = None,
    process_runner=run_bounded_process,
) -> None:
    temporary = Path(
        tempfile.mkdtemp(
            prefix="bb-provider-store-prepare-",
            dir=str(temp_parent) if temp_parent is not None else None,
        )
    )
    try:
        temporary.chmod(DIR_MODE)
        _assert_disjoint(temporary)
        if _paths_overlap(temporary, Path(store_root)):
            raise PersistenceError("store root overlaps helper temp")
        ack = _run_store_helper(
            argv=["prepare", "--store-root", str(store_root)],
            spool=temporary,
            process_runner=process_runner,
        )
        if set(ack) != STORE_PREPARE_ACK_FIELDS:
            raise PersistenceError("observation store prepare ACK changed")
        if (
            ack["ack_schema_version"] != STORE_ACK_SCHEMA_VERSION
            or ack["persistence_status"] != PERSISTENCE_PREPARED
        ):
            raise PersistenceError("observation store prepare ACK mismatch")
    finally:
        _cleanup_private_temp(temporary, strict=True)


def persist_candidate_observation(
    source: Source,
    normalized: NormalizationOutcome,
    *,
    store_root: Path,
    run_id: str,
    raw_byte_count: int,
    spool: Path,
    process_runner=run_bounded_process,
) -> dict:
    output_path = normalized.validated_output_path
    if output_path is None:
        raise PersistenceError("candidate has no validated output path")
    try:
        status = output_path.lstat()
        resolved = output_path.resolve()
    except OSError as exc:
        raise PersistenceError("candidate output is unavailable") from exc
    if (
        stat.S_ISLNK(status.st_mode)
        or not stat.S_ISREG(status.st_mode)
        or resolved.parent != spool.resolve()
    ):
        raise PersistenceError("candidate output path is unsafe")
    if normalized.summary is None:
        raise PersistenceError("candidate summary is unavailable")

    expected_complete = normalized.normalization_status == NORMALIZATION_COMPLETE
    expected_decision = (
        DECISION_NOT_EVALUATED if expected_complete else DECISION_HOLD
    )
    expected_kind = STORE_OBJECT_KIND_BY_CONTRACT.get(
        source.normalization_contract
    )
    if expected_kind is None:
        raise PersistenceError("candidate object kind is unsupported")
    ack = _run_store_helper(
        argv=[
            "put",
            "--store-root",
            str(store_root),
            "--run-id",
            run_id,
            "--toolkit-head",
            TOOLKIT_HEAD,
            "--raw-byte-count",
            str(raw_byte_count),
            "--expected-object-kind",
            expected_kind,
            "--expected-provider",
            source.provider,
            "--expected-source-id",
            source.source_id,
            "--expected-partition",
            source.partition,
            str(output_path),
        ],
        spool=spool,
        process_runner=process_runner,
    )
    if set(ack) != STORE_PUT_ACK_FIELDS:
        raise PersistenceError("observation store put ACK changed")
    for field_name in ("receipt_id", "semantic_sha256", "source_key"):
        if (
            not isinstance(ack[field_name], str)
            or not SHA256_RE.fullmatch(ack[field_name])
        ):
            raise PersistenceError("observation store put ACK has invalid SHA")
    expected_receipt = _expected_store_receipt_id(source.source_key, run_id)
    expected = {
        "ack_schema_version": STORE_ACK_SCHEMA_VERSION,
        "completeness": normalized.summary["completeness"],
        "decision_status": expected_decision,
        "normalization_status": normalized.normalization_status,
        "object_kind": expected_kind,
        "persistence_status": PERSISTENCE_PERSISTED,
        "receipt_id": expected_receipt,
        "source_key": source.source_key,
    }
    if any(ack[field_name] != value for field_name, value in expected.items()):
        raise PersistenceError("observation store put ACK mismatch")
    return ack


def fetch_source(
    source: Source,
    *,
    body_path: Path,
    spool: Path,
    process_runner=run_bounded_process,
    max_raw_bytes: int = MAX_RAW_BYTES,
    connect_timeout: int = CONNECT_TIMEOUT_SECONDS,
    total_timeout: int = TOTAL_TIMEOUT_SECONDS,
) -> FetchOutcome:
    _assert_reviewed_source(source)
    if (
        isinstance(max_raw_bytes, bool)
        or not isinstance(max_raw_bytes, int)
        or not 1 <= max_raw_bytes <= MAX_RAW_BYTES
    ):
        raise ShadowError("transport raw byte limit is outside the toolkit bound")
    _bounded_positive_number(
        connect_timeout,
        maximum=CONNECT_TIMEOUT_SECONDS,
        label="transport connect timeout",
    )
    _bounded_positive_number(
        total_timeout,
        maximum=TOTAL_TIMEOUT_SECONDS,
        label="transport total timeout",
    )
    parsed = urlsplit(source.endpoint)
    if parsed.scheme != "https":
        raise ShadowError("transport received a non-HTTPS reviewed endpoint")

    body_path.touch(mode=FILE_MODE, exist_ok=False)
    body_path.chmod(FILE_MODE)
    metadata_path = spool / "curl-status.txt"
    stderr_path = spool / "curl-stderr.txt"
    argv = [
        # The same binary the capability check validated.
        str(resolve_curl_path()),
        "--disable",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        str(connect_timeout),
        "--max-time",
        str(total_timeout),
        "--max-filesize",
        str(max_raw_bytes),
        "--request",
        "GET",
        "--output",
        str(body_path),
        "--write-out",
        "%{http_code}",
        source.endpoint,
    ]
    outcome = process_runner(
        argv=argv,
        stdout_path=metadata_path,
        stderr_path=stderr_path,
        timeout_seconds=total_timeout + 1,
        stdout_limit=MAX_CURL_STDOUT_BYTES,
        stderr_limit=MAX_CURL_STDERR_BYTES,
        environment=_minimal_environment(),
        cwd=spool,
    )
    body_path.chmod(FILE_MODE)
    byte_count = body_path.stat().st_size
    fetched_at = _utc_now()

    http_code = None
    try:
        metadata = _read_bounded(metadata_path, MAX_CURL_STDOUT_BYTES).decode(
            "ascii"
        )
        if re.fullmatch(r"[0-9]{3}", metadata):
            http_code = int(metadata)
    except (OSError, UnicodeError, ShadowError):
        metadata = ""

    if byte_count > max_raw_bytes or outcome.returncode == 63:
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            "body_too_large",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.stdout_too_large or outcome.stderr_too_large:
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            "transport_output_too_large",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.timed_out or outcome.returncode == 28:
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            "transport_timeout",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.spawn_failed:
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            "transport_error",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.returncode != 0:
        reason = (
            "transport_interrupted"
            if outcome.returncode == 18
            else "transport_error"
        )
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            reason,
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if http_code is None:
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            "transport_metadata_invalid",
            None,
            None,
            byte_count,
            fetched_at,
        )
    if not 200 <= http_code <= 299:
        reason = "http_redirect" if 300 <= http_code <= 399 else "http_non_2xx"
        return FetchOutcome(
            TRANSPORT_SOURCE_UNAVAILABLE,
            NORMALIZATION_NOT_RUN,
            reason,
            http_code,
            None,
            byte_count,
            fetched_at,
        )

    data = _read_bounded(body_path, max_raw_bytes)
    digest = hashlib.sha256(data).hexdigest()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return FetchOutcome(
            TRANSPORT_FETCHED,
            NORMALIZATION_REJECTED,
            "invalid_utf8",
            http_code,
            digest,
            byte_count,
            fetched_at,
        )
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return FetchOutcome(
            TRANSPORT_FETCHED,
            NORMALIZATION_REJECTED,
            "empty_body",
            http_code,
            digest,
            byte_count,
            fetched_at,
        )
    if stripped.lower().startswith(HTML_PREFIXES):
        return FetchOutcome(
            TRANSPORT_FETCHED,
            NORMALIZATION_REJECTED,
            "html_body",
            http_code,
            digest,
            byte_count,
            fetched_at,
        )
    return FetchOutcome(
        TRANSPORT_FETCHED,
        NORMALIZATION_NOT_RUN,
        None,
        http_code,
        digest,
        byte_count,
        fetched_at,
    )


def _validate_count_map(document, keys, *, label: str) -> dict:
    if not isinstance(document, dict) or set(document) != set(keys):
        raise ShadowError(f"{label} keys do not match the pinned schema")
    return {
        key: _nonnegative_integer(document[key], label=f"{label}.{key}")
        for key in keys
    }


def _reason_pair_from_key(key: object) -> tuple[str, str | None]:
    if not isinstance(key, str) or not key or len(key) > 200:
        raise ShadowError("result reason count key is not bounded")
    parts = key.split(":")
    if len(parts) == 1:
        pair = (parts[0], None)
    elif len(parts) == 2:
        pair = (parts[0], parts[1])
    else:
        raise ShadowError("result reason count key is not closed")
    if not _valid_closed_reject_pair(*pair):
        raise ShadowError("result reason count key is not closed")
    return pair


def _validate_reason_counts(document, *, label: str, quarantine=False) -> dict:
    if not isinstance(document, dict):
        raise ShadowError(f"{label} is not an object")
    prepared = {}
    for key in sorted(document):
        reason_code, _subreason = _reason_pair_from_key(key)
        if quarantine and reason_code != (
            "provider_target_canonicalization_rejected"
        ):
            raise ShadowError("quarantine reason count is not record-local")
        value = _nonnegative_integer(document[key], label=f"{label}.{key}")
        if value == 0:
            raise ShadowError(f"{label} contains a zero count")
        prepared[key] = value
    if document != prepared:
        raise ShadowError(f"{label} is not deterministically sorted")
    return prepared


PROGRAM_ELIGIBILITY_FIELDS = frozenset(
    {
        "eligible_program_count",
        "held_program_count",
        "held_programs",
        "program_eligibility_schema_version",
        "source_hold_required",
        "total_program_count",
        "unattributable_reason_counts",
        "unattributable_record_count",
    }
)
HELD_PROGRAM_FIELDS = frozenset({"provider_program_key", "reason_counts"})
MAX_HELD_PROGRAM_IDENTITIES = 512
MAX_PROGRAM_KEY_BYTES = 512


def _validate_program_eligibility(document, *, accounting: dict) -> dict:
    """Validate the helper's program attribution against its own accounting."""

    if not isinstance(document, dict) or set(document) != (
        PROGRAM_ELIGIBILITY_FIELDS
    ):
        raise ShadowError("program eligibility schema mismatch")
    if document["program_eligibility_schema_version"] != 1:
        raise ShadowError("program eligibility schema version mismatch")

    total = _nonnegative_integer(
        document["total_program_count"], label="total_program_count"
    )
    eligible = _nonnegative_integer(
        document["eligible_program_count"], label="eligible_program_count"
    )
    held = _nonnegative_integer(
        document["held_program_count"], label="held_program_count"
    )
    if total != accounting["candidate_program_count"]:
        raise ShadowError("program eligibility disagrees with accounting")
    if eligible + held != total:
        raise ShadowError("program eligibility counts do not add up")

    source_hold = document["source_hold_required"]
    if not isinstance(source_hold, bool):
        raise ShadowError("program eligibility hold flag is not boolean")

    unattributable_counts = _validate_reason_counts(
        document["unattributable_reason_counts"],
        label="unattributable_reason_counts",
    )
    unattributable = _nonnegative_integer(
        document["unattributable_record_count"],
        label="unattributable_record_count",
    )
    if sum(unattributable_counts.values()) != unattributable:
        raise ShadowError("unattributable counts disagree with their total")
    # Anything unattributable, or too many held programs to list, must keep
    # the whole source on hold: a partial answer may never look complete.
    enumerated = held <= MAX_HELD_PROGRAM_IDENTITIES
    if (unattributable or not enumerated) and not source_hold:
        raise ShadowError("program eligibility must hold the whole source")

    rows = document["held_programs"]
    if not isinstance(rows, list):
        raise ShadowError("held programs is not a list")
    if len(rows) != (held if enumerated else 0):
        raise ShadowError("held programs do not match the held count")

    keys = []
    prepared = []
    for row in rows:
        if not isinstance(row, dict) or set(row) != HELD_PROGRAM_FIELDS:
            raise ShadowError("held program schema mismatch")
        key = row["provider_program_key"]
        if (
            not isinstance(key, str)
            or not key
            or len(key.encode("utf-8")) > MAX_PROGRAM_KEY_BYTES
        ):
            raise ShadowError("held program key is outside its bound")
        counts = _validate_reason_counts(
            row["reason_counts"], label="held program reason_counts"
        )
        if not counts:
            raise ShadowError("held program carries no reason")
        keys.append(key)
        prepared.append(
            {"provider_program_key": key, "reason_counts": counts}
        )
    if keys != sorted(set(keys)):
        raise ShadowError("held programs are not deterministically sorted")

    return {
        "eligible_program_count": eligible,
        "held_program_count": held,
        "held_programs": prepared,
        "program_eligibility_schema_version": 1,
        "source_hold_required": source_hold,
        "total_program_count": total,
        "unattributable_reason_counts": unattributable_counts,
        "unattributable_record_count": unattributable,
    }


def validate_result_receipt(
    receipt,
    *,
    source: Source,
    raw_sha256: str,
    fetched_at: str,
) -> dict:
    """Validate only the scrubbed helper protocol, never Result v1 itself."""

    if not isinstance(receipt, dict) or set(receipt) != RESULT_RECEIPT_FIELDS:
        raise ShadowError("result receipt top-level schema mismatch")
    if receipt["receipt_schema_version"] != 1:
        raise ShadowError("result receipt schema version mismatch")
    result_source = receipt["source"]
    if not isinstance(result_source, dict) or set(result_source) != (
        RESULT_RECEIPT_SOURCE_FIELDS
    ):
        raise ShadowError("result receipt source schema mismatch")
    expected_source = {
        "fetched_at": fetched_at,
        "normalizer_version": source.normalizer_version,
        "partition": source.partition,
        "provider": source.provider,
        "raw_sha256": raw_sha256,
        "schema_variant": source.schema_variant,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "trust_class": TRUST_CLASS,
    }
    if result_source != expected_source:
        raise ShadowError("result receipt source identity mismatch")

    accounting = _validate_count_map(
        receipt["accounting"],
        RESULT_ACCOUNTING_FIELDS,
        label="result receipt accounting",
    )
    if accounting["raw_program_count"] != accounting[
        "candidate_program_count"
    ]:
        raise ShadowError("result receipt program accounting mismatch")
    scope_total = (
        accounting["candidate_scope_observation_count"]
        + accounting["quarantined_scope_observation_count"]
        + accounting["conflict_scope_observation_count"]
    )
    if accounting["raw_scope_observation_count"] != scope_total:
        raise ShadowError("result receipt scope accounting mismatch")

    quarantine_counts = _validate_reason_counts(
        receipt["quarantine_reason_counts"],
        label="quarantine_reason_counts",
        quarantine=True,
    )
    hold_counts = _validate_reason_counts(
        receipt["hold_reason_counts"],
        label="hold_reason_counts",
    )
    if sum(quarantine_counts.values()) != accounting[
        "quarantined_scope_observation_count"
    ]:
        raise ShadowError("quarantine reason counts disagree with accounting")
    if any(value != 1 for value in hold_counts.values()):
        raise ShadowError("hold reason counts are not set-like")

    completeness = receipt["completeness"]
    if not isinstance(completeness, bool):
        raise ShadowError("result receipt completeness is not boolean")
    expected_complete = (
        accounting["quarantine_record_count"] == 0
        and accounting["quarantined_scope_observation_count"] == 0
        and accounting["conflict_group_count"] == 0
        and accounting["conflict_scope_observation_count"] == 0
        and not quarantine_counts
        and not hold_counts
    )
    if completeness != expected_complete:
        raise ShadowError("result receipt completeness mismatch")

    return {
        **accounting,
        "completeness": completeness,
        "hold_reason_counts": hold_counts,
        "program_eligibility": _validate_program_eligibility(
            receipt["program_eligibility"], accounting=accounting
        ),
        "quarantine_reason_counts": quarantine_counts,
        "scope_record_count": accounting["canonical_candidate_record_count"],
    }


def validate_snapshot_output(
    snapshot,
    *,
    source: Source,
    raw_sha256: str,
    fetched_at: str,
) -> dict:
    if not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT_FIELDS:
        raise ShadowError("normalized snapshot top-level schema mismatch")
    if snapshot.get("schema_version") != 1:
        raise ShadowError("normalized snapshot schema_version mismatch")

    expected = {
        "normalizer_version": source.normalizer_version,
        "partition": source.partition,
        "provider": source.provider,
        "raw_sha256": raw_sha256,
        "schema_variant": source.schema_variant,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "trust_class": TRUST_CLASS,
    }
    for field, value in expected.items():
        if snapshot.get(field) != value:
            raise ShadowError(f"normalized snapshot {field} mismatch")

    snapshot_time = _parse_timestamp(
        snapshot.get("fetched_at"), label="snapshot fetched_at"
    )
    requested_time = _parse_timestamp(
        fetched_at, label="requested fetched_at"
    )
    if snapshot_time != requested_time:
        raise ShadowError("normalized snapshot fetched_at mismatch")

    programs = snapshot.get("programs")
    records = snapshot.get("records")
    if not isinstance(programs, list) or not isinstance(records, list):
        raise ShadowError("normalized snapshot record collections mismatch")
    program_count = _nonnegative_integer(
        snapshot.get("program_count"), label="program_count"
    )
    scope_count = _nonnegative_integer(
        snapshot.get("scope_record_count"), label="scope_record_count"
    )
    if program_count != len(programs) or scope_count != len(records):
        raise ShadowError("normalized snapshot derived count mismatch")

    asset_counts = _validate_count_map(
        snapshot.get("asset_type_counts"), ASSET_TYPES, label="asset_type_counts"
    )
    scope_counts = _validate_count_map(
        snapshot.get("scope_status_counts"),
        SCOPE_STATUSES,
        label="scope_status_counts",
    )
    actual_assets = {key: 0 for key in ASSET_TYPES}
    actual_scope = {key: 0 for key in SCOPE_STATUSES}
    for record in records:
        if not isinstance(record, dict):
            raise ShadowError("normalized snapshot scope record is not an object")
        asset_type = record.get("asset_type")
        scope_status = record.get("scope_status")
        if asset_type not in actual_assets or scope_status not in actual_scope:
            raise ShadowError("normalized snapshot scope vocabulary mismatch")
        actual_assets[asset_type] += 1
        actual_scope[scope_status] += 1
    if asset_counts != actual_assets or scope_counts != actual_scope:
        raise ShadowError("normalized snapshot count map mismatch")
    if sum(asset_counts.values()) != scope_count or sum(scope_counts.values()) != scope_count:
        raise ShadowError("normalized snapshot count totals mismatch")
    if source.semantics == "catalog_discovery" and records:
        raise ShadowError("catalog discovery snapshot contains scope records")

    semantic_sha = snapshot.get("semantic_sha256")
    if not isinstance(semantic_sha, str) or not SHA256_RE.fullmatch(semantic_sha):
        raise ShadowError("normalized snapshot semantic SHA mismatch")
    semantic = {field: snapshot[field] for field in SEMANTIC_FIELDS}
    expected_semantic_sha = hashlib.sha256(
        _canonical_json(semantic).encode("utf-8")
    ).hexdigest()
    if semantic_sha != expected_semantic_sha:
        raise ShadowError("normalized snapshot semantic SHA mismatch")

    return {
        "candidate_program_count": program_count,
        "candidate_scope_observation_count": scope_count,
        "canonical_candidate_record_count": scope_count,
        "completeness": True,
        "program_eligibility": {
            "eligible_program_count": program_count,
            "held_program_count": 0,
            "held_programs": [],
            "program_eligibility_schema_version": 1,
            "source_hold_required": False,
            "total_program_count": program_count,
            "unattributable_reason_counts": {},
            "unattributable_record_count": 0,
        },
        "conflict_group_count": 0,
        "conflict_scope_observation_count": 0,
        "hold_reason_counts": {},
        "quarantine_reason_counts": {},
        "quarantine_record_count": 0,
        "quarantined_scope_observation_count": 0,
        "raw_program_count": program_count,
        "raw_scope_observation_count": scope_count,
        "scope_record_count": scope_count,
    }


def validate_result_output(
    result_path: Path,
    *,
    source: Source,
    raw_sha256: str,
    fetched_at: str,
    spool: Path,
    toolkit_root: Path | None = None,
    expected_root: Path | None = None,
    expected_head: str = TOOLKIT_HEAD,
    process_runner=run_bounded_process,
) -> dict:
    """Use the pinned toolkit validator and accept only its scrubbed receipt."""

    verify_toolkit_pin(
        toolkit_root,
        expected_root=expected_root,
        expected_head=expected_head,
        normalizer_relative=RESULT_VALIDATOR_RELATIVE,
    )
    try:
        helper_status = RESULT_RECEIPT_HELPER.lstat()
    except OSError as exc:
        raise ShadowError("result receipt helper is unavailable") from exc
    if stat.S_ISLNK(helper_status.st_mode) or not stat.S_ISREG(
        helper_status.st_mode
    ):
        raise ShadowError("result receipt helper is not regular")
    if RESULT_RECEIPT_HELPER.resolve().parent != REPOSITORY_ROOT.resolve():
        raise ShadowError("result receipt helper escaped repository")

    stdout_path = spool / "result-receipt-stdout.json"
    stderr_path = spool / "result-receipt-stderr.txt"
    outcome = process_runner(
        argv=[
            str(PYTHON),
            "-I",
            "-B",
            str(RESULT_RECEIPT_HELPER),
            str(result_path),
        ],
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        timeout_seconds=NORMALIZER_TIMEOUT_SECONDS,
        stdout_limit=MAX_RESULT_RECEIPT_STDOUT_BYTES,
        stderr_limit=MAX_NORMALIZER_STDERR_BYTES,
        environment=_minimal_environment(python=True),
        cwd=spool,
    )
    if (
        outcome.returncode != 0
        or outcome.timed_out
        or outcome.stdout_too_large
        or outcome.stderr_too_large
        or outcome.spawn_failed
    ):
        raise ShadowError("result receipt validation failed")
    try:
        stderr = _read_bounded(
            stderr_path, MAX_NORMALIZER_STDERR_BYTES
        ).decode("utf-8")
        stdout = _read_bounded(
            stdout_path, MAX_RESULT_RECEIPT_STDOUT_BYTES
        ).decode("utf-8")
        if stderr:
            raise ShadowError("result receipt validator wrote stderr")
        receipt = _strict_json(stdout, label="result receipt stdout")
        return validate_result_receipt(
            receipt,
            source=source,
            raw_sha256=raw_sha256,
            fetched_at=fetched_at,
        )
    except (OSError, UnicodeError, ShadowError) as exc:
        raise ShadowError("result receipt output mismatch") from exc


def normalize_body(
    source: Source,
    body_path: Path,
    fetched_at: str,
    spool: Path,
    *,
    toolkit_root: Path | None = None,
    expected_root: Path | None = None,
    expected_head: str = TOOLKIT_HEAD,
    process_runner=run_bounded_process,
    timeout_seconds: float = NORMALIZER_TIMEOUT_SECONDS,
    stdout_limit: int = MAX_NORMALIZER_STDOUT_BYTES,
    stderr_limit: int = MAX_NORMALIZER_STDERR_BYTES,
    result_validator=validate_result_output,
) -> NormalizationOutcome:
    _bounded_positive_number(
        timeout_seconds,
        maximum=NORMALIZER_TIMEOUT_SECONDS,
        label="normalizer timeout",
    )
    for value, maximum, label in (
        (stdout_limit, MAX_NORMALIZER_STDOUT_BYTES, "normalizer stdout limit"),
        (stderr_limit, MAX_NORMALIZER_STDERR_BYTES, "normalizer stderr limit"),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not 1 <= value <= maximum
        ):
            raise ShadowError(f"{label} is outside its closed bound")
    try:
        normalizer = verify_toolkit_pin(
            toolkit_root,
            expected_root=expected_root,
            expected_head=expected_head,
            normalizer_relative=NORMALIZER_BY_CONTRACT[
                source.normalization_contract
            ],
        )
    except ToolkitError as exc:
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, exc.reason_code
        )

    stdout_path = spool / "normalizer-stdout.json"
    stderr_path = spool / "normalizer-stderr.txt"
    argv = [
        str(PYTHON),
        "-I",
        "-B",
        str(normalizer),
        "--provider",
        source.provider,
        "--partition",
        source.partition,
        "--fetched-at",
        fetched_at,
        "--schema-variant",
        source.schema_variant,
        str(body_path),
    ]
    outcome = process_runner(
        argv=argv,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        timeout_seconds=timeout_seconds,
        stdout_limit=stdout_limit,
        stderr_limit=stderr_limit,
        environment=_minimal_environment(python=True),
        cwd=spool,
    )
    if outcome.stdout_too_large or outcome.stderr_too_large:
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_output_too_large"
        )
    if outcome.timed_out:
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_timeout"
        )
    if outcome.spawn_failed:
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_execution_failed"
        )

    try:
        stderr = _read_bounded(stderr_path, stderr_limit).decode("utf-8")
    except (OSError, UnicodeError, ShadowError):
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_output_mismatch"
        )
    if outcome.returncode == 3:
        if stderr == FORMAT_DRIFT_STDERR:
            return NormalizationOutcome(
                NORMALIZATION_FORMAT_DRIFT, "provider_format_drift"
            )
        blocked = _parse_closed_reject(stderr)
        if blocked is not None:
            reject_code, reject_subreason = blocked
            return NormalizationOutcome(
                NORMALIZATION_REJECTED,
                "normalizer_rejected",
                reject_code=reject_code,
                reject_subreason=reject_subreason,
            )
        return NormalizationOutcome(
            NORMALIZATION_REJECTED, "normalizer_rejected"
        )
    if outcome.returncode != 0:
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_execution_failed"
        )
    if stderr:
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_output_mismatch"
        )

    try:
        raw_sha = hashlib.sha256(body_path.read_bytes()).hexdigest()
        if source.normalization_contract == CONTRACT_SNAPSHOT_V1:
            stdout = _read_bounded(stdout_path, stdout_limit).decode("utf-8")
            snapshot = _strict_json(stdout, label="normalizer stdout")
            summary = validate_snapshot_output(
                snapshot,
                source=source,
                raw_sha256=raw_sha,
                fetched_at=fetched_at,
            )
        elif source.normalization_contract == CONTRACT_RESULT_V1:
            summary = result_validator(
                stdout_path,
                source=source,
                raw_sha256=raw_sha,
                fetched_at=fetched_at,
                spool=spool,
                toolkit_root=toolkit_root,
                expected_root=expected_root,
                expected_head=expected_head,
            )
        else:  # _assert_reviewed_source makes this unreachable.
            raise ShadowError("normalization contract is not reviewed")
    except (OSError, UnicodeError, ShadowError):
        return NormalizationOutcome(
            NORMALIZATION_EXECUTION_FAILED, "normalizer_output_mismatch"
        )
    if summary["completeness"]:
        return NormalizationOutcome(
            NORMALIZATION_COMPLETE,
            "complete_candidate_validation_only",
            summary,
            validated_output_path=stdout_path,
        )
    return NormalizationOutcome(
        NORMALIZATION_INCOMPLETE,
        "incomplete_candidate_hold",
        summary,
        validated_output_path=stdout_path,
    )


def _receipt_base(source: Source) -> dict:
    return {
        "byte_count": 0,
        "candidate_program_count": None,
        "candidate_scope_observation_count": None,
        "canonical_candidate_record_count": None,
        "completeness": None,
        "conflict_group_count": None,
        "conflict_scope_observation_count": None,
        "decision_status": DECISION_NOT_EVALUATED,
        "duration_seconds": 0.0,
        "endpoint": source.endpoint,
        "evidence_schema_version": 2,
        "fetched_at": None,
        "hold_reason_counts": None,
        "http_code": None,
        "logical_provider": source.logical_provider,
        "normalization_contract": source.normalization_contract,
        "normalization_status": NORMALIZATION_NOT_RUN,
        "normalizer_version": source.normalizer_version,
        "partition": source.partition,
        "program_eligibility": None,
        "provider": source.provider,
        "quarantine_reason_counts": None,
        "quarantine_record_count": None,
        "quarantined_scope_observation_count": None,
        "raw_sha256": None,
        "raw_program_count": None,
        "raw_scope_observation_count": None,
        "reason_code": None,
        "reject_code": None,
        "reject_subreason": None,
        "schema_variant": source.schema_variant,
        "scope_record_count": None,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "transport_status": TRANSPORT_SOURCE_UNAVAILABLE,
        "trust_class": TRUST_CLASS,
        "upstream_id": source.upstream_id,
    }


def validate_receipt(receipt: dict, *, source: Source) -> None:
    if set(receipt) != RECEIPT_FIELDS:
        raise ShadowError("evidence receipt fields changed")
    expected_identity = {
        "endpoint": source.endpoint,
        "logical_provider": source.logical_provider,
        "normalization_contract": source.normalization_contract,
        "normalizer_version": source.normalizer_version,
        "partition": source.partition,
        "provider": source.provider,
        "schema_variant": source.schema_variant,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "trust_class": TRUST_CLASS,
        "upstream_id": source.upstream_id,
    }
    if any(receipt[field] != value for field, value in expected_identity.items()):
        raise ShadowError("evidence receipt identity or health dimension changed")
    if receipt["evidence_schema_version"] != 2:
        raise ShadowError("evidence schema version changed")
    if receipt["transport_status"] not in TRANSPORT_STATUSES:
        raise ShadowError("evidence transport status is not closed")
    if receipt["normalization_status"] not in NORMALIZATION_STATUSES:
        raise ShadowError("evidence normalization status is not closed")
    if receipt["decision_status"] not in DECISION_STATUSES:
        raise ShadowError("evidence decision status is not closed")
    if receipt["reason_code"] is not None and (
        receipt["reason_code"] not in REASON_CODES
    ):
        raise ShadowError("evidence receipt reason is not closed")
    reject_code = receipt["reject_code"]
    reject_subreason = receipt["reject_subreason"]
    if reject_code is None:
        if reject_subreason is not None:
            raise ShadowError("evidence reject subreason has no reject code")
    elif not _valid_closed_reject_pair(reject_code, reject_subreason):
        raise ShadowError("evidence reject protocol is not closed")
    if reject_code is not None and (
        receipt["normalization_status"] != NORMALIZATION_REJECTED
        or receipt["reason_code"] != "normalizer_rejected"
    ):
        raise ShadowError("evidence reject protocol has an invalid status")
    if receipt["normalization_status"] != NORMALIZATION_REJECTED and (
        reject_code is not None or reject_subreason is not None
    ):
        raise ShadowError("non-reject evidence contains reject protocol fields")
    if not isinstance(receipt["duration_seconds"], (int, float)) or not math.isfinite(
        receipt["duration_seconds"]
    ) or receipt["duration_seconds"] < 0:
        raise ShadowError("evidence duration is invalid")
    _nonnegative_integer(receipt["byte_count"], label="evidence byte_count")
    if receipt["fetched_at"] is not None:
        _parse_timestamp(receipt["fetched_at"], label="evidence fetched_at")
    if receipt["raw_sha256"] is not None and (
        not isinstance(receipt["raw_sha256"], str)
        or not SHA256_RE.fullmatch(receipt["raw_sha256"])
    ):
        raise ShadowError("evidence raw SHA is invalid")
    http_code = receipt["http_code"]
    if http_code is not None and (
        isinstance(http_code, bool)
        or not isinstance(http_code, int)
        or not 100 <= http_code <= 599
    ):
        raise ShadowError("evidence HTTP code is invalid")
    if receipt["reason_code"] is None:
        raise ShadowError("evidence receipt has no bounded reason")
    if receipt["transport_status"] == TRANSPORT_FETCHED and (
        http_code is None
        or not 200 <= http_code <= 299
        or receipt["raw_sha256"] is None
        or receipt["fetched_at"] is None
    ):
        raise ShadowError("fetched evidence transport receipt is incomplete")

    summary_fields = (
        "candidate_program_count",
        "candidate_scope_observation_count",
        "canonical_candidate_record_count",
        "conflict_group_count",
        "conflict_scope_observation_count",
        "hold_reason_counts",
        "quarantine_reason_counts",
        "quarantine_record_count",
        "quarantined_scope_observation_count",
        "raw_program_count",
        "raw_scope_observation_count",
        "scope_record_count",
    )
    candidate = receipt["normalization_status"] in {
        NORMALIZATION_COMPLETE,
        NORMALIZATION_INCOMPLETE,
    }
    if candidate:
        if receipt["transport_status"] != TRANSPORT_FETCHED:
            raise ShadowError("candidate evidence was not fetched")
        if any(receipt[field] is None for field in summary_fields):
            raise ShadowError("candidate evidence summary is incomplete")
        for field in summary_fields:
            if field.endswith("_counts"):
                continue
            _nonnegative_integer(receipt[field], label=f"evidence {field}")
        quarantine_counts = _validate_reason_counts(
            receipt["quarantine_reason_counts"],
            label="evidence quarantine_reason_counts",
            quarantine=True,
        )
        hold_counts = _validate_reason_counts(
            receipt["hold_reason_counts"],
            label="evidence hold_reason_counts",
        )
        if sum(quarantine_counts.values()) != receipt[
            "quarantined_scope_observation_count"
        ]:
            raise ShadowError("evidence quarantine accounting mismatch")
        if any(value != 1 for value in hold_counts.values()):
            raise ShadowError("evidence hold reasons are not set-like")
        if receipt["raw_program_count"] != receipt[
            "candidate_program_count"
        ]:
            raise ShadowError("evidence program accounting mismatch")
        if receipt["raw_scope_observation_count"] != (
            receipt["candidate_scope_observation_count"]
            + receipt["quarantined_scope_observation_count"]
            + receipt["conflict_scope_observation_count"]
        ):
            raise ShadowError("evidence scope accounting mismatch")
        if receipt["scope_record_count"] != receipt[
            "canonical_candidate_record_count"
        ]:
            raise ShadowError("evidence candidate record count mismatch")
    else:
        if any(receipt[field] is not None for field in summary_fields):
            raise ShadowError("non-candidate evidence exposes result data")
        if receipt["completeness"] is not None:
            raise ShadowError("non-candidate evidence has completeness")

    status = receipt["normalization_status"]
    if receipt["transport_status"] == TRANSPORT_SOURCE_UNAVAILABLE:
        if status != NORMALIZATION_NOT_RUN:
            raise ShadowError("unavailable transport ran normalization")
    elif status == NORMALIZATION_NOT_RUN:
        raise ShadowError("fetched evidence did not finish normalization")
    if status == NORMALIZATION_COMPLETE:
        if receipt["completeness"] is not True:
            raise ShadowError("complete candidate is not complete")
        if receipt["decision_status"] != DECISION_NOT_EVALUATED:
            raise ShadowError("complete candidate received a decision")
    elif status == NORMALIZATION_INCOMPLETE:
        if receipt["completeness"] is not False:
            raise ShadowError("incomplete candidate is marked complete")
        if receipt["decision_status"] != DECISION_HOLD:
            raise ShadowError("incomplete candidate is not held")
        if not receipt["hold_reason_counts"]:
            raise ShadowError("held candidate has no closed hold reason")
    elif receipt["decision_status"] != DECISION_NOT_EVALUATED:
        raise ShadowError("non-candidate received a decision")


def _cleanup_private_temp(path: Path, *, strict: bool) -> None:
    if not strict:
        shutil.rmtree(path, ignore_errors=True)
        return
    try:
        shutil.rmtree(path)
    except OSError as exc:
        raise PersistenceError("sensitive temp cleanup failed") from exc
    if path.exists() or path.is_symlink():
        raise PersistenceError("sensitive temp cleanup failed")


def process_source(
    source: Source,
    *,
    process_runner=run_bounded_process,
    normalizer=normalize_body,
    max_raw_bytes: int = MAX_RAW_BYTES,
    temp_parent: Path | None = None,
    observation_store_root: Path | None = None,
    run_id: str | None = None,
    persistence_runner=run_bounded_process,
    persister=persist_candidate_observation,
) -> dict:
    store_enabled = observation_store_root is not None
    if store_enabled and (
        not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id)
    ):
        raise PersistenceError("store-enabled source has invalid run id")
    started = time.monotonic()
    temporary = Path(
        tempfile.mkdtemp(
            prefix="bb-provider-shadow-",
            dir=str(temp_parent) if temp_parent is not None else None,
        )
    )
    try:
        temporary.chmod(DIR_MODE)
        _assert_disjoint(temporary)
        if store_enabled and _paths_overlap(
            temporary, Path(observation_store_root)
        ):
            raise PersistenceError("store root overlaps sensitive temp")
    except BaseException:
        _cleanup_private_temp(temporary, strict=store_enabled)
        raise
    receipt = _receipt_base(source)
    try:
        body_path = temporary / "body.json"
        fetch = fetch_source(
            source,
            body_path=body_path,
            spool=temporary,
            process_runner=process_runner,
            max_raw_bytes=max_raw_bytes,
        )
        receipt.update(
            {
                "byte_count": fetch.byte_count,
                "fetched_at": fetch.fetched_at,
                "http_code": fetch.http_code,
                "normalization_status": fetch.normalization_status,
                "raw_sha256": fetch.raw_sha256,
                "reason_code": fetch.reason_code,
                "transport_status": fetch.transport_status,
            }
        )
        if fetch.normalization_status != NORMALIZATION_NOT_RUN:
            return receipt
        if fetch.transport_status != TRANSPORT_FETCHED:
            return receipt

        normalized = normalizer(
            source,
            body_path,
            fetch.fetched_at,
            temporary,
        )
        receipt["normalization_status"] = normalized.normalization_status
        receipt["reason_code"] = normalized.reason_code
        receipt["reject_code"] = normalized.reject_code
        receipt["reject_subreason"] = normalized.reject_subreason
        if normalized.normalization_status in {
            NORMALIZATION_COMPLETE,
            NORMALIZATION_INCOMPLETE,
        }:
            if normalized.summary is None:
                raise ShadowError("candidate normalizer omitted its summary")
            receipt.update(normalized.summary)
        if normalized.normalization_status == NORMALIZATION_INCOMPLETE:
            receipt["decision_status"] = DECISION_HOLD
        if normalized.normalization_status in {
            NORMALIZATION_COMPLETE,
            NORMALIZATION_INCOMPLETE,
        } and store_enabled:
            persister(
                source,
                normalized,
                store_root=Path(observation_store_root),
                run_id=run_id,
                raw_byte_count=fetch.byte_count,
                spool=temporary,
                process_runner=persistence_runner,
            )
        return receipt
    finally:
        receipt["duration_seconds"] = round(
            time.monotonic() - started, 6
        )
        _cleanup_private_temp(temporary, strict=store_enabled)


def _path_is_within(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _paths_overlap(first: Path, second: Path) -> bool:
    first_resolved = Path(first).resolve(strict=False)
    second_resolved = Path(second).resolve(strict=False)
    return _path_is_within(first_resolved, second_resolved) or _path_is_within(
        second_resolved, first_resolved
    )


def _assert_disjoint(path: Path) -> None:
    resolved = path.resolve(strict=False)
    for repository in (REPOSITORY_ROOT.resolve(), resolve_toolkit_root().resolve()):
        if _path_is_within(resolved, repository) or _path_is_within(
            repository, resolved
        ):
            raise ShadowError("shadow evidence root overlaps a repository")


def _secure_directory(path: Path, *, create: bool) -> None:
    if path.is_symlink():
        raise ShadowError("shadow evidence directory is a symlink")
    if not path.exists():
        if not create:
            raise ShadowError("shadow evidence directory is unavailable")
        path.mkdir(mode=DIR_MODE)
    status = path.stat()
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != os.getuid():
        raise ShadowError("shadow evidence directory is not private")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        raise ShadowError("shadow evidence directory mode is not 0700")


def prepare_evidence_root(path: Path) -> Path:
    path = Path(path)
    if not path.is_absolute():
        raise ShadowError("shadow evidence root must be absolute")
    for component in (path, *path.parents):
        if component.exists() and component.is_symlink():
            raise ShadowError("shadow evidence root traverses a symlink")
    _assert_disjoint(path)
    if not path.parent.is_dir():
        raise ShadowError("shadow evidence root parent is unavailable")
    _secure_directory(path, create=True)
    current = path
    for name in ("v2", "runs"):
        current = current / name
        _secure_directory(current, create=True)
    return path.resolve()


def _atomic_json(path: Path, document: dict) -> None:
    payload = _canonical_json(document).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(FILE_MODE)
        os.replace(temporary, path)
        path.chmod(FILE_MODE)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def run_shadow(
    *,
    evidence_root: Path,
    run_id: str,
    sources: tuple[Source, ...] | None = None,
    process_runner=run_bounded_process,
    normalizer=normalize_body,
    max_raw_bytes: int = MAX_RAW_BYTES,
    temp_parent: Path | None = None,
    observation_store_root: Path | None = None,
    persistence_runner=run_bounded_process,
    store_preparer=prepare_observation_store,
    persister=persist_candidate_observation,
) -> Path:
    if not RUN_ID_RE.fullmatch(run_id):
        raise ShadowError("run id has an unsupported shape")
    if observation_store_root is None:
        # Preserve the pre-store order and behavior exactly when persistence
        # is not explicitly requested.
        verify_curl_capability()
        root = prepare_evidence_root(evidence_root)
    else:
        observation_store_root = Path(observation_store_root)
        if _paths_overlap(Path(evidence_root), observation_store_root):
            raise PersistenceError("store root overlaps evidence root")
        root = prepare_evidence_root(evidence_root)
        store_preparer(
            observation_store_root,
            temp_parent=temp_parent,
            process_runner=persistence_runner,
        )
        # Store validation and preparation must finish before even curl's
        # offline capability check, and therefore before the first request.
        verify_curl_capability()
    reviewed = load_registry()
    selected = reviewed if sources is None else tuple(sources)
    if (
        len(selected) != 6
        or len({item.source_key for item in selected}) != 6
        or set(selected) != set(reviewed)
    ):
        raise ShadowError("shadow run requires exactly the reviewed sources")

    # The reviewed set is what must be present; the active set is what runs.
    # A deferred source contributes no request, no receipt and no evidence
    # entry — it is simply not part of this run, not a status.
    active = tuple(item for item in selected if item.enabled)
    if not active:
        raise ShadowError("shadow run requires at least one active source")

    runs = root / "v2" / "runs"
    final = runs / run_id
    if final.exists() or final.is_symlink():
        raise ShadowError("shadow run id already exists")
    staging = runs / f".{run_id}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    staging.mkdir(mode=DIR_MODE)
    source_root = staging / "sources"
    source_root.mkdir(mode=DIR_MODE)
    rows = []
    try:
        for source in active:
            receipt = process_source(
                source,
                process_runner=process_runner,
                normalizer=normalizer,
                max_raw_bytes=max_raw_bytes,
                temp_parent=temp_parent,
                observation_store_root=observation_store_root,
                run_id=run_id,
                persistence_runner=persistence_runner,
                persister=persister,
            )
            validate_receipt(receipt, source=source)
            directory = source_root / source.source_key
            directory.mkdir(mode=DIR_MODE)
            _atomic_json(directory / "evidence.json", receipt)
            rows.append(
                {
                    "decision_status": receipt["decision_status"],
                    "evidence": f"sources/{source.source_key}/evidence.json",
                    "logical_provider": source.logical_provider,
                    "normalization_status": receipt["normalization_status"],
                    "partition": source.partition,
                    "provider": source.provider,
                    "reason_code": receipt["reason_code"],
                    "reject_code": receipt["reject_code"],
                    "reject_subreason": receipt["reject_subreason"],
                    "source_id": source.source_id,
                    "source_key": source.source_key,
                    "transport_status": receipt["transport_status"],
                    "upstream_id": source.upstream_id,
                }
            )

        transport_status_counts = {
            status: 0 for status in sorted(TRANSPORT_STATUSES)
        }
        normalization_status_counts = {
            status: 0 for status in sorted(NORMALIZATION_STATUSES)
        }
        decision_status_counts = {
            status: 0 for status in sorted(DECISION_STATUSES)
        }
        upstream_transport_status_counts = {
            upstream_id: {
                status: 0 for status in sorted(TRANSPORT_STATUSES)
            }
            for upstream_id in sorted({row["upstream_id"] for row in rows})
        }
        upstream_normalization_status_counts = {
            upstream_id: {
                status: 0 for status in sorted(NORMALIZATION_STATUSES)
            }
            for upstream_id in sorted({row["upstream_id"] for row in rows})
        }
        upstream_decision_status_counts = {
            upstream_id: {
                status: 0 for status in sorted(DECISION_STATUSES)
            }
            for upstream_id in sorted({row["upstream_id"] for row in rows})
        }
        for row in rows:
            upstream_id = row["upstream_id"]
            for field, counts, upstream_counts in (
                (
                    "transport_status",
                    transport_status_counts,
                    upstream_transport_status_counts,
                ),
                (
                    "normalization_status",
                    normalization_status_counts,
                    upstream_normalization_status_counts,
                ),
                (
                    "decision_status",
                    decision_status_counts,
                    upstream_decision_status_counts,
                ),
            ):
                value = row[field]
                counts[value] += 1
                upstream_counts[upstream_id][value] += 1
        reject_code_counts = {}
        reject_subreason_counts = {}
        quarantine_reason_counts = {}
        hold_reason_counts = {}
        total_quarantine_record_count = 0
        total_quarantined_scope_observation_count = 0
        total_conflict_group_count = 0
        total_conflict_scope_observation_count = 0
        for row in rows:
            reject_code = row["reject_code"]
            reject_subreason = row["reject_subreason"]
            if reject_code is None:
                continue
            reject_code_counts[reject_code] = (
                reject_code_counts.get(reject_code, 0) + 1
            )
            if reject_subreason is not None:
                key = f"{reject_code}:{reject_subreason}"
                reject_subreason_counts[key] = (
                    reject_subreason_counts.get(key, 0) + 1
                )
        for source in active:
            evidence_path = (
                source_root / source.source_key / "evidence.json"
            )
            receipt = _strict_json(
                evidence_path.read_text(encoding="utf-8"),
                label="published evidence receipt",
            )
            if receipt["quarantine_record_count"] is not None:
                total_quarantine_record_count += receipt[
                    "quarantine_record_count"
                ]
                total_quarantined_scope_observation_count += receipt[
                    "quarantined_scope_observation_count"
                ]
                total_conflict_group_count += receipt["conflict_group_count"]
                total_conflict_scope_observation_count += receipt[
                    "conflict_scope_observation_count"
                ]
                for target, field in (
                    (quarantine_reason_counts, "quarantine_reason_counts"),
                    (hold_reason_counts, "hold_reason_counts"),
                ):
                    for key, value in receipt[field].items():
                        target[key] = target.get(key, 0) + value
        manifest = {
            "decision_status_counts": decision_status_counts,
            "hold_reason_counts": {
                key: hold_reason_counts[key] for key in sorted(hold_reason_counts)
            },
            "normalization_status_counts": normalization_status_counts,
            "quarantine_reason_counts": {
                key: quarantine_reason_counts[key]
                for key in sorted(quarantine_reason_counts)
            },
            "reject_code_counts": {
                key: reject_code_counts[key]
                for key in sorted(reject_code_counts)
            },
            "reject_subreason_counts": {
                key: reject_subreason_counts[key]
                for key in sorted(reject_subreason_counts)
            },
            "run_manifest_version": 2,
            "run_id": run_id,
            "source_count": len(rows),
            "sources": sorted(rows, key=lambda item: item["source_key"]),
            "total_conflict_group_count": total_conflict_group_count,
            "total_conflict_scope_observation_count": (
                total_conflict_scope_observation_count
            ),
            "total_quarantine_record_count": total_quarantine_record_count,
            "total_quarantined_scope_observation_count": (
                total_quarantined_scope_observation_count
            ),
            "transport_status_counts": transport_status_counts,
            "upstream_decision_status_counts": (
                upstream_decision_status_counts
            ),
            "upstream_normalization_status_counts": (
                upstream_normalization_status_counts
            ),
            "upstream_transport_status_counts": upstream_transport_status_counts,
        }
        _atomic_json(staging / "run.json", manifest)
        os.rename(staging, final)
        return final
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Fetch the active reviewed providers into summary-only local "
            "shadow evidence. No production state or alert integration."
        )
    )
    parser.add_argument(
        "--evidence-root",
        required=True,
        type=Path,
        help="absolute private output root outside both repositories",
    )
    parser.add_argument(
        "--run-id",
        required=True,
        help="new run-scoped evidence directory name",
    )
    parser.add_argument(
        "--observation-store-root",
        type=Path,
        help=(
            "optional absolute private local observation store root; "
            "no default or environment fallback"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        sources = load_registry()
        # Refuse before the first network request, then verify again before
        # every individual normalizer invocation inside normalize_body().
        verify_normalization_tools()
        destination = run_shadow(
            evidence_root=args.evidence_root,
            run_id=args.run_id,
            sources=sources,
            observation_store_root=args.observation_store_root,
        )
        manifest = _strict_json(
            (destination / "run.json").read_text(encoding="utf-8"),
            label="run manifest",
        )
    except (ShadowError, OSError) as exc:
        print(f"provider_shadow=REJECT reason={type(exc).__name__}")
        return 2

    transport_counts = manifest["transport_status_counts"]
    normalization_counts = manifest["normalization_status_counts"]
    decision_counts = manifest["decision_status_counts"]
    print(f"provider_shadow_run={args.run_id}")
    print(f"provider_shadow_sources={manifest['source_count']}")
    for label, statuses, counts in (
        ("transport", TRANSPORT_STATUSES, transport_counts),
        ("normalization", NORMALIZATION_STATUSES, normalization_counts),
        ("decision", DECISION_STATUSES, decision_counts),
    ):
        for status in sorted(statuses):
            print(f"provider_shadow_{label}_{status.lower()}={counts[status]}")
    candidates = (
        normalization_counts[NORMALIZATION_COMPLETE]
        + normalization_counts[NORMALIZATION_INCOMPLETE]
    )
    # Success is every active source producing a candidate, whatever the
    # active count is; run_shadow already refuses an empty active set.
    active_source_count = manifest["source_count"]
    return 0 if candidates == active_source_count else 1


if __name__ == "__main__":
    raise SystemExit(main())
