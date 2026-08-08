#!/usr/bin/env python3
"""Bounded provider transport and summary-only shadow evidence.

This command is deliberately separate from monitor.sh.  It fetches the six
reviewed public sources, invokes one exact offline bb-toolkit normalizer, and
publishes only bounded receipts outside both repositories.  It does not read
or write production state and has no alert/event execution path.
"""

from __future__ import annotations

import argparse
import hashlib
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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


REPOSITORY_ROOT = Path(__file__).resolve().parent
REGISTRY_PATH = REPOSITORY_ROOT / "provider_shadow_sources.json"

TOOLKIT_ROOT = Path("/home/mich45/bb-toolkit")
TOOLKIT_HEAD = "fabd82f26a74714803044b53413f6f640568bdc7"
NORMALIZER_RELATIVE = Path(
    "program-intelligence/bin/bb-provider-normalize"
)

PYTHON = Path("/usr/bin/python3")
CURL = Path("/usr/bin/curl")
GIT = Path("/usr/bin/git")
MINIMUM_CURL_VERSION = (8, 4, 0)

# Source of truth: bb-toolkit fabd82f, bbprogram/provider_base.py.
MAX_RAW_BYTES = 64 * 1024 * 1024
MAX_NORMALIZER_STDOUT_BYTES = 256 * 1024 * 1024
MAX_NORMALIZER_STDERR_BYTES = 64 * 1024
MAX_CURL_STDOUT_BYTES = 32
MAX_CURL_STDERR_BYTES = 64 * 1024

CONNECT_TIMEOUT_SECONDS = 10
TOTAL_TIMEOUT_SECONDS = 60
NORMALIZER_TIMEOUT_SECONDS = 120
POLL_INTERVAL_SECONDS = 0.02

DIR_MODE = 0o700
FILE_MODE = 0o600

STATUS_SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
STATUS_REJECT = "REJECT"
STATUS_FORMAT_DRIFT = "FORMAT_DRIFT"
STATUS_NORMALIZED = "NORMALIZED"
STATUSES = frozenset(
    {
        STATUS_SOURCE_UNAVAILABLE,
        STATUS_REJECT,
        STATUS_FORMAT_DRIFT,
        STATUS_NORMALIZED,
    }
)

REASON_CODES = frozenset(
    {
        "body_too_large",
        "empty_body",
        "html_body",
        "http_non_2xx",
        "http_redirect",
        "invalid_utf8",
        "normalizer_execution_failed",
        "normalizer_output_mismatch",
        "normalizer_output_too_large",
        "normalizer_rejected",
        "normalizer_timeout",
        "normalized_validation_only",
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
        "asset_type_counts",
        "byte_count",
        "duration_seconds",
        "endpoint",
        "fetched_at",
        "http_code",
        "in_scope_count",
        "logical_provider",
        "normalizer_version",
        "out_of_scope_count",
        "partition",
        "program_count",
        "provider",
        "raw_sha256",
        "reason_code",
        "reject_code",
        "reject_subreason",
        "schema_variant",
        "scope_record_count",
        "semantic_sha256",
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

RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HTML_PREFIXES = ("<!doctype html", "<html", "<head", "<body")

REGISTRY_FIELDS = frozenset(
    {
        "endpoint",
        "logical_provider",
        "normalizer_version",
        "partition",
        "provider",
        "schema_variant",
        "semantics",
        "source_id",
        "upstream_id",
    }
)

EXPECTED_SOURCES = {
    ("arkadiyt/bounty-targets-data", "bugcrowd"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
        "logical_provider": "bugcrowd",
        "source_id": "arkadiyt:bounty-targets-data:bugcrowd",
        "schema_variant": "arkadiyt-bugcrowd-v2",
        "semantics": "program_scope",
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "federacy"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/federacy_data.json",
        "logical_provider": "federacy",
        "source_id": "arkadiyt:bounty-targets-data:federacy",
        "schema_variant": "arkadiyt-federacy-v2",
        "semantics": "program_scope",
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "hackerone"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
        "logical_provider": "hackerone",
        "source_id": "arkadiyt:bounty-targets-data:hackerone",
        "schema_variant": "arkadiyt-hackerone-v2",
        "semantics": "program_scope",
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "intigriti"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
        "logical_provider": "intigriti",
        "source_id": "arkadiyt:bounty-targets-data:intigriti",
        "schema_variant": "arkadiyt-intigriti-v2",
        "semantics": "program_scope",
        "upstream_id": "arkadiyt",
    },
    ("arkadiyt/bounty-targets-data", "yeswehack"): {
        "endpoint": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
        "logical_provider": "yeswehack",
        "source_id": "arkadiyt:bounty-targets-data:yeswehack",
        "schema_variant": "arkadiyt-yeswehack-v2",
        "semantics": "program_scope",
        "upstream_id": "arkadiyt",
    },
    ("projectdiscovery/public-bugbounty-programs", "catalog"): {
        "endpoint": "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/dist/data.json",
        "logical_provider": "catalog",
        "source_id": "projectdiscovery:public-bugbounty-programs:catalog",
        "schema_variant": "projectdiscovery-dist-data-v2",
        "semantics": "catalog_discovery",
        "upstream_id": "projectdiscovery",
    },
}


class ShadowError(ValueError):
    """A bounded, operator-safe contract failure."""


class ToolkitError(ShadowError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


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
    status: str
    reason_code: str | None
    http_code: int | None
    raw_sha256: str | None
    byte_count: int
    fetched_at: str


@dataclass(frozen=True)
class NormalizationOutcome:
    status: str
    reason_code: str
    snapshot: dict | None = None
    reject_code: str | None = None
    reject_subreason: str | None = None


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
    if document["schema_version"] != 1:
        raise ShadowError("provider registry schema_version must be 1")

    rows = document["sources"]
    if not isinstance(rows, list) or len(rows) != 6:
        raise ShadowError("provider registry must contain exactly six sources")

    sources = []
    seen_keys = set()
    seen_ids = set()

    for row in rows:
        if not isinstance(row, dict) or set(row) != REGISTRY_FIELDS:
            raise ShadowError("provider registry source contract changed")
        if not all(isinstance(row[field], str) and row[field] for field in row):
            raise ShadowError("provider registry source fields must be strings")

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
            [str(CURL), "--version"],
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
            [str(GIT), "-C", str(root), *arguments],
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
    root: Path = TOOLKIT_ROOT,
    *,
    expected_root: Path = TOOLKIT_ROOT,
    expected_head: str = TOOLKIT_HEAD,
    normalizer_relative: Path = NORMALIZER_RELATIVE,
) -> Path:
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


def _read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ShadowError("bounded file exceeded its limit")
    return data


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
        str(CURL),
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
            STATUS_REJECT,
            "body_too_large",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.stdout_too_large or outcome.stderr_too_large:
        return FetchOutcome(
            STATUS_SOURCE_UNAVAILABLE,
            "transport_output_too_large",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.timed_out or outcome.returncode == 28:
        return FetchOutcome(
            STATUS_SOURCE_UNAVAILABLE,
            "transport_timeout",
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if outcome.spawn_failed:
        return FetchOutcome(
            STATUS_SOURCE_UNAVAILABLE,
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
            STATUS_SOURCE_UNAVAILABLE,
            reason,
            http_code,
            None,
            byte_count,
            fetched_at,
        )
    if http_code is None:
        return FetchOutcome(
            STATUS_SOURCE_UNAVAILABLE,
            "transport_metadata_invalid",
            None,
            None,
            byte_count,
            fetched_at,
        )
    if not 200 <= http_code <= 299:
        reason = "http_redirect" if 300 <= http_code <= 399 else "http_non_2xx"
        return FetchOutcome(
            STATUS_SOURCE_UNAVAILABLE,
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
            STATUS_REJECT,
            "invalid_utf8",
            http_code,
            digest,
            byte_count,
            fetched_at,
        )
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        return FetchOutcome(
            STATUS_REJECT,
            "empty_body",
            http_code,
            digest,
            byte_count,
            fetched_at,
        )
    if stripped.lower().startswith(HTML_PREFIXES):
        return FetchOutcome(
            STATUS_REJECT,
            "html_body",
            http_code,
            digest,
            byte_count,
            fetched_at,
        )
    return FetchOutcome(
        STATUS_NORMALIZED,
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
        "asset_type_counts": asset_counts,
        "in_scope_count": scope_counts["in_scope"],
        "out_of_scope_count": scope_counts["out_of_scope"],
        "program_count": program_count,
        "scope_record_count": scope_count,
        "semantic_sha256": semantic_sha,
    }


def normalize_body(
    source: Source,
    body_path: Path,
    fetched_at: str,
    spool: Path,
    *,
    toolkit_root: Path = TOOLKIT_ROOT,
    expected_root: Path = TOOLKIT_ROOT,
    expected_head: str = TOOLKIT_HEAD,
    process_runner=run_bounded_process,
    timeout_seconds: float = NORMALIZER_TIMEOUT_SECONDS,
    stdout_limit: int = MAX_NORMALIZER_STDOUT_BYTES,
    stderr_limit: int = MAX_NORMALIZER_STDERR_BYTES,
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
        )
    except ToolkitError as exc:
        return NormalizationOutcome(STATUS_REJECT, exc.reason_code)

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
            STATUS_REJECT, "normalizer_output_too_large"
        )
    if outcome.timed_out:
        return NormalizationOutcome(STATUS_REJECT, "normalizer_timeout")
    if outcome.spawn_failed:
        return NormalizationOutcome(
            STATUS_REJECT, "normalizer_execution_failed"
        )

    try:
        stderr = _read_bounded(stderr_path, stderr_limit).decode("utf-8")
    except (OSError, UnicodeError, ShadowError):
        return NormalizationOutcome(
            STATUS_REJECT, "normalizer_output_mismatch"
        )
    if outcome.returncode == 3:
        if stderr == FORMAT_DRIFT_STDERR:
            return NormalizationOutcome(
                STATUS_FORMAT_DRIFT, "provider_format_drift"
            )
        blocked = _parse_closed_reject(stderr)
        if blocked is not None:
            reject_code, reject_subreason = blocked
            return NormalizationOutcome(
                STATUS_REJECT,
                "normalizer_rejected",
                reject_code=reject_code,
                reject_subreason=reject_subreason,
            )
        return NormalizationOutcome(STATUS_REJECT, "normalizer_rejected")
    if outcome.returncode != 0:
        return NormalizationOutcome(
            STATUS_REJECT, "normalizer_execution_failed"
        )
    if stderr:
        return NormalizationOutcome(
            STATUS_REJECT, "normalizer_output_mismatch"
        )

    try:
        stdout = _read_bounded(stdout_path, stdout_limit).decode("utf-8")
        snapshot = _strict_json(stdout, label="normalizer stdout")
        raw_sha = hashlib.sha256(body_path.read_bytes()).hexdigest()
        validate_snapshot_output(
            snapshot,
            source=source,
            raw_sha256=raw_sha,
            fetched_at=fetched_at,
        )
    except (OSError, UnicodeError, ShadowError):
        return NormalizationOutcome(
            STATUS_REJECT, "normalizer_output_mismatch"
        )
    return NormalizationOutcome(
        STATUS_NORMALIZED,
        "normalized_validation_only",
        snapshot,
    )


def _receipt_base(source: Source) -> dict:
    return {
        "asset_type_counts": None,
        "byte_count": 0,
        "duration_seconds": 0.0,
        "endpoint": source.endpoint,
        "fetched_at": None,
        "http_code": None,
        "in_scope_count": None,
        "logical_provider": source.logical_provider,
        "normalizer_version": source.normalizer_version,
        "out_of_scope_count": None,
        "partition": source.partition,
        "program_count": None,
        "provider": source.provider,
        "raw_sha256": None,
        "reason_code": None,
        "reject_code": None,
        "reject_subreason": None,
        "schema_variant": source.schema_variant,
        "scope_record_count": None,
        "semantic_sha256": None,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "transport_status": None,
        "trust_class": TRUST_CLASS,
        "upstream_id": source.upstream_id,
    }


def validate_receipt(receipt: dict, *, source: Source) -> None:
    if set(receipt) != RECEIPT_FIELDS:
        raise ShadowError("evidence receipt fields changed")
    expected_identity = {
        "endpoint": source.endpoint,
        "logical_provider": source.logical_provider,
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
    if receipt["transport_status"] not in STATUSES:
        raise ShadowError("evidence receipt status is not closed")
    if receipt["reason_code"] not in REASON_CODES:
        raise ShadowError("evidence receipt reason is not closed")
    reject_code = receipt["reject_code"]
    reject_subreason = receipt["reject_subreason"]
    if reject_code is None:
        if reject_subreason is not None:
            raise ShadowError("evidence reject subreason has no reject code")
    elif not _valid_closed_reject_pair(reject_code, reject_subreason):
        raise ShadowError("evidence reject protocol is not closed")
    if reject_code is not None and (
        receipt["transport_status"] != STATUS_REJECT
        or receipt["reason_code"] != "normalizer_rejected"
    ):
        raise ShadowError("evidence reject protocol has an invalid status")
    if receipt["transport_status"] != STATUS_REJECT and (
        reject_code is not None or reject_subreason is not None
    ):
        raise ShadowError("non-reject evidence contains reject protocol fields")
    if not isinstance(receipt["duration_seconds"], (int, float)) or not math.isfinite(
        receipt["duration_seconds"]
    ) or receipt["duration_seconds"] < 0:
        raise ShadowError("evidence duration is invalid")
    _nonnegative_integer(receipt["byte_count"], label="evidence byte_count")
    if receipt["transport_status"] == STATUS_NORMALIZED:
        for field in (
            "asset_type_counts",
            "fetched_at",
            "in_scope_count",
            "out_of_scope_count",
            "program_count",
            "raw_sha256",
            "scope_record_count",
            "semantic_sha256",
        ):
            if receipt[field] is None:
                raise ShadowError("normalized evidence is incomplete")


def process_source(
    source: Source,
    *,
    process_runner=run_bounded_process,
    normalizer=normalize_body,
    max_raw_bytes: int = MAX_RAW_BYTES,
    temp_parent: Path | None = None,
) -> dict:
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
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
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
                "raw_sha256": fetch.raw_sha256,
                "reason_code": fetch.reason_code,
                "transport_status": fetch.status,
            }
        )
        if fetch.status != STATUS_NORMALIZED:
            return receipt

        normalized = normalizer(
            source,
            body_path,
            fetch.fetched_at,
            temporary,
        )
        receipt["transport_status"] = normalized.status
        receipt["reason_code"] = normalized.reason_code
        receipt["reject_code"] = normalized.reject_code
        receipt["reject_subreason"] = normalized.reject_subreason
        if normalized.status == STATUS_NORMALIZED:
            summary = validate_snapshot_output(
                normalized.snapshot,
                source=source,
                raw_sha256=fetch.raw_sha256,
                fetched_at=fetch.fetched_at,
            )
            receipt.update(summary)
        return receipt
    finally:
        receipt["duration_seconds"] = round(
            time.monotonic() - started, 6
        )
        shutil.rmtree(temporary, ignore_errors=True)


def _path_is_within(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _assert_disjoint(path: Path) -> None:
    resolved = path.resolve(strict=False)
    for repository in (REPOSITORY_ROOT.resolve(), TOOLKIT_ROOT.resolve()):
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
    for name in ("v1", "runs"):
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
) -> Path:
    if not RUN_ID_RE.fullmatch(run_id):
        raise ShadowError("run id has an unsupported shape")
    verify_curl_capability()
    root = prepare_evidence_root(evidence_root)
    reviewed = load_registry()
    selected = reviewed if sources is None else tuple(sources)
    if (
        len(selected) != 6
        or len({item.source_key for item in selected}) != 6
        or set(selected) != set(reviewed)
    ):
        raise ShadowError("shadow run requires exactly the reviewed sources")

    runs = root / "v1" / "runs"
    final = runs / run_id
    if final.exists() or final.is_symlink():
        raise ShadowError("shadow run id already exists")
    staging = runs / f".{run_id}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    staging.mkdir(mode=DIR_MODE)
    source_root = staging / "sources"
    source_root.mkdir(mode=DIR_MODE)
    rows = []
    try:
        for source in selected:
            receipt = process_source(
                source,
                process_runner=process_runner,
                normalizer=normalizer,
                max_raw_bytes=max_raw_bytes,
                temp_parent=temp_parent,
            )
            validate_receipt(receipt, source=source)
            directory = source_root / source.source_key
            directory.mkdir(mode=DIR_MODE)
            _atomic_json(directory / "evidence.json", receipt)
            rows.append(
                {
                    "evidence": f"sources/{source.source_key}/evidence.json",
                    "logical_provider": source.logical_provider,
                    "partition": source.partition,
                    "provider": source.provider,
                    "reason_code": receipt["reason_code"],
                    "reject_code": receipt["reject_code"],
                    "reject_subreason": receipt["reject_subreason"],
                    "source_id": source.source_id,
                    "source_key": source.source_key,
                    "status": receipt["transport_status"],
                    "upstream_id": source.upstream_id,
                }
            )

        status_counts = {status: 0 for status in sorted(STATUSES)}
        upstream_status_counts = {
            upstream_id: {status: 0 for status in sorted(STATUSES)}
            for upstream_id in sorted({row["upstream_id"] for row in rows})
        }
        for row in rows:
            status_counts[row["status"]] += 1
            upstream_status_counts[row["upstream_id"]][row["status"]] += 1
        reject_code_counts = {}
        reject_subreason_counts = {}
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
        manifest = {
            "reject_code_counts": {
                key: reject_code_counts[key]
                for key in sorted(reject_code_counts)
            },
            "reject_subreason_counts": {
                key: reject_subreason_counts[key]
                for key in sorted(reject_subreason_counts)
            },
            "run_manifest_version": 1,
            "run_id": run_id,
            "source_count": len(rows),
            "sources": sorted(rows, key=lambda item: item["source_key"]),
            "status_counts": status_counts,
            "upstream_status_counts": upstream_status_counts,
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
            "Fetch the six reviewed providers into summary-only local "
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
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        sources = load_registry()
        # Refuse before the first network request, then verify again before
        # every individual normalizer invocation inside normalize_body().
        verify_toolkit_pin()
        destination = run_shadow(
            evidence_root=args.evidence_root,
            run_id=args.run_id,
            sources=sources,
        )
        manifest = _strict_json(
            (destination / "run.json").read_text(encoding="utf-8"),
            label="run manifest",
        )
    except (ShadowError, OSError) as exc:
        print(f"provider_shadow=REJECT reason={type(exc).__name__}")
        return 2

    counts = manifest["status_counts"]
    print(f"provider_shadow_run={args.run_id}")
    print(f"provider_shadow_sources={manifest['source_count']}")
    for status in sorted(STATUSES):
        print(f"provider_shadow_{status.lower()}={counts[status]}")
    return 0 if counts[STATUS_NORMALIZED] == 6 else 1


if __name__ == "__main__":
    raise SystemExit(main())
