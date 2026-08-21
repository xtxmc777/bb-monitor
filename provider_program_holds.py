#!/usr/bin/env python3

"""Programme-level holds, declared by a source for one run.

Acceptance already knows how to carry a held programme forward: eligible
programmes take their current version, held programmes keep whatever was
accepted before, everything else is absent.  What it had no way to learn was
that a programme is held for a reason that is not a target canonicalization
rejection or an in/out scope contradiction -- and "the provider did not return
this programme at all" is neither.  Without that, a programme the provider
declined could only be removed, mislabelled, or escalated into a hold over the
entire source.

So a source declares its own programme holds for one run, and this is the
document it declares them in.  It is deliberately small and deliberately
closed: identities and reviewed reason codes, no provider prose, no counts a
reader would have to trust.

``current_program_keys`` is the load-bearing field and the reason a hold cannot
be asserted out of thin air.  It is the set of programme identities that were
inputs of this source and this run, whether or not a readable document came
back for any of them.  A hold is admissible only for a key that is in that set
or already in the previous accepted view; a key that is in neither is not a
programme this run knows about, and acceptance refuses the whole bundle rather
than carrying forward -- or inventing -- something nobody proved was there.
That is also what makes a first-seen unavailable programme expressible: it is
in the run, it has no document and no history, and it correctly accepts zero
records while removing nothing.

The bundle is named, not content-addressed.  It answers "what did this source
say about this run", which is a coordinate and not a digest, so it is written
once at (source_key, run_id) and never overwritten: an identical replay is
idempotent, and two different bundles for one run are a contradiction the
reader must not have to resolve.

It must be durable before acceptance reads it.  Acceptance loads it from disk
rather than taking it from a caller, so a run whose bundle was not persisted
cannot advance an accepted root that depends on it.
"""

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

BUNDLE_KIND = "program_hold_bundle_v1"
BUNDLE_SCHEMA_VERSION = 1
BUNDLE_DIRECTORY = "program-holds"
BUNDLE_NAMESPACE = "v1"

DIR_MODE = 0o700
FILE_MODE = 0o600

MAX_BUNDLE_BYTES = 8 * 1024 * 1024
MAX_PROGRAM_KEYS = 20000
MAX_HOLDS = 20000
MAX_PROGRAM_KEY_BYTES = 512

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

REASON_PROGRAM_UNAVAILABLE = "program_unavailable"
REASON_PROGRAM_CONTRACT_UNSAFE = "program_contract_unsafe"

SUBREASON_PROVIDER_DECLINED = "provider_declined"
SUBREASON_PROVIDER_UNREACHABLE = "provider_unreachable"
SUBREASON_SCOPE_FIELD_MISSING = "scope_field_missing"
SUBREASON_SCOPE_FIELD_NOT_BOOLEAN = "scope_field_not_boolean"
SUBREASON_SCOPE_STATUS_CONFLICT = "scope_status_conflict"

# Closed, and closed on the pair rather than on each half: a scope subreason
# under "unavailable" would describe a document we never read.
CLOSED_SUBREASONS = {
    REASON_PROGRAM_UNAVAILABLE: (
        SUBREASON_PROVIDER_DECLINED,
        SUBREASON_PROVIDER_UNREACHABLE,
    ),
    REASON_PROGRAM_CONTRACT_UNSAFE: (
        SUBREASON_SCOPE_FIELD_MISSING,
        SUBREASON_SCOPE_FIELD_NOT_BOOLEAN,
        SUBREASON_SCOPE_STATUS_CONFLICT,
    ),
}
REASON_CODES = tuple(sorted(CLOSED_SUBREASONS))

HOLD_FIELDS = ("provider_program_key", "reason_code", "subreason")
BUNDLE_FIELDS = (
    "bundle_kind",
    "bundle_schema_version",
    "current_program_keys",
    "holds",
    "run_id",
    "source_key",
)


class ProgramHoldError(ValueError):
    """One closed failure type.  A malformed bundle is never ignored."""


def _canonical_bytes(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def reason_key(reason_code, subreason):
    """The same shape acceptance already uses for quarantine reason counts."""

    return f"{reason_code}:{subreason}" if subreason else reason_code


def _program_key(value, *, label):
    if not isinstance(value, str) or not value:
        raise ProgramHoldError(f"{label} is missing")
    if len(value.encode("utf-8")) > MAX_PROGRAM_KEY_BYTES:
        raise ProgramHoldError(f"{label} exceeds its bound")
    if CONTROL_RE.search(value):
        raise ProgramHoldError(f"{label} contains control characters")
    return value


def build_bundle(*, source_key, run_id, current_program_keys, holds):
    """One deterministic bundle.  Sorted, unique, closed, clock-free."""

    if not isinstance(source_key, str) or not SHA256_RE.match(source_key or ""):
        raise ProgramHoldError("bundle source key is malformed")
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id or ""):
        raise ProgramHoldError("bundle run id is malformed")
    keys = []
    for value in current_program_keys:
        keys.append(_program_key(value, label="current program key"))
    if len(set(keys)) != len(keys):
        raise ProgramHoldError("bundle repeats a current program key")
    if len(keys) > MAX_PROGRAM_KEYS:
        raise ProgramHoldError("bundle exceeds its program key bound")

    prepared = []
    seen = set()
    for entry in holds:
        if not isinstance(entry, dict) or set(entry) != set(HOLD_FIELDS):
            raise ProgramHoldError("hold schema mismatch")
        key = _program_key(entry["provider_program_key"], label="hold program key")
        reason = entry["reason_code"]
        subreason = entry["subreason"]
        if reason not in CLOSED_SUBREASONS:
            raise ProgramHoldError("hold reason code is not reviewed")
        if subreason not in CLOSED_SUBREASONS[reason]:
            raise ProgramHoldError("hold subreason is not reviewed for its reason")
        if key in seen:
            # One programme, one reason.  Two answers about the same programme
            # in one run is a contradiction, not extra information.
            raise ProgramHoldError("bundle repeats a held program key")
        seen.add(key)
        prepared.append(
            {
                "provider_program_key": key,
                "reason_code": reason,
                "subreason": subreason,
            }
        )
    if len(prepared) > MAX_HOLDS:
        raise ProgramHoldError("bundle exceeds its hold bound")

    bundle = {
        "bundle_kind": BUNDLE_KIND,
        "bundle_schema_version": BUNDLE_SCHEMA_VERSION,
        "current_program_keys": sorted(keys),
        "holds": sorted(prepared, key=lambda row: row["provider_program_key"]),
        "run_id": run_id,
        "source_key": source_key,
    }
    validate_bundle(bundle)
    return bundle


def validate_bundle(document, *, source_key=None, run_id=None):
    """Validate one bundle without trusting anything about its origin."""

    if not isinstance(document, dict) or set(document) != set(BUNDLE_FIELDS):
        raise ProgramHoldError("bundle schema mismatch")
    if document["bundle_kind"] != BUNDLE_KIND:
        raise ProgramHoldError("bundle kind is unsupported")
    if document["bundle_schema_version"] != BUNDLE_SCHEMA_VERSION:
        raise ProgramHoldError("bundle schema version mismatch")
    if not isinstance(document["source_key"], str) or not SHA256_RE.match(
        document["source_key"] or ""
    ):
        raise ProgramHoldError("bundle source key is malformed")
    if not isinstance(document["run_id"], str) or not RUN_ID_RE.match(
        document["run_id"] or ""
    ):
        raise ProgramHoldError("bundle run id is malformed")
    if source_key is not None and document["source_key"] != source_key:
        raise ProgramHoldError("bundle belongs to another source")
    if run_id is not None and document["run_id"] != run_id:
        raise ProgramHoldError("bundle belongs to another run")

    keys = document["current_program_keys"]
    if not isinstance(keys, list) or len(keys) > MAX_PROGRAM_KEYS:
        raise ProgramHoldError("bundle current program keys are malformed")
    for value in keys:
        _program_key(value, label="current program key")
    if keys != sorted(set(keys)):
        raise ProgramHoldError("bundle current program keys are not sorted and unique")

    holds = document["holds"]
    if not isinstance(holds, list) or len(holds) > MAX_HOLDS:
        raise ProgramHoldError("bundle holds are malformed")
    held_keys = []
    for entry in holds:
        if not isinstance(entry, dict) or set(entry) != set(HOLD_FIELDS):
            raise ProgramHoldError("hold schema mismatch")
        held_keys.append(_program_key(entry["provider_program_key"], label="hold key"))
        if entry["reason_code"] not in CLOSED_SUBREASONS:
            raise ProgramHoldError("hold reason code is not reviewed")
        if entry["subreason"] not in CLOSED_SUBREASONS[entry["reason_code"]]:
            raise ProgramHoldError("hold subreason is not reviewed for its reason")
    if held_keys != sorted(set(held_keys)):
        raise ProgramHoldError("bundle holds are not sorted and unique")
    return document


def held_keys_of(bundle):
    return {entry["provider_program_key"] for entry in bundle["holds"]}


def reason_counts_of(bundle):
    """Per-programme reason counts, in acceptance's own eligibility shape."""

    return {
        entry["provider_program_key"]: {
            reason_key(entry["reason_code"], entry["subreason"]): 1
        }
        for entry in bundle["holds"]
    }


# ------------------------------------------------------------------- durable


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise ProgramHoldError("program hold root must be absolute")
    if path.is_symlink():
        raise ProgramHoldError("program hold path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise ProgramHoldError("program hold path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def bundle_path(root, source_key, run_id, *, create=False):
    if not isinstance(source_key, str) or not SHA256_RE.match(source_key or ""):
        raise ProgramHoldError("bundle source key is malformed")
    if not isinstance(run_id, str) or not RUN_ID_RE.match(run_id or ""):
        raise ProgramHoldError("bundle run id is malformed")
    path = Path(root) / BUNDLE_DIRECTORY / BUNDLE_NAMESPACE / source_key
    if create:
        path = _secure_directory(path)
    return path / f"{run_id}.json"


def write_bundle(root, bundle):
    """Write once at (source_key, run_id).  Never overwrite.

    An identical replay is idempotent; a different bundle for the same run is a
    contradiction and fails closed, because a reader must not have to choose
    between two accounts of what one run saw.
    """

    validate_bundle(bundle)
    payload = _canonical_bytes(bundle)
    if len(payload) > MAX_BUNDLE_BYTES:
        raise ProgramHoldError("bundle exceeds its bound")
    path = bundle_path(root, bundle["source_key"], bundle["run_id"], create=True)
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            existing = path.read_bytes()
            if existing != payload:
                raise ProgramHoldError(
                    "a different bundle already exists for this run"
                ) from None
            return bundle
        finally:
            temporary.unlink(missing_ok=True)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return bundle


def read_bundle(root, source_key, run_id):
    """The bundle for one run, or None.  A corrupt bundle is never None."""

    path = bundle_path(root, source_key, run_id)
    if path.is_symlink():
        raise ProgramHoldError("bundle is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ProgramHoldError("bundle is unreadable") from exc
    if len(payload) > MAX_BUNDLE_BYTES:
        raise ProgramHoldError("bundle exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise ProgramHoldError("bundle is not strict JSON") from exc
    return validate_bundle(document, source_key=source_key, run_id=run_id)


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ProgramHoldError("program hold arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--bundle", required=True)
    return parser


def main(argv=None):
    """Validate one saved bundle.  Touches no accepted state."""

    try:
        args = build_parser().parse_args(argv)
        with open(args.bundle, "rb") as handle:
            bundle = validate_bundle(json.loads(handle.read().decode("utf-8")))
    except (ProgramHoldError, OSError, ValueError) as exc:
        print(f"PROGRAM_HOLDS: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(
        json.dumps(
            {
                "current_program_keys": len(bundle["current_program_keys"]),
                "holds": len(bundle["holds"]),
                "run_id": bundle["run_id"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
