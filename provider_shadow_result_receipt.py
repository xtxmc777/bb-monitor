#!/usr/bin/env python3
"""Validate one internal Result v1 and emit a scrubbed receipt. Offline."""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import stat
import sys
from collections import Counter
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parent
STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"
MAX_RESULT_BYTES = 256 * 1024 * 1024
# Held identities are bounded evidence; beyond this the source keeps a
# whole-feed hold instead of a truncated program-local answer.
MAX_HELD_PROGRAM_IDENTITIES = 512
TRUST_CLASS = "untrusted_upstream"

# Bound lazily by _load_toolkit_api(); see the note there for why this helper
# cannot resolve its import root at import time.
ContractError = None
dumps = None
loads = None
ACCOUNTING_FIELDS = None
validate_normalization_result = None
CLOSED_REASON_CODES = None
CLOSED_REASON_SUBREASONS = None


def _resolve_toolkit_root() -> Path:
    """Resolve the toolkit release with the store's single shared contract.

    Loaded by exact path because -I excludes this script's own directory from
    the import path, exactly as it excludes caller-controlled ones.
    """

    status = STORE_MODULE_PATH.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ValueError("store module is not regular")
    if STORE_MODULE_PATH.resolve().parent != REPOSITORY_ROOT:
        raise ValueError("store module escaped repository")
    spec = importlib.util.spec_from_file_location(
        "provider_observation_store_receipt_private", STORE_MODULE_PATH
    )
    if spec is None or spec.loader is None:
        raise ValueError("store module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.resolve_toolkit_root()


def _load_toolkit_api() -> None:
    """Bind the pinned toolkit API after resolving its release root.

    -I deliberately excludes caller-controlled import paths. The parent process
    has already revalidated the exact clean toolkit HEAD immediately before this
    helper is invoked; the resolved release is the only additional import root.
    """

    global ContractError, dumps, loads
    global ACCOUNTING_FIELDS, validate_normalization_result
    global CLOSED_REASON_CODES, CLOSED_REASON_SUBREASONS

    if ContractError is not None:
        return
    program_intelligence = _resolve_toolkit_root() / "program-intelligence"
    sys.path.insert(0, str(program_intelligence))
    try:
        jsonio = importlib.import_module("bbprogram.jsonio")
        normalization_result = importlib.import_module(
            "bbprogram.normalization_result"
        )
        provider_reject = importlib.import_module("bbprogram.provider_reject")
    finally:
        try:
            sys.path.remove(str(program_intelligence))
        except ValueError:
            pass
    for module in (jsonio, normalization_result, provider_reject):
        if Path(module.__file__).resolve().parent != (
            program_intelligence / "bbprogram"
        ).resolve():
            raise ValueError("toolkit API resolved outside the release")

    ContractError = jsonio.ContractError
    dumps = jsonio.dumps
    loads = jsonio.loads
    ACCOUNTING_FIELDS = normalization_result.ACCOUNTING_FIELDS
    validate_normalization_result = (
        normalization_result.validate_normalization_result
    )
    CLOSED_REASON_CODES = provider_reject.CLOSED_REASON_CODES
    CLOSED_REASON_SUBREASONS = provider_reject.CLOSED_REASON_SUBREASONS


SOURCE_RECEIPT_FIELDS = (
    "fetched_at",
    "normalizer_version",
    "partition",
    "provider",
    "raw_sha256",
    "schema_variant",
    "semantics",
    "source_id",
    "trust_class",
)


def _read_bounded(path: Path) -> str:
    if path.is_symlink():
        raise ContractError("result input path is a symlink")
    status = path.stat()
    if not stat.S_ISREG(status.st_mode):
        raise ContractError("result input path is not regular")
    with path.open("rb") as handle:
        data = handle.read(MAX_RESULT_BYTES + 1)
    if len(data) > MAX_RESULT_BYTES:
        raise ContractError("result input exceeds process boundary")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractError("result input is not UTF-8") from exc


def _reason_key(reason_code, subreason) -> str:
    if reason_code not in CLOSED_REASON_CODES:
        raise ContractError("result reason is not closed")
    if subreason is not None and subreason not in CLOSED_REASON_SUBREASONS[
        reason_code
    ]:
        raise ContractError("result subreason is not closed")
    return reason_code if subreason is None else f"{reason_code}:{subreason}"


def build_program_eligibility(result: dict) -> dict:
    """Attribute every quarantine record and conflict group to its program.

    A program is held when it owns at least one of them; the rest of the feed
    stays eligible. Nothing is resolved, restored or ignored here — this only
    decides how far a problem reaches. Anything that cannot be attributed to a
    known program keeps a conservative source-wide hold instead of a guess.
    """

    programs = result["canonical_candidate"]["programs"]
    known = {program["provider_program_key"] for program in programs}
    if len(known) != len(programs):
        raise ContractError("candidate program keys are not unique")

    held = {}
    unattributable = Counter()

    def attribute(key, reason, occurrences):
        if not isinstance(key, str) or key not in known:
            unattributable[reason] += occurrences
            return
        held.setdefault(key, Counter())[reason] += occurrences

    for record in result["quarantine_bundle"]["records"]:
        attribute(
            record.get("provider_program_key"),
            _reason_key(record["reason_code"], record["subreason"]),
            record["occurrence_count"],
        )
    for group in result["conflict_bundle"]["groups"]:
        attribute(
            group.get("provider_program_key"),
            _reason_key(group["reason_code"], group["subreason"]),
            1,
        )

    # Identities are bounded output. If a feed ever holds more programs than
    # can be listed, program-local eligibility is not claimed at all: the
    # source keeps its whole-feed hold rather than a truncated answer.
    enumerable = len(held) <= MAX_HELD_PROGRAM_IDENTITIES
    return {
        "eligible_program_count": len(known) - len(held),
        "held_program_count": len(held),
        "held_programs": [
            {
                "provider_program_key": key,
                "reason_counts": {
                    reason: held[key][reason] for reason in sorted(held[key])
                },
            }
            for key in sorted(held)
        ] if enumerable else [],
        "program_eligibility_schema_version": 1,
        "source_hold_required": bool(unattributable) or not enumerable,
        "total_program_count": len(known),
        "unattributable_reason_counts": {
            reason: unattributable[reason] for reason in sorted(unattributable)
        },
        "unattributable_record_count": sum(unattributable.values()),
    }


def build_scrubbed_receipt(result: dict) -> dict:
    validate_normalization_result(result)
    source = result["source"]
    if source["trust_class"] != TRUST_CLASS:
        raise ContractError("result trust boundary changed")

    quarantine_counts = Counter()
    for record in result["quarantine_bundle"]["records"]:
        quarantine_counts[
            _reason_key(record["reason_code"], record["subreason"])
        ] += record["occurrence_count"]

    hold_counts = Counter(
        _reason_key(reason["reason_code"], reason["subreason"])
        for reason in result["hold_reasons"]
    )

    return {
        "accounting": {
            field: result["accounting"][field]
            for field in ACCOUNTING_FIELDS
        },
        "completeness": result["completeness"],
        "hold_reason_counts": {
            key: hold_counts[key] for key in sorted(hold_counts)
        },
        "program_eligibility": build_program_eligibility(result),
        "quarantine_reason_counts": {
            key: quarantine_counts[key]
            for key in sorted(quarantine_counts)
        },
        "receipt_schema_version": 1,
        "source": {field: source[field] for field in SOURCE_RECEIPT_FIELDS},
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("result", type=Path)
    return parser


def main(argv=None) -> int:
    try:
        _load_toolkit_api()
    except Exception:
        print("RESULT_RECEIPT: TOOLKIT_UNAVAILABLE", file=sys.stderr)
        return 3
    try:
        args = build_parser().parse_args(argv)
        result = loads(_read_bounded(args.result))
        if not isinstance(result, dict):
            raise ContractError("result root is not an object")
        receipt = build_scrubbed_receipt(result)
    except (ContractError, OSError, UnicodeError, ValueError):
        print("RESULT_RECEIPT: VALIDATION_FAILED", file=sys.stderr)
        return 3

    sys.stdout.write(dumps(receipt, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
