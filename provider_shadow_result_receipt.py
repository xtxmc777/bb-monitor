#!/usr/bin/env python3
"""Validate one internal Result v1 and emit a scrubbed receipt. Offline."""

from __future__ import annotations

import argparse
import json
import stat
import sys
from collections import Counter
from pathlib import Path


TOOLKIT_ROOT = Path("/home/mich45/bb-toolkit")
PROGRAM_INTELLIGENCE_ROOT = TOOLKIT_ROOT / "program-intelligence"
MAX_RESULT_BYTES = 256 * 1024 * 1024
TRUST_CLASS = "untrusted_upstream"

# -I deliberately excludes caller-controlled import paths. The parent process
# has already revalidated the exact clean toolkit HEAD immediately before this
# helper is invoked; this explicit path is the only additional import root.
sys.path.insert(0, str(PROGRAM_INTELLIGENCE_ROOT))

from bbprogram.jsonio import ContractError, dumps, loads  # noqa: E402
from bbprogram.normalization_result import (  # noqa: E402
    ACCOUNTING_FIELDS,
    validate_normalization_result,
)
from bbprogram.provider_reject import (  # noqa: E402
    CLOSED_REASON_CODES,
    CLOSED_REASON_SUBREASONS,
)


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
