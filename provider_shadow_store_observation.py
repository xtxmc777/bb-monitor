#!/usr/bin/env python3
"""Persist one validated provider observation without exposing its payload."""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"
TOOLKIT_HEAD = "26400ba83df19acc0217282df32d050fb337158b"

ACK_SCHEMA_VERSION = 1
MAX_INPUT_BYTES = 256 * 1024 * 1024
FILE_MODE = 0o600

RESULT_OBJECT_KIND = "provider_normalization_result_v1"
SNAPSHOT_OBJECT_KIND = "normalized_source_snapshot_v1"
OBJECT_KINDS = frozenset({RESULT_OBJECT_KIND, SNAPSHOT_OBJECT_KIND})


class HelperError(ValueError):
    """A bounded private helper contract failure."""


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, _message):
        raise HelperError("helper arguments are invalid")


def _load_store_module():
    try:
        status = STORE_MODULE_PATH.lstat()
    except OSError as exc:
        raise HelperError("store module is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise HelperError("store module is not regular")
    if STORE_MODULE_PATH.resolve().parent != REPOSITORY_ROOT:
        raise HelperError("store module escaped repository")
    spec = importlib.util.spec_from_file_location(
        "provider_observation_store_helper_private", STORE_MODULE_PATH
    )
    if spec is None or spec.loader is None:
        raise HelperError("store module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise HelperError("store module import failed") from exc
    return module


def _artifact_modules_after_store_pin(store_module):
    try:
        artifact_module = importlib.import_module("bbprogram.observation_artifact")
        jsonio_module = importlib.import_module("bbprogram.jsonio")
    except Exception as exc:
        raise HelperError("toolkit artifact API import failed") from exc
    try:
        # The same resolver the store itself used, re-validated here.
        program_intelligence = (
            store_module.resolve_toolkit_root() / "program-intelligence"
        )
    except Exception as exc:
        raise HelperError("toolkit root is not resolvable") from exc
    expected_artifact = (
        program_intelligence / "bbprogram" / "observation_artifact.py"
    ).resolve()
    expected_jsonio = (program_intelligence / "bbprogram" / "jsonio.py").resolve()
    if Path(artifact_module.__file__).resolve() != expected_artifact:
        raise HelperError("artifact API resolved outside toolkit")
    if Path(jsonio_module.__file__).resolve() != expected_jsonio:
        raise HelperError("JSON API resolved outside toolkit")
    if frozenset(artifact_module.OBJECT_KINDS) != OBJECT_KINDS:
        raise HelperError("artifact object kinds changed")
    return artifact_module, jsonio_module


def _read_document(path: Path, jsonio_module):
    try:
        before = path.lstat()
    except OSError as exc:
        raise HelperError("observation input is unavailable") from exc
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_uid != os.geteuid()
        or stat.S_IMODE(before.st_mode) != FILE_MODE
        or before.st_size > MAX_INPUT_BYTES
    ):
        raise HelperError("observation input is unsafe")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise HelperError("observation input cannot be opened") from exc
    try:
        after = os.fstat(fd)
        if (
            not stat.S_ISREG(after.st_mode)
            or after.st_uid != os.geteuid()
            or stat.S_IMODE(after.st_mode) != FILE_MODE
            or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
        ):
            raise HelperError("observation input changed during open")
        chunks = bytearray()
        while len(chunks) <= MAX_INPUT_BYTES:
            block = os.read(fd, min(1024 * 1024, MAX_INPUT_BYTES + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        if len(chunks) > MAX_INPUT_BYTES or os.read(fd, 1):
            raise HelperError("observation input exceeds 256 MiB")
    finally:
        os.close(fd)
    try:
        text = chunks.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise HelperError("observation input is not UTF-8") from exc
    finally:
        del chunks
    try:
        document = jsonio_module.loads(text)
    except Exception as exc:
        raise HelperError("observation input is not strict JSON") from exc
    finally:
        del text
    if not isinstance(document, dict):
        raise HelperError("observation input root is invalid")
    return document


def _source_from_document(document, object_kind):
    source = document["source"] if object_kind == RESULT_OBJECT_KIND else document
    return {
        "partition": source["partition"],
        "provider": source["provider"],
        "source_id": source["source_id"],
    }


def _put(args, store_module):
    if args.toolkit_head != TOOLKIT_HEAD:
        raise HelperError("toolkit HEAD argument mismatch")
    try:
        raw_byte_count = int(args.raw_byte_count, 10)
    except (TypeError, ValueError) as exc:
        raise HelperError("raw byte count is invalid") from exc
    if raw_byte_count < 0 or raw_byte_count > store_module.MAX_RAW_BYTES:
        raise HelperError("raw byte count is outside bound")

    store = store_module.FilesystemObservationStore(args.store_root)
    artifact_module, jsonio_module = _artifact_modules_after_store_pin(store_module)
    document = _read_document(args.observation, jsonio_module)
    try:
        artifact = artifact_module.split_validated_observation(document)
        artifact_module.validate_observation_artifact(artifact)
        if artifact["object_kind"] != args.expected_object_kind:
            raise HelperError("observation object kind mismatch")
        expected_source = {
            "partition": args.expected_partition,
            "provider": args.expected_provider,
            "source_id": args.expected_source_id,
        }
        if _source_from_document(document, artifact["object_kind"]) != expected_source:
            raise HelperError("observation source identity mismatch")
        receipt = store.put_observation(
            artifact,
            run_id=args.run_id,
            toolkit_head=args.toolkit_head,
            raw_byte_count=raw_byte_count,
        )
    finally:
        del document

    del artifact

    ref = receipt["artifact_ref"]
    status = receipt["status"]
    ack = {
        "ack_schema_version": ACK_SCHEMA_VERSION,
        "completeness": status["completeness"],
        "decision_status": status["decision_status"],
        "normalization_status": status["normalization_status"],
        "object_kind": ref["object_kind"],
        "persistence_status": "PERSISTED",
        "receipt_id": receipt["receipt_id"],
        "semantic_sha256": ref["semantic_sha256"],
        "source_key": receipt["source_key"],
    }
    del receipt
    return ack


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    subparsers = parser.add_subparsers(dest="mode", required=True)

    prepare = subparsers.add_parser("prepare", add_help=False)
    prepare.add_argument("--store-root", required=True, type=Path)

    put = subparsers.add_parser("put", add_help=False)
    put.add_argument("--store-root", required=True, type=Path)
    put.add_argument("--run-id", required=True)
    put.add_argument("--toolkit-head", required=True)
    put.add_argument("--raw-byte-count", required=True)
    put.add_argument(
        "--expected-object-kind", required=True, choices=sorted(OBJECT_KINDS)
    )
    put.add_argument("--expected-provider", required=True)
    put.add_argument("--expected-source-id", required=True)
    put.add_argument("--expected-partition", required=True)
    put.add_argument("observation", type=Path)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        store_module = _load_store_module()
        if args.mode == "prepare":
            store_module.FilesystemObservationStore(args.store_root)
            ack = {
                "ack_schema_version": ACK_SCHEMA_VERSION,
                "persistence_status": "PREPARED",
            }
        elif args.mode == "put":
            ack = _put(args, store_module)
        else:
            raise HelperError("helper mode is invalid")
    except Exception:
        print("STORE_OBSERVATION: FAILED", file=sys.stderr)
        return 3

    sys.stdout.write(
        json.dumps(
            ack,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
