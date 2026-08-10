#!/usr/bin/env python3

"""Offline tests for observation safety pins (2A-2b.6c.2)."""

import ast
import copy
import fcntl
import hashlib
import multiprocessing
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent
TOOLKIT_ROOT = Path(
    os.environ.get(
        "BB_TOOLKIT_ROOT",
        "/home/mich45/bb-toolkit",
    )
)
PI_ROOT = TOOLKIT_ROOT / "program-intelligence"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PI_ROOT) not in sys.path:
    sys.path.insert(0, str(PI_ROOT))

import provider_observation_pin as pin  # noqa: E402
from provider_observation_store import (  # noqa: E402
    GC_LOCK_NAME,
    FilesystemObservationStore,
    TOOLKIT_HEAD,
    _canonical_bytes,
)
from test_provider_observation_store import (  # noqa: E402
    RAW_TEXT,
    artifact_for,
    build_result,
    build_snapshot,
    object_path,
    receipt_path,
    write_exact,
)


PIN_SOURCE_TEXT = (ROOT / "provider_observation_pin.py").read_text(encoding="utf-8")
PIN_SOURCE_TREE = ast.parse(PIN_SOURCE_TEXT)


def pin_path(root, pin_id):
    return Path(root) / "v1" / "pins" / f"{pin_id}.json"


def child_create(root, source_key, receipt_id, queue):
    try:
        document = pin.create_pin(
            root,
            source_key=source_key,
            receipt_id=receipt_id,
            owner="ops",
            reason="concurrent",
        )
        queue.put(("ok", document["pin_id"]))
    except Exception as exc:  # pragma: no cover - reported through the queue
        queue.put(("error", type(exc).__name__, str(exc)))


class PinTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-observation-pin-test.")
        self.root = Path(self.temporary.name) / "store"
        self.store = FilesystemObservationStore(self.root)
        self.document = build_result()
        self.receipt = self.store.put_observation(
            artifact_for(self.document),
            run_id="run-a",
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode("utf-8")),
        )

    def tearDown(self):
        self.temporary.cleanup()

    def create(self, *, owner="ops", reason="keep for triage", **kwargs):
        request = {
            "source_key": self.receipt["source_key"],
            "receipt_id": self.receipt["receipt_id"],
            "owner": owner,
            "reason": reason,
        }
        request.update(kwargs)
        return pin.create_pin(self.root, **request)


class PinCreationTests(PinTestCase):
    def test_pin_is_created_validated_and_reloadable(self):
        document = self.create()
        self.assertEqual(
            set(document),
            {
                "owner",
                "pin_id",
                "pin_schema_version",
                "reason",
                "receipt_id",
                "source_key",
            },
        )
        self.assertEqual(document["pin_schema_version"], 1)
        self.assertEqual(document["receipt_id"], self.receipt["receipt_id"])
        path = pin_path(self.root, document["pin_id"])
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(path.parent.stat().st_mode), 0o700
        )
        self.assertEqual(path.read_bytes(), _canonical_bytes(document))
        self.assertEqual(pin.read_pin(self.store, document["pin_id"]), document)

    def test_same_request_is_idempotent(self):
        first = self.create()
        inode = pin_path(self.root, first["pin_id"]).stat().st_ino
        second = self.create()
        self.assertEqual(first, second)
        self.assertEqual(pin_path(self.root, first["pin_id"]).stat().st_ino, inode)
        self.assertEqual(len(list((self.root / "v1" / "pins").glob("*.json"))), 1)

    def test_owner_and_reason_are_part_of_identity(self):
        base = self.create()
        other_owner = self.create(owner="triage")
        other_reason = self.create(reason="different reason")
        identifiers = {base["pin_id"], other_owner["pin_id"], other_reason["pin_id"]}
        self.assertEqual(len(identifiers), 3)
        self.assertEqual(len(list((self.root / "v1" / "pins").glob("*.json"))), 3)
        for document in (base, other_owner, other_reason):
            self.assertEqual(pin.read_pin(self.store, document["pin_id"]), document)

    def test_pin_id_is_deterministic_and_content_addressed(self):
        document = self.create()
        recomputed = pin.pin_id_for(document)
        self.assertEqual(recomputed, document["pin_id"])
        tampered = copy.deepcopy(document)
        tampered["reason"] = "tampered"
        self.assertNotEqual(pin.pin_id_for(tampered), tampered["pin_id"])
        with self.assertRaises(pin.ObservationPinError):
            pin.validate_pin_document(tampered)

    def test_same_pin_id_with_foreign_bytes_fails_closed(self):
        document = self.create()
        foreign = copy.deepcopy(document)
        foreign["owner"] = "someone-else"
        write_exact(pin_path(self.root, document["pin_id"]), _canonical_bytes(foreign))
        with self.assertRaises(pin.ObservationPinCollisionError):
            self.create()

    def test_concurrent_creation_of_one_pin_publishes_once(self):
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        processes = [
            context.Process(
                target=child_create,
                args=(
                    str(self.root),
                    self.receipt["source_key"],
                    self.receipt["receipt_id"],
                    queue,
                ),
            )
            for _ in range(3)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(60)
            self.assertEqual(process.exitcode, 0)
        results = [queue.get(timeout=10) for _ in processes]
        self.assertTrue(all(result[0] == "ok" for result in results), results)
        self.assertEqual(len({result[1] for result in results}), 1)
        self.assertEqual(len(list((self.root / "v1" / "pins").glob("*.json"))), 1)

    def test_creation_waits_for_the_exclusive_gc_lock(self):
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        process = context.Process(
            target=child_create,
            args=(
                str(self.root),
                self.receipt["source_key"],
                self.receipt["receipt_id"],
                queue,
            ),
        )
        fd = os.open(self.root / "v1" / "locks" / GC_LOCK_NAME, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            process.start()
            process.join(2)
            self.assertTrue(
                process.is_alive(), "pin creation must wait for the GC lock"
            )
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")
        self.assertEqual(len(list((self.root / "v1" / "pins").glob("*.json"))), 1)

    def test_creation_is_refused_without_filesystem_headroom(self):
        from provider_observation_store import (
            CAPACITY_RESERVE_BYTES,
            ObservationStoreCapacityError,
        )

        class FakeStatvfs:
            f_frsize = 4096

            def __init__(self, available_bytes):
                self.f_bavail = available_bytes // self.f_frsize
                self.f_bfree = self.f_bavail + (1 << 30)

        with mock.patch.object(os, "fstatvfs", return_value=FakeStatvfs(4096)):
            with self.assertRaises(ObservationStoreCapacityError):
                self.create()
        pins = self.root / "v1" / "pins"
        self.assertFalse(pins.exists() and any(pins.glob("*.json")))
        with mock.patch.object(
            os, "fstatvfs", return_value=FakeStatvfs(CAPACITY_RESERVE_BYTES + 1 << 20)
        ):
            document = self.create()
        self.assertTrue(pin_path(self.root, document["pin_id"]).is_file())

    def test_creation_waits_for_an_externally_held_capacity_lock(self):
        from provider_observation_store import CAPACITY_LOCK_NAME

        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        process = context.Process(
            target=child_create,
            args=(
                str(self.root),
                self.receipt["source_key"],
                self.receipt["receipt_id"],
                queue,
            ),
        )
        fd = os.open(self.root / "v1" / "locks" / CAPACITY_LOCK_NAME, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            process.start()
            process.join(2)
            self.assertTrue(
                process.is_alive(), "pin creation must wait for the capacity lock"
            )
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")

    def test_leftover_temporary_does_not_block_creation(self):
        pins = self.root / "v1" / "pins"
        pins.mkdir(mode=0o700)
        stale = pins / f".pin.tmp-{os.getpid()}-{'a' * 32}"
        write_exact(stale, b"{}")
        document = self.create()
        self.assertTrue(pin_path(self.root, document["pin_id"]).is_file())
        self.assertTrue(stale.is_file(), "the writer must not remove a foreign file")


class TargetVerificationTests(PinTestCase):
    def assert_no_pin_written(self):
        pins = self.root / "v1" / "pins"
        self.assertFalse(pins.exists() and any(pins.iterdir()))

    def test_missing_receipt_is_rejected(self):
        with self.assertRaises(pin.ObservationPinError):
            self.create(receipt_id="b" * 64)
        self.assert_no_pin_written()

    def test_missing_source_is_rejected(self):
        with self.assertRaises(pin.ObservationPinError):
            self.create(source_key="c" * 64)
        self.assert_no_pin_written()

    def test_foreign_source_is_rejected(self):
        snapshot = build_snapshot()
        other = self.store.put_observation(
            artifact_for(snapshot),
            run_id="run-b",
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT),
        )
        foreign_directory = (
            self.root / "v1" / "sources" / other["source_key"] / "receipts"
        )
        write_exact(
            foreign_directory / f"{self.receipt['receipt_id']}.json",
            _canonical_bytes(self.receipt),
        )
        with self.assertRaises(pin.ObservationPinError):
            self.create(source_key=other["source_key"])
        self.assert_no_pin_written()

    def test_malformed_receipt_is_rejected(self):
        cases = {}
        broken = copy.deepcopy(self.receipt)
        del broken["run_id"]
        cases["missing-field"] = _canonical_bytes(broken)
        cases["not-json"] = b"not-json"
        cases["non-canonical"] = _canonical_bytes(self.receipt).replace(
            b'{"', b'{ "', 1
        )
        tampered = copy.deepcopy(self.receipt)
        tampered["observation_binding"]["fetched_at"] = "2026-08-09T13:00:00.000Z"
        cases["bad-binding-digest"] = _canonical_bytes(tampered)
        for label, payload in cases.items():
            with self.subTest(case=label):
                write_exact(receipt_path(self.root, self.receipt), payload)
                with self.assertRaises(pin.ObservationPinError):
                    self.create()
                self.assert_no_pin_written()
        write_exact(receipt_path(self.root, self.receipt), _canonical_bytes(self.receipt))

    def test_missing_object_is_rejected(self):
        object_path(self.root, artifact_for(self.document)).unlink()
        with self.assertRaises(pin.ObservationPinError):
            self.create()
        self.assert_no_pin_written()

    def test_tampered_object_is_rejected(self):
        path = object_path(self.root, artifact_for(self.document))
        original = path.read_bytes()
        with self.subTest(case="same-size-different-bytes"):
            changed = bytearray(original)
            changed[-2] = original[-2] ^ 0x01
            write_exact(path, bytes(changed))
            with self.assertRaises(pin.ObservationPinError):
                self.create()
            self.assert_no_pin_written()
        with self.subTest(case="different-size"):
            write_exact(path, original + b" ")
            with self.assertRaises(pin.ObservationPinError):
                self.create()
            self.assert_no_pin_written()

    def test_object_payload_is_never_parsed(self):
        function = next(
            node
            for node in ast.walk(PIN_SOURCE_TREE)
            if isinstance(node, ast.FunctionDef) and node.name == "_verify_object"
        )
        names = {
            node.attr for node in ast.walk(function) if isinstance(node, ast.Attribute)
        }
        self.assertEqual(names & {"loads", "reconstruct", "validate"}, set())
        self.assertIn("read", names)
        self.assertEqual(pin.OBJECT_CHUNK_BYTES, 1024 * 1024)


class BoundsTests(PinTestCase):
    def test_owner_and_reason_bounds(self):
        cases = (
            {"owner": ""},
            {"owner": "a" * (pin.MAX_PIN_OWNER + 1)},
            {"owner": "bad\nowner"},
            {"owner": "bad\x7fowner"},
            {"reason": ""},
            {"reason": "r" * (pin.MAX_PIN_REASON + 1)},
            {"reason": "bad\treason"},
        )
        for case in cases:
            with self.subTest(**case), self.assertRaises(pin.ObservationPinError):
                self.create(**case)
        accepted = self.create(
            owner="o" * pin.MAX_PIN_OWNER, reason="r" * pin.MAX_PIN_REASON
        )
        self.assertLessEqual(
            len(_canonical_bytes(accepted)), pin.MAX_PIN_BYTES
        )

    def test_worst_case_document_stays_inside_its_byte_bound(self):
        document = pin.build_pin(
            source_key="d" * 64,
            receipt_id="e" * 64,
            owner="\U0001f600" * pin.MAX_PIN_OWNER,
            reason="\U0001f600" * pin.MAX_PIN_REASON,
        )
        self.assertLessEqual(len(_canonical_bytes(document)), pin.MAX_PIN_BYTES)

    def test_writer_refuses_new_pins_at_the_bound(self):
        for index in range(pin.MAX_PINS):
            self.create(reason=f"bulk-{index}", _store_factory=lambda _root: self.store)
        self.assertEqual(
            len(list((self.root / "v1" / "pins").glob("*.json"))), pin.MAX_PINS
        )
        with self.assertRaises(pin.ObservationPinError):
            self.create(reason="one-too-many", _store_factory=lambda _root: self.store)
        self.assertEqual(
            len(list((self.root / "v1" / "pins").glob("*.json"))), pin.MAX_PINS
        )
        # A retry of an existing pin still succeeds at the bound.
        self.assertTrue(
            self.create(reason="bulk-0", _store_factory=lambda _root: self.store)
        )


class PathSecurityTests(PinTestCase):
    def test_symlinked_and_wrong_mode_pin_fail_closed(self):
        document = pin.build_pin(
            source_key=self.receipt["source_key"],
            receipt_id=self.receipt["receipt_id"],
            owner="ops",
            reason="keep for triage",
        )
        pins = self.root / "v1" / "pins"
        pins.mkdir(mode=0o700)
        path = pin_path(self.root, document["pin_id"])
        path.symlink_to("/dev/null")
        with self.assertRaises(pin.ObservationPinError):
            self.create()
        path.unlink()

        write_exact(path, _canonical_bytes(document), mode=0o640)
        with self.assertRaises(pin.ObservationPinError):
            self.create()

    def test_unsafe_roots_are_refused_without_creation(self):
        candidates = (
            Path("relative-store"),
            ROOT / ".forbidden-pin-store",
            TOOLKIT_ROOT / ".forbidden-pin-store",
        )
        for candidate in candidates:
            with self.subTest(candidate=str(candidate)):
                if candidate.is_absolute():
                    self.assertFalse(candidate.exists())
                with self.assertRaises(pin.ObservationPinError):
                    pin.create_pin(
                        candidate,
                        source_key=self.receipt["source_key"],
                        receipt_id=self.receipt["receipt_id"],
                        owner="ops",
                        reason="keep",
                    )
                if candidate.is_absolute():
                    self.assertFalse(candidate.exists())


class ContractTests(PinTestCase):
    def test_schema_carries_no_time_and_no_expiry(self):
        document = self.create()
        for forbidden in ("created_at", "expires_at", "expiry", "ttl"):
            self.assertNotIn(forbidden, document)
        self.assertNotIn("expires_at", PIN_SOURCE_TEXT)
        self.assertNotIn("created_at", PIN_SOURCE_TEXT)
        used = set()
        for node in ast.walk(PIN_SOURCE_TREE):
            if isinstance(node, ast.Attribute):
                used.add(node.attr)
            elif isinstance(node, ast.Name):
                used.add(node.id)
        self.assertEqual(
            used & {"now", "utcnow", "today", "monotonic", "perf_counter", "time"},
            set(),
        )

    def test_no_unpin_or_delete_api(self):
        modes = [
            node.args[0].value
            for node in ast.walk(PIN_SOURCE_TREE)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_parser"
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ]
        self.assertEqual(modes, ["pin"])
        self.assertEqual(
            [name for name in dir(pin) if name.startswith(("unpin", "delete", "remove"))],
            [],
        )
        # The only unlink in this module removes its own temporary file.
        self.assertEqual(PIN_SOURCE_TEXT.count("os.unlink"), 1)

    def test_cli_pin_mode(self):
        self.assertEqual(
            pin.main(
                [
                    "pin",
                    "--store-root",
                    str(self.root),
                    "--source-key",
                    self.receipt["source_key"],
                    "--receipt-id",
                    self.receipt["receipt_id"],
                    "--owner",
                    "ops",
                    "--reason",
                    "cli",
                ]
            ),
            0,
        )
        self.assertEqual(len(list((self.root / "v1" / "pins").glob("*.json"))), 1)
        self.assertEqual(pin.main(["unpin", "--store-root", str(self.root)]), 3)
        self.assertEqual(
            pin.main(
                [
                    "pin",
                    "--store-root",
                    str(self.root),
                    "--source-key",
                    "f" * 64,
                    "--receipt-id",
                    self.receipt["receipt_id"],
                    "--owner",
                    "ops",
                    "--reason",
                    "cli",
                ]
            ),
            3,
        )

    def test_no_network_and_protected_paths_unchanged(self):
        protected = [
            ROOT / "monitor.sh",
            ROOT / ".github/workflows/bb-monitor.yml",
            ROOT / "program_lifecycle.py",
            ROOT / "emit_onboarding_events.py",
            ROOT / "provider_shadow.py",
            ROOT / "provider_observation_store.py",
            ROOT / "provider_shadow_store_observation.py",
        ]
        protected.extend(sorted((ROOT / "state").glob("**/*")))

        def digests():
            return {
                str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in protected
                if path.is_file()
            }

        before = digests()
        with mock.patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network forbidden")
        ):
            self.create()
        self.assertEqual(digests(), before)
        for forbidden in ("urllib", "requests", "socket", "http"):
            self.assertNotIn(forbidden, PIN_SOURCE_TEXT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
