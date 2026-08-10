#!/usr/bin/env python3

"""Offline tests for FilesystemObservationStore v1."""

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
if str(PI_ROOT) not in sys.path:
    sys.path.insert(0, str(PI_ROOT))

from bbprogram.normalization_result import (  # noqa: E402
    QUARANTINE_RECORD_KIND,
    build_normalization_result,
)
from bbprogram.observation_artifact import (  # noqa: E402
    canonical_semantic_object_bytes,
    split_validated_observation,
)
from bbprogram.provider_reject import (  # noqa: E402
    TARGET_CANONICALIZATION_REJECTED,
    URL_SCHEME_MISSING,
)
from bbprogram.source_snapshot import (  # noqa: E402
    CATALOG_DISCOVERY_ONLY,
    SCOPE_PROVIDER,
    SEMANTICS_CATALOG,
    SEMANTICS_SCOPE,
    build_snapshot as build_snapshot_document,
)

from provider_observation_store import (  # noqa: E402
    CAPACITY_LOCK_NAME,
    CAPACITY_RESERVE_BYTES,
    FILE_MODE,
    GC_LOCK_NAME,
    ObservationStoreCapacityError,
    SNAPSHOT_OBJECT_KIND,
    TOOLKIT_HEAD,
    FilesystemObservationStore,
    ObservationStoreCollisionError,
    ObservationStoreError,
    _canonical_bytes,
    _source_key,
)


FETCHED_AT = "2026-08-09T12:00:00Z"
RAW_TEXT = '{"fixture":"provider-observation-store"}'


def _program(slug="acme-security", *, platform="hackerone", catalog=None):
    if catalog is None:
        catalog = SCOPE_PROVIDER
    return {
        "bounty": True,
        "catalog_semantics": catalog,
        "domains": [],
        "internal_program_id_hint": f"{platform}:{slug}",
        "platform": platform,
        "program_name": slug.replace("-", " ").title(),
        "program_slug": slug,
        "program_url": f"https://example.invalid/{platform}/{slug}",
        "provider_program_key": f"{platform}:{slug}",
        "provider_provenance": {"fixture": "program"},
    }


def _scope_record(value="api.acme.example", *, platform="hackerone", slug="acme-security"):
    return {
        "asset_type": "host",
        "canonical_value": value,
        "internal_program_id_hint": f"{platform}:{slug}",
        "normalization_reason_codes": [],
        "platform": platform,
        "program_name": slug.replace("-", " ").title(),
        "program_slug": slug,
        "program_url": f"https://example.invalid/{platform}/{slug}",
        "provider_program_key": f"{platform}:{slug}",
        "provider_provenance": {
            "fixture": "scope",
            "provider_asset_type": "DOMAIN",
        },
        "raw_value": value,
        "scope_status": "in_scope",
    }


def _source_observation(value="api.acme.example"):
    return {
        "occurrence_count": 1,
        "provider_asset_type": "DOMAIN",
        "provider_program_key": "hackerone:acme-security",
        "provider_provenance": {"fixture": "source-observation"},
        "raw_value": value,
        "scope_status": "in_scope",
    }


def _candidate(value="api.acme.example"):
    return {
        "record": _scope_record(value),
        "source_observations": [_source_observation(value)],
    }


def _quarantine(value="api.acme.example/path"):
    return {
        "occurrence_count": 1,
        "provider_asset_type": "URL",
        "provider_program_key": "hackerone:acme-security",
        "provider_provenance": {"fixture": "quarantine"},
        "raw_value": value,
        "reason_code": TARGET_CANONICALIZATION_REJECTED,
        "record_kind": QUARANTINE_RECORD_KIND,
        "scope_status": "in_scope",
        "structural_class": None,
        "subreason": URL_SCHEME_MISSING,
    }


def build_result(*, value="api.acme.example", incomplete=False, fetched_at=FETCHED_AT):
    quarantines = [_quarantine()] if incomplete else []
    return build_normalization_result(
        provider="fixture/provider",
        source_id="fixture/source",
        partition="hackerone",
        schema_variant="fixture-reviewed-v1",
        normalizer_version="fixture-normalizer-v1",
        semantics=SEMANTICS_SCOPE,
        raw_text=RAW_TEXT,
        fetched_at=fetched_at,
        programs=[_program()],
        candidate_records=[_candidate(value)],
        quarantine_records=quarantines,
        conflict_groups=[],
        raw_program_count=1,
        raw_scope_observation_count=1 + len(quarantines),
        provider_revision=None,
    )


def build_snapshot(*, source_suffix="catalog", fetched_at=FETCHED_AT):
    return build_snapshot_document(
        provider="projectdiscovery/public-bugbounty-programs",
        source_id=f"projectdiscovery/{source_suffix}",
        partition="catalog",
        schema_variant="projectdiscovery-dist-data-v2",
        normalizer_version="bb-provider-normalize-v2",
        semantics=SEMANTICS_CATALOG,
        raw_text=RAW_TEXT,
        fetched_at=fetched_at,
        programs=[
            _program(
                platform="unknown",
                catalog=CATALOG_DISCOVERY_ONLY,
            )
        ],
        records=[],
        provider_revision=None,
    )


def source_of(document):
    source = document["source"] if "result_kind" in document else document
    return {
        "provider": source["provider"],
        "source_id": source["source_id"],
        "partition": source["partition"],
    }


def artifact_for(document):
    return split_validated_observation(document)


def object_path(root, artifact):
    semantic = artifact["semantic_sha256"]
    return (
        Path(root)
        / "v1"
        / "objects"
        / artifact["object_kind"]
        / "sha256"
        / semantic[:2]
        / f"{semantic}.json"
    )


def receipt_path(root, receipt):
    return (
        Path(root)
        / "v1"
        / "sources"
        / receipt["source_key"]
        / "receipts"
        / f"{receipt['receipt_id']}.json"
    )


def all_receipts(root):
    return list((Path(root) / "v1" / "sources").glob("*/receipts/*.json"))


def write_exact(path, payload, mode=FILE_MODE):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(payload)
        offset = 0
        while offset < len(view):
            offset += os.write(fd, view[offset:])
        os.fsync(fd)
    finally:
        os.close(fd)


class InjectedCrash(RuntimeError):
    pass


class CrashHook:
    def __init__(self, event):
        self.event = event

    def __call__(self, event):
        if event == self.event:
            raise InjectedCrash(event)


class BarrierHook:
    def __init__(self, barrier):
        self.barrier = barrier

    def __call__(self, event):
        if event == "after_source_lock":
            self.barrier.wait(timeout=15)


def child_source_lock(root, source_key, barrier, result_queue):
    """Hold one source lock while another child holds a different one."""

    try:
        store = FilesystemObservationStore(root)
        with store._source_lock(source_key):
            barrier.wait(timeout=15)
        result_queue.put(("ok", source_key))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


def child_put(root, document, run_id, result_queue, barrier=None):
    try:
        hook = BarrierHook(barrier) if barrier is not None else None
        store = FilesystemObservationStore(root, _fault_hook=hook)
        receipt = store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode()),
        )
        result_queue.put(("ok", receipt["receipt_id"]))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


def child_ensure(root, artifact, barrier, result_queue):
    try:
        store = FilesystemObservationStore(root)
        payload = canonical_semantic_object_bytes(artifact)
        ref = {
            key: artifact[key]
            for key in (
                "artifact_schema_version",
                "binding_payload_sha256",
                "object_kind",
                "object_payload_sha256",
                "semantic_sha256",
            )
        }
        barrier.wait(timeout=15)
        store._ensure_object(ref, payload)
        result_queue.put(("ok", artifact["semantic_sha256"]))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


class FakeStatvfs:
    """Only the two fields the capacity guard is allowed to consult."""

    def __init__(self, available_bytes, block_size=4096):
        self.f_frsize = block_size
        self.f_bavail = available_bytes // block_size
        # Deliberately generous: the guard must not use f_bfree.
        self.f_bfree = self.f_bavail + (1 << 40) // block_size


class CapacityGateHook:
    def __init__(self, entered, released):
        self.entered = entered
        self.released = released

    def __call__(self, event):
        if event == "after_capacity_lock":
            self.entered.wait(timeout=60)
            self.released.wait(timeout=60)


def child_put_capacity_gated(root, document, run_id, entered, released, queue):
    try:
        store = FilesystemObservationStore(
            root, _fault_hook=CapacityGateHook(entered, released)
        )
        receipt = store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode()),
        )
        queue.put(("ok", receipt["receipt_id"]))
    except Exception as exc:
        queue.put(("error", type(exc).__name__, str(exc)))


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-observation-store-test.")
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def new_store(self, **kwargs):
        return FilesystemObservationStore(self.root, **kwargs)

    def put(self, store, document, run_id="run-001"):
        return store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode()),
        )

    def assert_round_trip(self, document, *, run_id="run-001"):
        store = self.new_store()
        receipt = self.put(store, document, run_id)
        loaded_receipt, artifact, reconstructed = store.load_observation(
            source_of(document), receipt["receipt_id"]
        )
        self.assertEqual(loaded_receipt, receipt)
        self.assertEqual(reconstructed, document)
        self.assertEqual(artifact, artifact_for(document))
        self.assertEqual(
            store.get_receipt(source_of(document), receipt["receipt_id"]), receipt
        )
        return store, receipt, artifact

    def test_complete_incomplete_and_snapshot_round_trip(self):
        _, complete, _ = self.assert_round_trip(build_result(), run_id="complete")
        self.assertEqual(
            complete["status"],
            {
                "completeness": True,
                "decision_status": "NOT_EVALUATED",
                "normalization_status": "COMPLETE_CANDIDATE",
                "transport_status": "FETCHED",
            },
        )

        with tempfile.TemporaryDirectory(prefix="bb-observation-store-hold.") as root:
            store = FilesystemObservationStore(root)
            document = build_result(incomplete=True)
            receipt = store.put_observation(
                artifact_for(document),
                run_id="hold",
                toolkit_head=TOOLKIT_HEAD,
                raw_byte_count=len(RAW_TEXT),
            )
            self.assertEqual(receipt["status"]["normalization_status"], "INCOMPLETE_CANDIDATE")
            self.assertEqual(receipt["status"]["decision_status"], "HOLD")
            self.assertIs(receipt["status"]["completeness"], False)
            self.assertEqual(
                store.load_observation(source_of(document), receipt["receipt_id"])[2],
                document,
            )

        with tempfile.TemporaryDirectory(prefix="bb-observation-store-snapshot.") as root:
            store = FilesystemObservationStore(root)
            document = build_snapshot()
            receipt = store.put_observation(
                artifact_for(document),
                run_id="snapshot",
                toolkit_head=TOOLKIT_HEAD,
                raw_byte_count=len(RAW_TEXT),
            )
            self.assertEqual(receipt["artifact_ref"]["object_kind"], SNAPSHOT_OBJECT_KIND)
            self.assertEqual(receipt["status"]["normalization_status"], "COMPLETE_CANDIDATE")
            self.assertEqual(
                store.load_observation(source_of(document), receipt["receipt_id"])[2],
                document,
            )

    def test_one_object_many_receipts_and_idempotent_retry(self):
        store = self.new_store()
        document = build_result()
        artifact = artifact_for(document)
        first = self.put(store, document, "run-a")
        object_stat = object_path(self.root, artifact).stat()
        retry = self.put(store, document, "run-a")
        later_document = build_result(fetched_at="2026-08-09T13:00:00Z")
        later_artifact = artifact_for(later_document)
        self.assertEqual(later_artifact["semantic_sha256"], artifact["semantic_sha256"])
        self.assertEqual(
            later_artifact["object_payload_sha256"], artifact["object_payload_sha256"]
        )
        self.assertNotEqual(
            later_artifact["binding_payload_sha256"], artifact["binding_payload_sha256"]
        )
        second = self.put(store, later_document, "run-b")
        self.assertEqual(first, retry)
        self.assertNotEqual(first["receipt_id"], second["receipt_id"])
        self.assertEqual(len(list((self.root / "v1" / "objects").glob("**/*.json"))), 1)
        self.assertEqual(len(all_receipts(self.root)), 2)
        self.assertEqual(object_path(self.root, artifact).stat().st_ino, object_stat.st_ino)

    def test_same_source_run_different_observation_fails_closed(self):
        store = self.new_store()
        self.put(store, build_result(value="a.acme.example"), "same-run")
        with self.assertRaises(ObservationStoreCollisionError):
            self.put(store, build_result(value="b.acme.example"), "same-run")
        self.assertEqual(len(all_receipts(self.root)), 1)

    def test_existing_different_object_same_key_fails_closed(self):
        store = self.new_store()
        document = build_result()
        artifact = artifact_for(document)
        path = object_path(self.root, artifact)
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        for directory in path.parents:
            if directory == self.root:
                break
            os.chmod(directory, 0o700)
        write_exact(path, b"collision")
        with self.assertRaises(ObservationStoreError):
            self.put(store, document)
        self.assertFalse(all_receipts(self.root))

    def test_fault_injection_before_object_publication_leaves_no_receipt(self):
        for event in ("before_object_fsync", "after_object_fsync_before_link"):
            with self.subTest(event=event), tempfile.TemporaryDirectory(
                prefix="bb-store-crash-before."
            ) as root:
                store = FilesystemObservationStore(root, _fault_hook=CrashHook(event))
                document = build_result()
                artifact = artifact_for(document)
                with self.assertRaises(InjectedCrash):
                    store.put_observation(
                        artifact,
                        run_id="crash",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                self.assertFalse(object_path(root, artifact).exists())
                self.assertFalse(all_receipts(root))

    def test_fault_after_object_publish_or_during_receipt_leaves_orphan_only(self):
        for event in ("after_object_publish_before_receipt", "during_receipt_write"):
            with self.subTest(event=event), tempfile.TemporaryDirectory(
                prefix="bb-store-crash-after."
            ) as root:
                store = FilesystemObservationStore(root, _fault_hook=CrashHook(event))
                document = build_result()
                artifact = artifact_for(document)
                with self.assertRaises(InjectedCrash):
                    store.put_observation(
                        artifact,
                        run_id="crash",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                self.assertTrue(object_path(root, artifact).is_file())
                self.assertFalse(all_receipts(root))

    def test_missing_object_never_yields_verified_receipt(self):
        store = self.new_store()
        document = build_result()
        artifact = artifact_for(document)
        receipt = self.put(store, document)
        object_path(self.root, artifact).unlink()
        with self.assertRaises(ObservationStoreError):
            store.get_receipt(source_of(document), receipt["receipt_id"])
        with self.assertRaises(ObservationStoreError):
            store.load_observation(source_of(document), receipt["receipt_id"])

    def test_same_source_multiprocess_writers_are_idempotent(self):
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        document = build_result()
        processes = [
            context.Process(
                target=child_put,
                args=(str(self.root), document, "shared-run", queue),
            )
            for _ in range(4)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(30)
            self.assertEqual(process.exitcode, 0)
        results = [queue.get(timeout=5) for _ in processes]
        self.assertTrue(all(result[0] == "ok" for result in results), results)
        self.assertEqual(len({result[1] for result in results}), 1)
        self.assertEqual(len(all_receipts(self.root)), 1)

    def test_different_sources_lock_independently(self):
        """Source locks stay per-source.

        Since the capacity guard, a *whole* put is serialized earlier by the
        exclusive capacity lock, so this independence can no longer be observed
        through two concurrent puts.  It is still a property of the source
        locks themselves, and it is what keeps a source lock from becoming a
        second global bottleneck, so it is asserted directly.
        """

        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        barrier = context.Barrier(2)
        keys = (
            _source_key(source_of(build_result())),
            _source_key(source_of(build_snapshot(source_suffix="other-catalog"))),
        )
        self.assertNotEqual(*keys)
        processes = [
            context.Process(
                target=child_source_lock, args=(str(self.root), key, barrier, queue)
            )
            for key in keys
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(30)
            self.assertEqual(process.exitcode, 0)
        results = [queue.get(timeout=5) for _ in processes]
        self.assertTrue(all(result[0] == "ok" for result in results), results)

    def test_puts_for_different_sources_serialize_on_the_capacity_lock(self):
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        barrier = context.Barrier(2)
        first = build_result()
        second = build_snapshot(source_suffix="other-catalog")
        processes = [
            context.Process(
                target=child_put,
                args=(str(self.root), first, "parallel", queue, barrier),
            ),
            context.Process(
                target=child_put,
                args=(str(self.root), second, "parallel", queue, barrier),
            ),
        ]
        # Both children wait at "after_source_lock" for each other, which can
        # never happen now: the first holds the exclusive capacity lock for its
        # whole publication.  The barrier times out, both puts fail, and the
        # store is left untouched -- serialization, not corruption.
        for process in processes:
            process.start()
        for process in processes:
            process.join(60)
        results = [queue.get(timeout=5) for _ in processes]
        self.assertTrue(any(result[0] == "error" for result in results), results)
        self.assertFalse(all_receipts(self.root))

    def test_same_object_cas_race_needs_no_object_lock(self):
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        barrier = context.Barrier(3)
        artifact = artifact_for(build_result())
        processes = [
            context.Process(
                target=child_ensure,
                args=(str(self.root), artifact, barrier, queue),
            )
            for _ in range(3)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(30)
            self.assertEqual(process.exitcode, 0)
        results = [queue.get(timeout=5) for _ in processes]
        self.assertTrue(all(result[0] == "ok" for result in results), results)
        self.assertEqual(len(list((self.root / "v1" / "objects").glob("**/*.json"))), 1)

    def test_root_and_path_symlinks_fail_closed(self):
        real = self.root / "real"
        real.mkdir(mode=0o700)
        link = self.root / "root-link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(ObservationStoreError):
            FilesystemObservationStore(link)

        for target in ("object", "receipt", "lock"):
            with self.subTest(target=target), tempfile.TemporaryDirectory(
                prefix="bb-store-symlink."
            ) as root:
                store = FilesystemObservationStore(root)
                document = build_result()
                artifact = artifact_for(document)
                source = source_of(document)
                key = _source_key(source)
                if target == "object":
                    path = object_path(root, artifact)
                elif target == "lock":
                    path = Path(root) / "v1" / "locks" / f"{key}.lock"
                else:
                    receipt = store._build_receipt(
                        artifact,
                        document,
                        run_id="run-001",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                        object_byte_count=len(canonical_semantic_object_bytes(artifact)),
                    )
                    path = receipt_path(root, receipt)
                path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                for directory in path.parents:
                    if directory == Path(root):
                        break
                    os.chmod(directory, 0o700)
                path.symlink_to("/dev/null")
                with self.assertRaises(ObservationStoreError):
                    self.put(store, document)

    def test_fifo_and_wrong_permissions_fail_closed(self):
        cases = ("fifo-object", "mode-object", "mode-receipt", "mode-lock")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory(
                prefix="bb-store-node."
            ) as root:
                store = FilesystemObservationStore(root)
                document = build_result()
                artifact = artifact_for(document)
                if case == "fifo-object":
                    path = object_path(root, artifact)
                    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                    for directory in path.parents:
                        if directory == Path(root):
                            break
                        os.chmod(directory, 0o700)
                    os.mkfifo(path, 0o600)
                    with self.assertRaises(ObservationStoreError):
                        self.put(store, document)
                elif case == "mode-object":
                    receipt = self.put(store, document)
                    os.chmod(object_path(root, artifact), 0o640)
                    with self.assertRaises(ObservationStoreError):
                        store.get_receipt(source_of(document), receipt["receipt_id"])
                elif case == "mode-receipt":
                    receipt = self.put(store, document)
                    os.chmod(receipt_path(root, receipt), 0o640)
                    with self.assertRaises(ObservationStoreError):
                        store.get_receipt(source_of(document), receipt["receipt_id"])
                else:
                    key = _source_key(source_of(document))
                    path = Path(root) / "v1" / "locks" / f"{key}.lock"
                    write_exact(path, b"", mode=0o640)
                    with self.assertRaises(ObservationStoreError):
                        self.put(store, document)

    def test_malformed_and_truncated_existing_object_fail_closed(self):
        for payload in (b"not-json", b"{"):
            with self.subTest(payload=payload), tempfile.TemporaryDirectory(
                prefix="bb-store-corrupt-object."
            ) as root:
                store = FilesystemObservationStore(root)
                document = build_result()
                artifact = artifact_for(document)
                receipt = store.put_observation(
                    artifact,
                    run_id="run",
                    toolkit_head=TOOLKIT_HEAD,
                    raw_byte_count=len(RAW_TEXT),
                )
                write_exact(object_path(root, artifact), payload)
                with self.assertRaises(ObservationStoreError):
                    store.load_observation(source_of(document), receipt["receipt_id"])

    def test_tampered_receipt_binding_hash_source_and_kind_fail_closed(self):
        mutations = (
            lambda receipt: receipt["observation_binding"].update(
                {"fetched_at": "2026-08-09T13:00:00Z"}
            ),
            lambda receipt: receipt["artifact_ref"].update(
                {"binding_payload_sha256": "0" * 64}
            ),
            lambda receipt: receipt.update({"source_key": "0" * 64}),
            lambda receipt: receipt["artifact_ref"].update(
                {"object_kind": SNAPSHOT_OBJECT_KIND}
            ),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                prefix="bb-store-tamper."
            ) as root:
                store = FilesystemObservationStore(root)
                document = build_result()
                receipt = store.put_observation(
                    artifact_for(document),
                    run_id="run",
                    toolkit_head=TOOLKIT_HEAD,
                    raw_byte_count=len(RAW_TEXT),
                )
                changed = copy.deepcopy(receipt)
                mutation(changed)
                write_exact(receipt_path(root, receipt), _canonical_bytes(changed))
                with self.assertRaises(ObservationStoreError):
                    store.load_observation(source_of(document), receipt["receipt_id"])

    def test_bounds_and_run_id(self):
        document = build_result()
        with tempfile.TemporaryDirectory(prefix="bb-store-object-bound.") as root:
            store = FilesystemObservationStore(root, _max_object_bytes=16)
            with self.assertRaises(ObservationStoreError):
                self.put(store, document)
        with tempfile.TemporaryDirectory(prefix="bb-store-receipt-bound.") as root:
            store = FilesystemObservationStore(root, _max_receipt_bytes=64)
            with self.assertRaises(ObservationStoreError):
                self.put(store, document)
        store = self.new_store()
        for run_id in ("", "../escape", "a" * 129, "space value", True):
            with self.subTest(run_id=run_id), self.assertRaises(ObservationStoreError):
                store.put_observation(
                    artifact_for(document),
                    run_id=run_id,
                    toolkit_head=TOOLKIT_HEAD,
                    raw_byte_count=len(RAW_TEXT),
                )
        with self.assertRaises(ObservationStoreError):
            store.put_observation(
                artifact_for(document),
                run_id="raw-oversize",
                toolkit_head=TOOLKIT_HEAD,
                raw_byte_count=65 * 1024 * 1024,
            )
        with self.assertRaises(ObservationStoreError):
            store.put_observation(
                artifact_for(document),
                run_id="wrong-toolkit",
                toolkit_head="0" * 40,
                raw_byte_count=len(RAW_TEXT),
            )

    def test_root_inside_repositories_is_rejected_without_creation(self):
        candidates = (
            Path("relative-observation-store"),
            ROOT / ".forbidden-observation-store",
            TOOLKIT_ROOT / ".forbidden-observation-store",
        )
        for candidate in candidates:
            if candidate.is_absolute():
                self.assertFalse(candidate.exists())
            with self.assertRaises(ObservationStoreError):
                FilesystemObservationStore(candidate)
            if candidate.is_absolute():
                self.assertFalse(candidate.exists())

    def test_store_does_not_mutate_global_umask(self):
        original = os.umask(0o777)
        try:
            store = self.new_store()
            self.put(store, build_result())
            after = os.umask(0o777)
            os.umask(after)
            self.assertEqual(after, 0o777)
            for path in (
                self.root,
                *[p for p in (self.root / "v1").glob("**/*") if p.is_dir()],
            ):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        finally:
            os.umask(original)

    def test_files_and_directories_have_exact_modes(self):
        store = self.new_store()
        receipt = self.put(store, build_result())
        for path in (object_path(self.root, artifact_for(build_result())), receipt_path(self.root, receipt)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.stat().st_uid, os.geteuid())
        for path in (self.root, *[p for p in (self.root / "v1").glob("**/*") if p.is_dir()]):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)

    def test_offline_and_no_payload_retention(self):
        store = self.new_store()
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS")), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network")
        ):
            self.put(store, build_result())
        self.assertFalse(
            any(isinstance(value, (bytes, bytearray, memoryview)) for value in store.__dict__.values())
        )
        module_text = (ROOT / "provider_observation_store.py").read_text(encoding="utf-8")
        self.assertNotIn("urllib", module_text)
        self.assertNotIn("requests", module_text)

    def test_gc_lock_exists_and_put_holds_it_shared(self):
        store = self.new_store()
        lock = self.root / "v1" / "locks" / GC_LOCK_NAME
        self.assertTrue(lock.is_file())
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
        self.assertEqual(lock.stat().st_size, 0)
        self.assertEqual(lock.stat().st_uid, os.geteuid())

        document = build_result()
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        process = context.Process(
            target=child_put, args=(str(self.root), document, "gc-locked", queue)
        )
        fd = os.open(lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            process.start()
            process.join(2)
            self.assertTrue(
                process.is_alive(), "put must wait for the exclusive GC lock"
            )
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")
        self.assertEqual(len(all_receipts(self.root)), 1)
        # Two writers may hold it at the same time; only a collector is exclusive.
        with store.gc_shared_lock():
            other = os.open(lock, os.O_RDWR)
            try:
                fcntl.flock(other, fcntl.LOCK_SH | fcntl.LOCK_NB)
                fcntl.flock(other, fcntl.LOCK_UN)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(other)

    def test_capacity_lock_exists_and_is_private(self):
        self.new_store()
        lock = self.root / "v1" / "locks" / CAPACITY_LOCK_NAME
        self.assertTrue(lock.is_file())
        self.assertFalse(lock.is_symlink())
        self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o600)
        self.assertEqual(lock.stat().st_size, 0)
        self.assertEqual(lock.stat().st_uid, os.geteuid())
        self.assertEqual(CAPACITY_RESERVE_BYTES, 2 * 256 * 1024 * 1024)

    def test_put_is_refused_without_filesystem_headroom(self):
        store = self.new_store()
        first = self.put(store, build_result(), "run-a")
        objects_before = sorted((self.root / "v1" / "objects").glob("**/*.json"))
        receipts_before = all_receipts(self.root)

        document = build_result(value="c.acme.example")
        for available in (0, 4096, CAPACITY_RESERVE_BYTES):
            with self.subTest(available=available), mock.patch.object(
                os, "fstatvfs", return_value=FakeStatvfs(available)
            ):
                with self.assertRaises(ObservationStoreCapacityError):
                    self.put(store, document, "run-refused")
        self.assertEqual(
            sorted((self.root / "v1" / "objects").glob("**/*.json")), objects_before
        )
        self.assertEqual(all_receipts(self.root), receipts_before)
        # The store still works once the headroom is back.
        self.assertNotEqual(
            self.put(store, document, "run-after")["receipt_id"], first["receipt_id"]
        )

    def test_capacity_guard_uses_available_not_free_blocks(self):
        store = self.new_store()
        with mock.patch.object(
            os, "fstatvfs", return_value=FakeStatvfs(0)
        ):
            with self.assertRaises(ObservationStoreCapacityError):
                store.assert_capacity(0)
        with mock.patch.object(
            os,
            "fstatvfs",
            return_value=FakeStatvfs(CAPACITY_RESERVE_BYTES + 4096),
        ):
            store.assert_capacity(0)
            with self.assertRaises(ObservationStoreCapacityError):
                store.assert_capacity(8192)

    def test_capacity_admission_is_serialized_between_writers(self):
        self.new_store()
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        entered = context.Barrier(2)
        released = context.Barrier(2)
        process = context.Process(
            target=child_put_capacity_gated,
            args=(
                str(self.root),
                build_result(),
                "gated",
                entered,
                released,
                queue,
            ),
        )
        lock = self.root / "v1" / "locks" / CAPACITY_LOCK_NAME
        process.start()
        try:
            entered.wait(timeout=60)
            fd = os.open(lock, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            finally:
                os.close(fd)
        finally:
            released.wait(timeout=60)
            process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")

    def test_put_waits_for_an_externally_held_capacity_lock(self):
        self.new_store()
        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        process = context.Process(
            target=child_put, args=(str(self.root), build_result(), "waiting", queue)
        )
        fd = os.open(self.root / "v1" / "locks" / CAPACITY_LOCK_NAME, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            process.start()
            process.join(2)
            self.assertTrue(process.is_alive(), "put must wait for the capacity lock")
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")
        self.assertEqual(len(all_receipts(self.root)), 1)

    def test_tests_follow_the_deployment_toolkit_root(self):
        """The suite must run against the deployed release, not a fixed path."""

        import bbprogram.jsonio as jsonio

        configured = os.environ.get("BB_TOOLKIT_ROOT")
        if configured is None:
            # Unset: the local developer fallback, same as production.
            self.assertEqual(TOOLKIT_ROOT, Path("/home/mich45/bb-toolkit"))
        else:
            # Set: exactly the deployed release, nothing else.
            self.assertEqual(TOOLKIT_ROOT, Path(configured))
        # And the toolkit these tests actually imported came from that root.
        self.assertEqual(
            Path(jsonio.__file__).resolve().parent.parent,
            (TOOLKIT_ROOT / "program-intelligence").resolve(),
        )

    def test_git_trusts_exactly_the_resolved_toolkit_root(self):
        """A root-owned release must be readable without weakening ownership."""

        import provider_observation_store as module

        calls = []

        class Completed:
            returncode = 0
            stderr = ""

            def __init__(self, stdout=""):
                self.stdout = stdout

        def fake_run(argv, **_kwargs):
            calls.append(list(argv))
            if "branch" in argv:
                return Completed("main\n")
            if "rev-parse" in argv:
                return Completed(f"{TOOLKIT_HEAD}\n")
            return Completed("")

        with mock.patch.object(module.subprocess, "run", fake_run):
            module._ToolkitArtifactCodec()

        root = str(module.resolve_toolkit_root())
        self.assertGreaterEqual(len(calls), 4)
        for argv in calls:
            self.assertEqual(argv[:5], [
                "/usr/bin/git", "-c", f"safe.directory={root}", "-C", root
            ])
            # Never a wildcard, never a parent, never anything unresolved.
            self.assertNotIn("safe.directory=*", argv)
            for entry in argv:
                if entry.startswith("safe.directory="):
                    self.assertEqual(entry, f"safe.directory={root}")
        subcommands = {argv[5] for argv in calls}
        self.assertEqual(subcommands, {"branch", "rev-parse", "status", "remote"})

    def test_pin_still_requires_branch_head_clean_and_no_remotes(self):
        import provider_observation_store as module

        good = {
            "branch": "main\n",
            "rev-parse": f"{TOOLKIT_HEAD}\n",
            "status": "",
            "remote": "",
        }

        class Completed:
            returncode = 0
            stderr = ""

            def __init__(self, stdout=""):
                self.stdout = stdout

        def runner_for(overrides):
            answers = dict(good, **overrides)

            def fake_run(argv, **_kwargs):
                for key, value in answers.items():
                    if key in argv:
                        return Completed(value)
                return Completed("")

            return fake_run

        for label, override in (
            ("branch", {"branch": "release\n"}),
            ("head", {"rev-parse": f"{'0' * 40}\n"}),
            ("dirty", {"status": " M program-intelligence/x\n"}),
            ("untracked", {"status": "?? stray.txt\n"}),
            ("remotes", {"remote": "origin\n"}),
        ):
            with self.subTest(case=label), mock.patch.object(
                module.subprocess, "run", runner_for(override)
            ):
                with self.assertRaises(ObservationStoreError):
                    module._ToolkitArtifactCodec()

    def test_invalid_toolkit_root_fails_before_any_git_process(self):
        import provider_observation_store as module

        calls = []

        def never_run(argv, **_kwargs):
            calls.append(list(argv))
            raise AssertionError("git must not run for an invalid toolkit root")

        parent = Path(self.temporary.name)
        regular = parent / "not-a-directory"
        write_exact(regular, b"")
        for label, value in (
            ("relative", "release"),
            ("nonexistent", str(parent / "absent")),
            ("regular-file", str(regular)),
        ):
            with self.subTest(case=label), mock.patch.dict(
                os.environ, {"BB_TOOLKIT_ROOT": value}, clear=False
            ), mock.patch.object(module.subprocess, "run", never_run):
                with self.assertRaises(ObservationStoreError):
                    module._ToolkitArtifactCodec()
        self.assertEqual(calls, [])

    def test_toolkit_root_resolution_contract(self):
        from provider_observation_store import (
            LEGACY_TOOLKIT_ROOT,
            TOOLKIT_ROOT_ENV,
            resolve_toolkit_root,
        )

        self.assertEqual(resolve_toolkit_root({}), LEGACY_TOOLKIT_ROOT)
        self.assertEqual(
            resolve_toolkit_root({TOOLKIT_ROOT_ENV: str(TOOLKIT_ROOT)}),
            TOOLKIT_ROOT,
        )

        parent = Path(self.temporary.name)
        release = parent / "release"
        release.mkdir(mode=0o700)
        self.assertEqual(
            resolve_toolkit_root({TOOLKIT_ROOT_ENV: str(release)}), release
        )

        link = parent / "current"
        link.symlink_to(release, target_is_directory=True)
        nested = release / "inner"
        nested.mkdir(mode=0o700)
        plain_file = parent / "regular"
        write_exact(plain_file, b"")

        rejected = {
            "empty": "",
            "relative": "release",
            "nonexistent": str(parent / "absent"),
            "trailing-slash": f"{release}/",
            "dot-component": f"{parent}/./release",
            "parent-component": f"{release}/../release",
            "double-slash": f"{parent}//release",
            "symlink-leaf": str(link),
            "symlink-component": str(link / "inner"),
            "regular-file": str(plain_file),
            "filesystem-root": "/",
        }
        for label, value in rejected.items():
            with self.subTest(case=label), self.assertRaises(ObservationStoreError):
                resolve_toolkit_root({TOOLKIT_ROOT_ENV: value})

    def test_store_is_refused_inside_either_resolved_repository(self):
        from provider_observation_store import (
            REPOSITORY_ROOT,
            TOOLKIT_ROOT_ENV,
        )

        # A synthetic release well outside /home/mich45 proves portability.
        parent = Path(self.temporary.name)
        release = parent / "synthetic-toolkit"
        release.mkdir(mode=0o700)
        allowed = parent / "outside-store"

        self.assertEqual(REPOSITORY_ROOT, ROOT)
        with mock.patch.dict(
            os.environ, {TOOLKIT_ROOT_ENV: str(release)}, clear=False
        ):
            for refused in (
                release / "store",
                release,
                ROOT / ".forbidden-store",
            ):
                with self.subTest(root=str(refused)), self.assertRaises(
                    ObservationStoreError
                ):
                    FilesystemObservationStore(refused)
                self.assertFalse((release / "store").exists())
            # The path policy is what is under test here, so the toolkit codec
            # is stubbed: a synthetic release is deliberately not a pinned one.
            store = FilesystemObservationStore(allowed, _codec=object())
            self.assertTrue((allowed / "v1").is_dir())
            self.assertIsNotNone(store)

    def test_protected_paths_are_not_modified(self):
        protected = [
            ROOT / "monitor.sh",
            ROOT / ".github/workflows/bb-monitor.yml",
            ROOT / "program_lifecycle.py",
            ROOT / "emit_onboarding_events.py",
        ]
        protected.extend(sorted((ROOT / "state").glob("**/*")))

        def digests():
            result = {}
            for path in protected:
                if path.is_file():
                    result[str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
            return result

        before = digests()
        store = self.new_store()
        self.put(store, build_result())
        self.assertEqual(digests(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
