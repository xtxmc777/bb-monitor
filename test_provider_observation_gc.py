#!/usr/bin/env python3

"""Offline tests for the read-only observation GC planner (2A-2b.6c.1)."""

import ast
from contextlib import contextmanager
import copy
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import multiprocessing
import os
from pathlib import Path
import resource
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

import provider_observation_gc as gc  # noqa: E402
import provider_observation_pin as pin  # noqa: E402
from provider_observation_store import (  # noqa: E402
    CAPACITY_LOCK_NAME,
    GC_LOCK_NAME,
    FilesystemObservationStore,
    TOOLKIT_HEAD,
    _canonical_bytes,
    _receipt_id,
    _source_key,
)
from test_provider_observation_store import (  # noqa: E402
    RAW_TEXT,
    artifact_for,
    build_result,
    object_path,
    receipt_path,
    write_exact,
)


FIRST_MOMENT = datetime(2026, 8, 9, 12, 0, 0, tzinfo=timezone.utc)
FIRST_AT = "2026-08-09T12:00:00.000Z"


def moment_text(offset_minutes):
    moment = FIRST_MOMENT + timedelta(minutes=offset_minutes)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
CATALOG_SOURCE = {
    "partition": "catalog",
    "provider": "projectdiscovery/public-bugbounty-programs",
    "source_id": "projectdiscovery/catalog",
}

GC_SOURCE_TEXT = (ROOT / "provider_observation_gc.py").read_text(encoding="utf-8")
GC_SOURCE_TREE = ast.parse(GC_SOURCE_TEXT)

FORBIDDEN_NAMES = frozenset(
    {
        "NamedTemporaryFile",
        "O_APPEND",
        "O_CREAT",
        "O_RDWR",
        "O_TRUNC",
        "O_WRONLY",
        "TemporaryDirectory",
        "chmod",
        "chown",
        "fchmod",
        "fchown",
        "ftruncate",
        "link",
        "makedirs",
        "mkdir",
        "mkdtemp",
        "mkfifo",
        "mknod",
        "mkstemp",
        "monotonic",
        "now",
        "perf_counter",
        "pwrite",
        "remove",
        "removedirs",
        "rename",
        "renames",
        "replace",
        "rmdir",
        "rmtree",
        "symlink",
        "today",
        "touch",
        "truncate",
        "unlink",
        "utcnow",
        "utime",
        "write",
        "write_bytes",
        "write_text",
        "writev",
    }
)

ALLOWED_STORE_ATTRIBUTES = frozenset(
    {
        "FilesystemObservationStore",
        # 6c.3: the name of the shared lock the planner takes exclusively.
        "GC_LOCK_NAME",
        "MAX_OBJECT_BYTES",
        "MAX_RECEIPT_BYTES",
        "ObservationStoreError",
        "RECEIPT_SCHEMA_VERSION",
        "STORE_NAMESPACE",
        # 7k: the physical object namespace, which also holds accepted views.
        "STORE_OBJECT_KINDS",
        "STORE_SCHEMA_VERSION",
        "TOOLKIT_HEAD",
        "_DIR_FLAGS",
        "_ToolkitArtifactCodec",
        "_canonical_bytes",
        "_read_bounded_regular",
        "_sha256_bytes",
        "_validate_directory_stat",
        "_validate_regular_stat",
        # 7a: the one shared toolkit-root resolution contract.
        "resolve_toolkit_root",
    }
)

ALLOWED_STORE_CLASS_ATTRIBUTES = frozenset(
    {"_open_regular", "_validate_receipt", "_validate_root_path"}
)

# The planner may only touch the pin contract and its pure validator, never a
# pin function that writes.
ALLOWED_PIN_ATTRIBUTES = frozenset(
    {
        "MAX_PINS",
        "MAX_PIN_BYTES",
        "ObservationPinError",
        "PIN_NAME_RE",
        "PIN_SCHEMA_VERSION",
        "validate_pin_document",
    }
)

# The same rule for acceptance: contract and pure validator only, never a
# function that writes an accepted root.
ALLOWED_ACCEPT_ATTRIBUTES = frozenset(
    {
        "MAX_ACCEPTED_ROOT_BYTES",
        "ObservationAcceptError",
        "ROOT_NAME_RE",
        "validate_accepted_root",
    }
)


def toolkit_payload_digest(document):
    from bbprogram import observation_artifact

    return observation_artifact._payload_sha256(document)


def tree_state(root):
    state = {}
    for path in sorted(Path(root).rglob("*")):
        status = path.lstat()
        digest = None
        if stat.S_ISREG(status.st_mode):
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        state[str(path.relative_to(root))] = (
            stat.S_IFMT(status.st_mode),
            stat.S_IMODE(status.st_mode),
            status.st_size,
            status.st_ino,
            digest,
        )
    return state


@contextmanager
def hold_gc_lock(root, operation):
    """Hold the store's GC lock exactly as a writer or a collector would."""

    fd = os.open(Path(root) / "v1" / "locks" / GC_LOCK_NAME, os.O_RDWR)
    try:
        fcntl.flock(fd, operation)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


class GateHook:
    """Pause a writer at one event until the parent has finished checking."""

    def __init__(self, event, entered, released):
        self.event = event
        self.entered = entered
        self.released = released

    def __call__(self, event):
        if event == self.event:
            self.entered.wait(timeout=60)
            self.released.wait(timeout=60)


def child_put_gated(root, document, run_id, entered, released, queue):
    try:
        store = FilesystemObservationStore(
            root,
            _fault_hook=GateHook("after_object_publish_before_receipt", entered, released),
        )
        receipt = store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode("utf-8")),
        )
        queue.put(("ok", receipt["receipt_id"]))
    except Exception as exc:  # pragma: no cover - reported through the queue
        queue.put(("error", type(exc).__name__, str(exc)))


def child_pin_gated(root, source_key, receipt_id, entered, released, queue):
    try:
        document = pin.create_pin(
            root,
            source_key=source_key,
            receipt_id=receipt_id,
            owner="ops",
            reason="gated",
            _store_factory=lambda path: FilesystemObservationStore(
                path, _fault_hook=GateHook("after_gc_shared_lock", entered, released)
            ),
        )
        queue.put(("ok", document["pin_id"]))
    except Exception as exc:  # pragma: no cover - reported through the queue
        queue.put(("error", type(exc).__name__, str(exc)))


def child_put(root, document, run_id, queue):
    try:
        store = FilesystemObservationStore(root)
        receipt = store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode("utf-8")),
        )
        queue.put(("ok", receipt["receipt_id"]))
    except Exception as exc:  # pragma: no cover - reported through the queue
        queue.put(("error", type(exc).__name__, str(exc)))


def child_pin(root, source_key, receipt_id, queue):
    try:
        document = pin.create_pin(
            root,
            source_key=source_key,
            receipt_id=receipt_id,
            owner="ops",
            reason="blocked",
        )
        queue.put(("ok", document["pin_id"]))
    except Exception as exc:  # pragma: no cover - reported through the queue
        queue.put(("error", type(exc).__name__, str(exc)))


def child_plan_rss(root, queue):
    try:
        plan = gc.plan_store(root)
        queue.put(
            (
                "ok",
                resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                plan["totals"]["object_count"],
            )
        )
    except Exception as exc:  # pragma: no cover - reported through the queue
        queue.put(("error", type(exc).__name__, str(exc)))


class PlannerTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.toolkit = gc._Toolkit()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-observation-gc-test.")
        self.root = Path(self.temporary.name) / "store"

    def tearDown(self):
        self.temporary.cleanup()

    def new_store(self):
        return FilesystemObservationStore(self.root)

    def put(self, store, document, run_id):
        return store.put_observation(
            artifact_for(document),
            run_id=run_id,
            toolkit_head=TOOLKIT_HEAD,
            raw_byte_count=len(RAW_TEXT.encode("utf-8")),
        )

    def plan(self, **kwargs):
        kwargs.setdefault("toolkit", self.toolkit)
        return gc.plan_store(self.root, **kwargs)

    def source_entry(self, plan, source_key):
        return next(
            entry for entry in plan["sources"] if entry["source_key"] == source_key
        )

    def synthesize(self, base_receipt, *, run_id, fetched_at, source=None):
        """Write one further receipt exactly as a later run would produce it."""

        receipt = copy.deepcopy(base_receipt)
        receipt["observation_binding"]["fetched_at"] = fetched_at
        receipt["artifact_ref"]["binding_payload_sha256"] = toolkit_payload_digest(
            receipt["observation_binding"]
        )
        if source is not None:
            receipt["source"] = dict(source)
            receipt["source_key"] = _source_key(source)
        receipt["run_id"] = run_id
        receipt["receipt_id"] = _receipt_id(receipt["source_key"], run_id)
        directory = self.root / "v1" / "sources" / receipt["source_key"] / "receipts"
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        for parent in (directory, directory.parent):
            parent.chmod(0o700)
        write_exact(directory / f"{receipt['receipt_id']}.json", _canonical_bytes(receipt))
        return receipt

    def rewrite(self, receipt, payload):
        write_exact(receipt_path(self.root, receipt), payload)


class ConstructionTests(PlannerTestCase):
    def test_source_contains_zero_destructive_filesystem_calls(self):
        used = set()
        for node in ast.walk(GC_SOURCE_TREE):
            if isinstance(node, ast.Attribute):
                used.add(node.attr)
            elif isinstance(node, ast.Name):
                used.add(node.id)
        self.assertEqual(used & FORBIDDEN_NAMES, set())
        for forbidden in ("shutil", "tempfile"):
            self.assertNotIn(forbidden, GC_SOURCE_TEXT)

    def test_every_os_open_uses_a_read_only_flag_constant(self):
        opens = 0
        for node in ast.walk(GC_SOURCE_TREE):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            if not isinstance(function, ast.Attribute) or function.attr != "open":
                continue
            self.assertIsInstance(function.value, ast.Name)
            self.assertEqual(function.value.id, "os")
            self.assertGreaterEqual(len(node.args), 2)
            flags = node.args[1]
            self.assertIsInstance(flags, ast.Name)
            self.assertEqual(flags.id, "_DIR_FLAGS")
            opens += 1
        self.assertGreaterEqual(opens, 2)
        writable = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        self.assertEqual(gc._DIR_FLAGS & writable, 0)

    def test_store_module_surface_is_a_read_only_allowlist(self):
        attributes = set()
        class_attributes = set()
        pin_attributes = set()
        accept_attributes = set()
        for node in ast.walk(GC_SOURCE_TREE):
            if not isinstance(node, ast.Attribute):
                continue
            value = node.value
            if isinstance(value, ast.Name) and value.id == "_store":
                attributes.add(node.attr)
            if isinstance(value, ast.Name) and value.id == "_pin":
                pin_attributes.add(node.attr)
            if isinstance(value, ast.Name) and value.id == "_accept":
                accept_attributes.add(node.attr)
            if (
                isinstance(value, ast.Attribute)
                and value.attr == "FilesystemObservationStore"
                and isinstance(value.value, ast.Name)
                and value.value.id == "_store"
            ):
                class_attributes.add(node.attr)
        self.assertTrue(attributes)
        self.assertTrue(class_attributes)
        self.assertTrue(pin_attributes)
        self.assertTrue(accept_attributes)
        self.assertLessEqual(attributes, ALLOWED_STORE_ATTRIBUTES)
        self.assertLessEqual(class_attributes, ALLOWED_STORE_CLASS_ATTRIBUTES)
        self.assertLessEqual(pin_attributes, ALLOWED_PIN_ATTRIBUTES)
        self.assertLessEqual(accept_attributes, ALLOWED_ACCEPT_ATTRIBUTES)

    def test_no_commit_mode_exists(self):
        parser = gc.build_parser()
        with self.assertRaises(gc.ObservationGCError):
            parser.parse_args(["commit", "--store-root", "/tmp"])
        modes = [
            node.args[0].value
            for node in ast.walk(GC_SOURCE_TREE)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_parser"
            and node.args
            and isinstance(node.args[0], ast.Constant)
        ]
        self.assertEqual(modes, ["plan"])
        self.assertEqual(
            [name for name in dir(gc) if name.startswith(("collect", "sweep", "evict"))],
            [],
        )


class PlanShapeTests(PlannerTestCase):
    def test_empty_valid_store_plans_authoritative_and_empty(self):
        self.new_store()
        plan = self.plan()
        self.assertEqual(plan["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE)
        self.assertFalse(plan["authorizes_deletion"])
        self.assertFalse(plan["deletion_supported"])
        self.assertEqual(plan["totals"]["receipt_count"], 0)
        self.assertEqual(plan["totals"]["object_count"], 0)
        self.assertEqual(plan["totals"]["source_count"], 0)
        self.assertIsNone(plan["objects"]["size_min"])
        self.assertEqual(plan["bounds"]["retention_target_receipts_per_source"], 1008)
        self.assertIs(plan["bounds"]["retention_target_is_strict_maximum"], False)
        self.assertEqual(gc.RETENTION_TARGET_RECEIPTS_PER_SOURCE, 1008)
        self.assertFalse(hasattr(gc, "MAX_RECEIPTS_PER_SOURCE"))

    def test_plan_is_authoritative_and_still_never_authorizes_deletion(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        plan = self.plan()
        self.assertEqual(plan["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE)
        self.assertIn(plan["plan_consistency"], gc.PLAN_CONSISTENCIES)
        self.assertIs(plan["authorizes_deletion"], False)
        self.assertIs(plan["deletion_supported"], False)
        self.assertIs(plan["advisory_only"]["age_is_deletion_criterion"], False)
        self.assertIs(plan["advisory_only"]["pin_expiry_is_enforced"], False)
        self.assertIs(plan["advisory_only"]["wall_clock_used"], False)
        self.assertEqual(
            plan["contract"]["active_root_kinds"],
            ["accepted", "pin", "receipt"],
        )
        self.assertEqual(plan["contract"]["reserved_root_kinds"], [])

    def test_single_receipt_and_object(self):
        store = self.new_store()
        document = build_result()
        receipt = self.put(store, document, "run-a")
        plan = self.plan()
        self.assertEqual(plan["totals"]["receipt_count"], 1)
        self.assertEqual(plan["totals"]["object_count"], 1)
        self.assertEqual(plan["totals"]["referenced_object_count"], 1)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 0)
        entry = self.source_entry(plan, receipt["source_key"])
        self.assertEqual(entry["candidate_receipt_ids"], [])
        self.assertEqual(
            entry["protected"]["latest_set_receipt_ids"], [receipt["receipt_id"]]
        )
        size = object_path(self.root, artifact_for(document)).stat().st_size
        self.assertEqual(plan["objects"]["size_min"], size)
        self.assertEqual(plan["totals"]["object_byte_total"], size)

    def test_many_receipts_share_one_object(self):
        store = self.new_store()
        base = self.put(store, build_result(fetched_at=FIRST_AT), "run-0")
        for index in range(1, 6):
            self.put(
                store,
                build_result(fetched_at=f"2026-08-09T12:0{index}:00.000Z"),
                f"run-{index}",
            )
        plan = self.plan()
        self.assertEqual(plan["totals"]["receipt_count"], 6)
        self.assertEqual(plan["totals"]["object_count"], 1)
        self.assertEqual(plan["totals"]["referenced_object_count"], 1)
        entry = self.source_entry(plan, base["source_key"])
        self.assertEqual(entry["receipt_count"], 6)
        self.assertEqual(entry["advisory"]["distinct_fetched_at_count"], 6)

    def test_plan_document_is_deterministic_and_path_free(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        first = gc.plan_bytes(self.plan())
        second = gc.plan_bytes(self.plan())
        self.assertEqual(first, second)
        text = first.decode("utf-8")
        self.assertNotIn(str(self.root), text)
        self.assertNotIn("/tmp", text)
        self.assertNotIn(str(ROOT), text)


class ReferenceGraphTests(PlannerTestCase):
    def test_marking_is_global_across_sources(self):
        store = self.new_store()
        document = build_result()
        receipt = self.put(store, document, "run-a")
        self.synthesize(
            receipt, run_id="cross", fetched_at=FIRST_AT, source=CATALOG_SOURCE
        )
        # The only remaining reference to this object now belongs to a
        # different source; a per-source sweep would wrongly free it.
        receipt_path(self.root, receipt).unlink()

        plan = self.plan()
        self.assertEqual(plan["totals"]["source_count"], 2)
        self.assertEqual(plan["totals"]["receipt_count"], 1)
        self.assertEqual(plan["totals"]["object_count"], 1)
        self.assertEqual(plan["totals"]["referenced_object_count"], 1)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 0)
        self.assertEqual(plan["objects"]["unreferenced_object_keys"], [])

    def test_unreferenced_object_is_reported_not_classified_as_garbage(self):
        store = self.new_store()
        document = build_result()
        receipt = self.put(store, document, "run-a")
        artifact = artifact_for(document)
        receipt_path(self.root, receipt).unlink()
        plan = self.plan()
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 1)
        self.assertEqual(
            plan["objects"]["unreferenced_object_keys"],
            [f"{artifact['object_kind']}/{artifact['semantic_sha256']}"],
        )
        self.assertTrue(object_path(self.root, artifact).is_file())

    def test_receipt_without_its_object_fails_closed(self):
        store = self.new_store()
        document = build_result()
        self.put(store, document, "run-a")
        object_path(self.root, artifact_for(document)).unlink()
        with self.assertRaises(gc.ObservationGCError):
            self.plan()


class RetentionTests(PlannerTestCase):
    def _series(self, count, *, complete=True):
        store = self.new_store()
        base = self.put(
            store,
            build_result(incomplete=not complete, fetched_at=FIRST_AT),
            "run-base",
        )
        receipts = [base]
        for index in range(1, count):
            receipts.append(
                self.synthesize(
                    base,
                    run_id=f"run-{index:05d}",
                    fetched_at=moment_text(index),
                )
            )
        return receipts

    def test_count_retention_plan_at_the_real_target(self):
        receipts = self._series(1010)
        plan = self.plan()
        entry = self.source_entry(plan, receipts[0]["source_key"])
        self.assertEqual(entry["receipt_count"], 1010)
        self.assertEqual(entry["retention_target_receipt_count"], 1008)
        self.assertEqual(len(entry["candidate_receipt_ids"]), 2)
        self.assertEqual(entry["retained_receipt_count"], 1008)
        self.assertIs(entry["retention_target_satisfied"], True)
        self.assertEqual(entry["protected_overflow_count"], 0)
        oldest = sorted(
            receipts[:2], key=lambda receipt: receipt["observation_binding"]["fetched_at"]
        )
        self.assertEqual(
            set(entry["candidate_receipt_ids"]),
            {receipt["receipt_id"] for receipt in oldest},
        )
        self.assertEqual(plan["totals"]["receipt_candidate_count"], 2)

    def test_retention_target_is_a_target_not_a_strict_maximum(self):
        """Protections and tie safety win over the target, and it is reported."""

        base = self._series(1)[0]
        for index in range(5):
            self.synthesize(base, run_id=f"frozen-{index}", fetched_at=FIRST_AT)
        plan = self.plan(retention_target=2)
        entry = self.source_entry(plan, base["source_key"])

        self.assertEqual(entry["receipt_count"], 6)
        self.assertEqual(entry["retention_target_receipt_count"], 2)
        self.assertEqual(entry["retained_receipt_count"], 6)
        self.assertEqual(entry["candidate_receipt_count"], 0)
        self.assertEqual(entry["candidate_receipt_ids"], [])
        self.assertEqual(entry["protected_overflow_count"], 4)
        self.assertIs(entry["retention_target_satisfied"], False)
        self.assertEqual(plan["totals"]["protected_overflow_count"], 4)
        self.assertEqual(plan["totals"]["retention_target_unsatisfied_source_count"], 1)
        self.assertIs(plan["bounds"]["retention_target_is_strict_maximum"], False)

        # The reported arithmetic must hold for every source in every plan.
        for source in plan["sources"]:
            self.assertEqual(
                source["retained_receipt_count"] + source["candidate_receipt_count"],
                source["receipt_count"],
            )
            self.assertEqual(
                source["protected_overflow_count"],
                max(
                    0,
                    source["retained_receipt_count"]
                    - source["retention_target_receipt_count"],
                ),
            )
            self.assertEqual(
                source["retention_target_satisfied"],
                source["retained_receipt_count"]
                <= source["retention_target_receipt_count"],
            )

    def test_no_protected_receipt_is_ever_a_candidate(self):
        store = self.new_store()
        hold = self.put(
            store, build_result(incomplete=True, fetched_at=FIRST_AT), "hold-old"
        )
        self.synthesize(hold, run_id="hold-new", fetched_at=moment_text(5))
        complete = self.put(store, build_result(fetched_at=moment_text(10)), "complete-a")
        self.synthesize(complete, run_id="complete-b", fetched_at=moment_text(20))
        self.synthesize(complete, run_id="complete-c", fetched_at=moment_text(20))

        for target in (1, 2, 3, 4, 5):
            with self.subTest(target=target):
                plan = self.plan(retention_target=target)
                entry = self.source_entry(plan, hold["source_key"])
                protected = set(entry["protected"]["latest_set_receipt_ids"])
                if entry["protected"]["latest_hold_receipt_id"] is not None:
                    protected.add(entry["protected"]["latest_hold_receipt_id"])
                self.assertEqual(
                    protected & set(entry["candidate_receipt_ids"]), set()
                )
                self.assertGreaterEqual(
                    entry["retained_receipt_count"], len(protected)
                )

    def test_plan_never_deletes_anything(self):
        self._series(12)
        before = tree_state(self.root)
        self.plan(retention_target=2)
        self.plan()
        self.assertEqual(tree_state(self.root), before)

    def test_latest_set_tie_is_protected_and_indivisible(self):
        base = self._series(1)[0]
        tie_at = "2026-08-09T13:00:00.000Z"
        first = self.synthesize(base, run_id="tie-a", fetched_at=tie_at)
        second = self.synthesize(base, run_id="tie-b", fetched_at=tie_at)
        plan = self.plan(retention_target=1)
        entry = self.source_entry(plan, base["source_key"])
        self.assertEqual(
            entry["protected"]["latest_set_receipt_ids"],
            sorted([first["receipt_id"], second["receipt_id"]]),
        )
        self.assertNotIn(first["receipt_id"], entry["candidate_receipt_ids"])
        self.assertNotIn(second["receipt_id"], entry["candidate_receipt_ids"])
        self.assertEqual(entry["candidate_receipt_ids"], [base["receipt_id"]])
        self.assertEqual(entry["advisory"]["tie_group_count"], 1)

    def test_frozen_clock_retains_everything(self):
        base = self._series(1)[0]
        for index in range(5):
            self.synthesize(base, run_id=f"frozen-{index}", fetched_at=FIRST_AT)
        plan = self.plan(retention_target=2)
        entry = self.source_entry(plan, base["source_key"])
        self.assertEqual(entry["receipt_count"], 6)
        self.assertEqual(entry["advisory"]["distinct_fetched_at_count"], 1)
        self.assertEqual(entry["candidate_receipt_ids"], [])
        self.assertEqual(entry["retained_receipt_count"], 6)

    def test_rewound_clock_orders_by_fetched_at_not_run_order(self):
        base = self._series(1)[0]
        rewound = [
            self.synthesize(
                base, run_id=f"rewind-{index}", fetched_at=f"2026-08-09T0{index}:00:00.000Z"
            )
            for index in range(1, 4)
        ]
        plan = self.plan(retention_target=1)
        entry = self.source_entry(plan, base["source_key"])
        self.assertEqual(
            entry["protected"]["latest_set_receipt_ids"], [base["receipt_id"]]
        )
        self.assertEqual(
            set(entry["candidate_receipt_ids"]),
            {receipt["receipt_id"] for receipt in rewound},
        )
        self.assertEqual(
            entry["advisory"]["oldest_fetched_at"], "2026-08-09T01:00:00.000Z"
        )

    def test_future_fetched_at_creates_no_age_based_deletion(self):
        base = self._series(4)[0]
        outlier = self.synthesize(
            base, run_id="future", fetched_at="2099-01-01T00:00:00.000Z"
        )
        plan = self.plan()
        entry = self.source_entry(plan, base["source_key"])
        self.assertEqual(entry["receipt_count"], 5)
        self.assertEqual(entry["candidate_receipt_ids"], [])
        self.assertEqual(entry["retained_receipt_count"], 5)
        self.assertEqual(
            entry["protected"]["latest_set_receipt_ids"], [outlier["receipt_id"]]
        )
        self.assertEqual(entry["advisory"]["receipts_beyond_age_threshold"], 4)
        self.assertEqual(entry["advisory"]["age_days_threshold"], gc.ADVISORY_AGE_DAYS)
        self.assertIs(plan["advisory_only"]["age_is_deletion_criterion"], False)

    def test_age_alone_never_produces_a_candidate(self):
        base = self._series(1)[0]
        old = self.synthesize(base, run_id="ancient", fetched_at="2020-01-01T00:00:00.000Z")
        plan = self.plan()
        entry = self.source_entry(plan, base["source_key"])
        self.assertEqual(entry["advisory"]["receipts_beyond_age_threshold"], 1)
        self.assertEqual(entry["candidate_receipt_ids"], [])
        self.assertNotIn(old["receipt_id"], entry["candidate_receipt_ids"])


class ProtectionTests(PlannerTestCase):
    def _hold_store(self):
        store = self.new_store()
        hold = self.put(
            store, build_result(incomplete=True, fetched_at=FIRST_AT), "hold-old"
        )
        self.assertEqual(hold["status"]["decision_status"], "HOLD")
        return store, hold

    def test_latest_hold_is_protected_beyond_the_window(self):
        store, hold = self._hold_store()
        newer_hold = self.synthesize(
            hold, run_id="hold-new", fetched_at="2026-08-09T12:05:00.000Z"
        )
        complete = self.put(
            store,
            build_result(fetched_at="2026-08-09T12:10:00.000Z"),
            "complete-a",
        )
        self.synthesize(complete, run_id="complete-b", fetched_at="2026-08-09T12:20:00.000Z")

        plan = self.plan(retention_target=2)
        entry = self.source_entry(plan, hold["source_key"])
        self.assertEqual(entry["receipt_count"], 4)
        self.assertEqual(
            entry["protected"]["latest_hold_receipt_id"], newer_hold["receipt_id"]
        )
        self.assertNotIn(newer_hold["receipt_id"], entry["candidate_receipt_ids"])
        self.assertIn(
            newer_hold["receipt_id"],
            entry["protected"]["protected_beyond_window_receipt_ids"],
        )

    def test_old_hold_history_is_not_automatically_protected(self):
        store, hold = self._hold_store()
        newer_hold = self.synthesize(
            hold, run_id="hold-new", fetched_at="2026-08-09T12:05:00.000Z"
        )
        complete = self.put(
            store, build_result(fetched_at="2026-08-09T12:10:00.000Z"), "complete-a"
        )
        self.synthesize(complete, run_id="complete-b", fetched_at="2026-08-09T12:20:00.000Z")

        plan = self.plan(retention_target=2)
        entry = self.source_entry(plan, hold["source_key"])
        self.assertEqual(entry["candidate_receipt_ids"], [hold["receipt_id"]])
        self.assertNotEqual(hold["receipt_id"], newer_hold["receipt_id"])

    def test_pin_and_accepted_roots_are_both_active(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        plan = self.plan()
        entry = plan["sources"][0]
        self.assertEqual(entry["protected"]["pin_protected_receipt_ids"], [])
        self.assertEqual(entry["protected"]["accepted_protected_receipt_ids"], [])
        self.assertEqual(gc.ROOT_KINDS, ("receipt", "pin", "accepted"))
        self.assertEqual(
            gc.ACTIVE_ROOT_KINDS, frozenset({"receipt", "pin", "accepted"})
        )
        self.assertEqual(
            plan["contract"]["active_root_kinds"],
            ["accepted", "pin", "receipt"],
        )
        self.assertEqual(plan["contract"]["reserved_root_kinds"], [])
        self.assertEqual(plan["contract"]["pin_schema_version"], 1)
        self.assertEqual(plan["totals"]["accepted_root_count"], 0)
        self.assertEqual(plan["totals"]["accepted_protected_receipt_count"], 0)
        self.assertEqual(plan["totals"]["accepted_view_object_count"], 0)


class ReservedNamespaceTests(PlannerTestCase):
    def test_empty_root_namespaces_are_accepted_and_reported(self):
        self.new_store()
        for name in ("gc", "pins", "refs"):
            (self.root / "v1" / name).mkdir(mode=0o700)
        plan = self.plan()
        # Nothing is reserved-and-empty any more; refs holds accepted roots.
        self.assertEqual(plan["contract"]["reserved_namespaces_present"], [])
        self.assertEqual(plan["totals"]["pin_count"], 0)
        self.assertEqual(plan["totals"]["accepted_root_count"], 0)
        self.assertIs(plan["contract"]["gc_state_present"], False)

    def test_populated_reserved_namespace_fails_closed(self):
        for name in ("refs",):
            with self.subTest(namespace=name):
                with tempfile.TemporaryDirectory(prefix="bb-gc-reserved.") as parent:
                    root = Path(parent) / "store"
                    FilesystemObservationStore(root)
                    directory = root / "v1" / name
                    directory.mkdir(mode=0o700)
                    write_exact(directory / "occupied.json", b"{}")
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_gc_state_is_read_validated_and_never_written_by_the_planner(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        state = self.root / "v1" / "gc"
        state.mkdir(mode=0o700)
        document = {
            "orphan_state_schema_version": 1,
            "unreferenced_object_keys": [
                f"provider_normalization_result_v1/{'a' * 64}"
            ],
        }
        path = state / "orphan_seen_v1.json"
        write_exact(path, _canonical_bytes(document))
        before = tree_state(self.root)
        plan = self.plan()
        self.assertIs(plan["contract"]["gc_state_present"], True)
        self.assertEqual(plan["contract"]["orphan_state_schema_version"], 1)
        self.assertEqual(tree_state(self.root), before)

    def test_malformed_or_unknown_gc_state_fails_closed(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        state = self.root / "v1" / "gc"
        state.mkdir(mode=0o700)
        path = state / "orphan_seen_v1.json"
        good = {
            "orphan_state_schema_version": 1,
            "unreferenced_object_keys": [
                f"normalized_source_snapshot_v1/{'b' * 64}",
                f"provider_normalization_result_v1/{'a' * 64}",
            ],
        }
        cases = {
            "not-json": b"not-json",
            "missing-field": _canonical_bytes({"orphan_state_schema_version": 1}),
            "bad-version": _canonical_bytes(
                {**good, "orphan_state_schema_version": 2}
            ),
            "unsorted": _canonical_bytes(
                {
                    **good,
                    "unreferenced_object_keys": list(
                        reversed(good["unreferenced_object_keys"])
                    ),
                }
            ),
            "unknown-kind": _canonical_bytes(
                {**good, "unreferenced_object_keys": [f"other_kind/{'a' * 64}"]}
            ),
            "non-canonical": _canonical_bytes(good).replace(b'{"', b'{ "', 1),
        }
        for label, payload in cases.items():
            with self.subTest(case=label):
                write_exact(path, payload)
                with self.assertRaises(gc.ObservationGCError):
                    self.plan()
        write_exact(path, _canonical_bytes(good))
        self.assertIsNotNone(self.plan())

        for name in ("notes.txt", "orphan_seen_v2.json"):
            with self.subTest(entry=name):
                intruder = state / name
                write_exact(intruder, b"{}")
                with self.assertRaises(gc.ObservationGCError):
                    self.plan()
                intruder.unlink()
        path.chmod(0o640)
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_unknown_namespace_entry_fails_closed(self):
        for maker in ("directory", "file"):
            with self.subTest(entry=maker):
                with tempfile.TemporaryDirectory(prefix="bb-gc-unknown.") as parent:
                    root = Path(parent) / "store"
                    FilesystemObservationStore(root)
                    if maker == "directory":
                        (root / "v1" / "accepted").mkdir(mode=0o700)
                    else:
                        write_exact(root / "v1" / "index.json", b"{}")
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_missing_required_namespace_fails_closed(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        (self.root / "v1" / "locks").rename(self.root / "v1" / "gc")
        with self.assertRaises(gc.ObservationGCError):
            self.plan()


class CorruptionTests(PlannerTestCase):
    def _one_receipt(self):
        store = self.new_store()
        return store, self.put(store, build_result(), "run-a")

    def test_malformed_receipt_fails_closed(self):
        cases = {
            "not-json": b"not-json",
            "truncated": b"{",
            "empty": b"",
        }
        for label, payload in cases.items():
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory(prefix="bb-gc-malformed.") as parent:
                    root = Path(parent) / "store"
                    store = FilesystemObservationStore(root)
                    receipt = store.put_observation(
                        artifact_for(build_result()),
                        run_id="run-a",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                    write_exact(receipt_path(root, receipt), payload)
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_missing_receipt_field_fails_closed(self):
        _store_object, receipt = self._one_receipt()
        broken = copy.deepcopy(receipt)
        del broken["run_id"]
        self.rewrite(receipt, _canonical_bytes(broken))
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_non_canonical_receipt_encoding_fails_closed(self):
        _store_object, receipt = self._one_receipt()
        payload = _canonical_bytes(receipt).replace(b'{"', b'{ "', 1)
        self.rewrite(receipt, payload)
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_receipt_under_a_foreign_source_fails_closed(self):
        _store_object, receipt = self._one_receipt()
        foreign = self.root / "v1" / "sources" / _source_key(CATALOG_SOURCE) / "receipts"
        foreign.mkdir(parents=True, mode=0o700)
        for parent in (foreign, foreign.parent):
            parent.chmod(0o700)
        write_exact(
            foreign / f"{receipt['receipt_id']}.json", _canonical_bytes(receipt)
        )
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_receipt_id_not_matching_its_filename_fails_closed(self):
        _store_object, receipt = self._one_receipt()
        directory = receipt_path(self.root, receipt).parent
        write_exact(directory / f"{'a' * 64}.json", _canonical_bytes(receipt))
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_bad_binding_digest_fails_closed(self):
        _store_object, receipt = self._one_receipt()
        tampered = copy.deepcopy(receipt)
        tampered["observation_binding"]["fetched_at"] = "2026-08-09T13:00:00.000Z"
        self.rewrite(receipt, _canonical_bytes(tampered))
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_missing_fetched_at_fails_closed(self):
        _store_object, receipt = self._one_receipt()
        tampered = copy.deepcopy(receipt)
        del tampered["observation_binding"]["fetched_at"]
        tampered["artifact_ref"]["binding_payload_sha256"] = toolkit_payload_digest(
            tampered["observation_binding"]
        )
        self.rewrite(receipt, _canonical_bytes(tampered))
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_unknown_receipt_and_object_filenames_fail_closed(self):
        for target in ("receipt", "object"):
            with self.subTest(target=target):
                with tempfile.TemporaryDirectory(prefix="bb-gc-names.") as parent:
                    root = Path(parent) / "store"
                    store = FilesystemObservationStore(root)
                    document = build_result()
                    receipt = store.put_observation(
                        artifact_for(document),
                        run_id="run-a",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                    if target == "receipt":
                        directory = receipt_path(root, receipt).parent
                    else:
                        directory = object_path(root, artifact_for(document)).parent
                    write_exact(directory / "notes.txt", b"{}")
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_object_shard_names_and_placement_fail_closed(self):
        for shard in ("zz", "ff"):
            with self.subTest(shard=shard):
                with tempfile.TemporaryDirectory(prefix="bb-gc-shard.") as parent:
                    root = Path(parent) / "store"
                    store = FilesystemObservationStore(root)
                    document = build_result()
                    store.put_observation(
                        artifact_for(document),
                        run_id="run-a",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                    path = object_path(root, artifact_for(document))
                    self.assertNotEqual(path.name[:2], shard)
                    foreign = path.parent.parent / shard
                    foreign.mkdir(mode=0o700)
                    write_exact(foreign / path.name, b"{}")
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_scan_budget_bound_fails_closed(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        with self.assertRaises(gc.ObservationGCError):
            self.plan(max_scan_entries=3)
        self.assertIsNotNone(self.plan(max_scan_entries=1000))


class PathSecurityTests(PlannerTestCase):
    def test_symlinked_receipt_object_and_lock_fail_closed(self):
        for target in ("receipt", "object", "lock"):
            with self.subTest(target=target):
                with tempfile.TemporaryDirectory(prefix="bb-gc-symlink.") as parent:
                    root = Path(parent) / "store"
                    store = FilesystemObservationStore(root)
                    document = build_result()
                    receipt = store.put_observation(
                        artifact_for(document),
                        run_id="run-a",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                    if target == "receipt":
                        path = receipt_path(root, receipt)
                    elif target == "object":
                        path = object_path(root, artifact_for(document))
                    else:
                        path = (
                            root
                            / "v1"
                            / "locks"
                            / f"{receipt['source_key']}.lock"
                        )
                    path.unlink()
                    path.symlink_to("/dev/null")
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_fifo_object_fails_closed(self):
        store = self.new_store()
        document = build_result()
        self.put(store, document, "run-a")
        path = object_path(self.root, artifact_for(document))
        path.unlink()
        os.mkfifo(path, 0o600)
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_wrong_file_and_directory_modes_fail_closed(self):
        cases = ("receipt", "object", "receipts-directory", "root")
        for case in cases:
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory(prefix="bb-gc-mode.") as parent:
                    root = Path(parent) / "store"
                    store = FilesystemObservationStore(root)
                    document = build_result()
                    receipt = store.put_observation(
                        artifact_for(document),
                        run_id="run-a",
                        toolkit_head=TOOLKIT_HEAD,
                        raw_byte_count=len(RAW_TEXT),
                    )
                    if case == "receipt":
                        receipt_path(root, receipt).chmod(0o640)
                    elif case == "object":
                        object_path(root, artifact_for(document)).chmod(0o640)
                    elif case == "receipts-directory":
                        receipt_path(root, receipt).parent.chmod(0o750)
                    else:
                        root.chmod(0o750)
                    with self.assertRaises(gc.ObservationGCError):
                        gc.plan_store(root, toolkit=self.toolkit)

    def test_symlinked_and_missing_store_root_fail_closed_without_creation(self):
        parent = Path(self.temporary.name)
        real = parent / "real"
        real.mkdir(mode=0o700)
        link = parent / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(gc.ObservationGCError):
            gc.plan_store(link, toolkit=self.toolkit)
        missing = parent / "absent-store"
        with self.assertRaises(gc.ObservationGCError):
            gc.plan_store(missing, toolkit=self.toolkit)
        self.assertFalse(missing.exists())

    def test_root_inside_repositories_is_refused_without_creation(self):
        candidates = (
            Path("relative-store"),
            ROOT / ".forbidden-gc-store",
            TOOLKIT_ROOT / ".forbidden-gc-store",
        )
        for candidate in candidates:
            with self.subTest(candidate=str(candidate)):
                if candidate.is_absolute():
                    self.assertFalse(candidate.exists())
                with self.assertRaises(gc.ObservationGCError):
                    gc.plan_store(candidate, toolkit=self.toolkit)
                if candidate.is_absolute():
                    self.assertFalse(candidate.exists())

    def test_planner_creates_nothing_on_a_bare_directory(self):
        bare = Path(self.temporary.name) / "bare"
        bare.mkdir(mode=0o700)
        with self.assertRaises(gc.ObservationGCError):
            gc.plan_store(bare, toolkit=self.toolkit)
        self.assertEqual(list(bare.iterdir()), [])


class PayloadIsolationTests(PlannerTestCase):
    def test_object_payload_is_never_parsed(self):
        store = self.new_store()
        document = build_result()
        self.put(store, document, "run-a")
        path = object_path(self.root, artifact_for(document))
        write_exact(path, b"\x00 not json at all \xff" * 8)
        plan = self.plan()
        self.assertEqual(plan["totals"]["object_count"], 1)
        self.assertEqual(plan["totals"]["object_byte_total"], path.stat().st_size)

    def test_large_object_is_scanned_without_being_read(self):
        store = self.new_store()
        document = build_result()
        self.put(store, document, "run-a")
        shard = object_path(self.root, artifact_for(document)).parent.parent / "ab"
        shard.mkdir(mode=0o700)
        big = shard / f"ab{'0' * 62}.json"
        payload = b"x" * (1024 * 1024)
        fd = os.open(big, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
            for _ in range(64):
                os.write(fd, payload)
        finally:
            os.close(fd)
        self.assertEqual(big.stat().st_size, 64 * 1024 * 1024)

        context = multiprocessing.get_context("fork")
        queue = context.Queue()
        baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        process = context.Process(target=child_plan_rss, args=(str(self.root), queue))
        process.start()
        process.join(120)
        self.assertEqual(process.exitcode, 0)
        result = queue.get(timeout=10)
        self.assertEqual(result[0], "ok", result)
        growth_kib = result[1] - baseline
        self.assertEqual(result[2], 2)
        self.assertLess(growth_kib, 32 * 1024, f"planner RSS grew {growth_kib} KiB")


class IsolationTests(PlannerTestCase):
    def test_planner_performs_no_network_access(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        with mock.patch.object(
            socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")
        ), mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("network forbidden")
        ):
            plan = gc.plan_store(self.root)
        self.assertEqual(plan["totals"]["receipt_count"], 1)
        for forbidden in ("urllib", "requests", "socket", "http"):
            self.assertNotIn(forbidden, GC_SOURCE_TEXT)

    def test_protected_paths_are_not_modified(self):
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
            result = {}
            for path in protected:
                if path.is_file():
                    result[str(path.relative_to(ROOT))] = hashlib.sha256(
                        path.read_bytes()
                    ).hexdigest()
            return result

        before = digests()
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        self.plan()
        self.assertEqual(digests(), before)

    def test_cli_plan_mode_is_bounded_and_read_only(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        before = tree_state(self.root)
        self.assertEqual(
            gc.main(["plan", "--store-root", str(self.root)]), 0
        )
        self.assertEqual(tree_state(self.root), before)
        self.assertEqual(gc.main(["plan", "--store-root", "relative"]), 3)
        self.assertEqual(gc.main(["commit", "--store-root", str(self.root)]), 3)


class CapacityObservationTests(PlannerTestCase):
    """Offline size observation for the six reviewed sources (Q4 evidence)."""

    def test_reviewed_source_size_distribution_and_repeat_run_churn(self):
        import provider_shadow as shadow
        from test_provider_shadow_store_integration import FixtureTransport

        parent = Path(self.temporary.name)
        store_root = parent / "capacity-store"
        guards = [
            mock.patch.object(
                socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")
            ),
            mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("network forbidden"),
            ),
            mock.patch.object(
                shadow, "verify_curl_capability", return_value=(8, 4, 0)
            ),
        ]
        for guard in guards:
            guard.start()
        try:
            for index, moment in enumerate(
                ("2026-08-09T12:00:00.000Z", "2026-08-09T12:10:00.000Z")
            ):
                with mock.patch.object(shadow, "_utc_now", return_value=moment):
                    shadow.run_shadow(
                        evidence_root=parent / "capacity-evidence",
                        run_id=f"capacity-{index}",
                        process_runner=FixtureTransport(),
                        temp_parent=parent,
                        observation_store_root=store_root,
                    )
        finally:
            for guard in reversed(guards):
                guard.stop()

        plan = gc.plan_store(store_root, toolkit=self.toolkit)
        self.assertEqual(plan["totals"]["receipt_count"], 10)
        # Two runs over identical upstream bodies produced no new object.
        self.assertEqual(plan["totals"]["object_count"], 5)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 0)

        sizes = {}
        receipt_sizes = []
        for path in sorted((store_root / "v1" / "sources").glob("*/receipts/*.json")):
            receipt = self.toolkit.loads(path.read_text(encoding="utf-8"))
            receipt_sizes.append(path.stat().st_size)
            reference = receipt["artifact_ref"]
            object_file = (
                store_root
                / "v1"
                / "objects"
                / reference["object_kind"]
                / "sha256"
                / reference["semantic_sha256"][:2]
                / f"{reference['semantic_sha256']}.json"
            )
            sizes[receipt["source"]["partition"]] = (
                reference["object_kind"],
                object_file.stat().st_size,
            )
        self.assertEqual(len(sizes), 5)

        ordered = sorted(size for _kind, size in sizes.values())
        report = {
            "object_bytes_by_partition": {
                partition: size for partition, (_kind, size) in sorted(sizes.items())
            },
            "object_bytes_min": ordered[0],
            "object_bytes_median_lower": ordered[(len(ordered) - 1) // 2],
            "object_bytes_max": ordered[-1],
            "object_bytes_total": sum(ordered),
            "receipt_bytes_max_observed": max(receipt_sizes),
            "projected_receipt_bytes_observed_1008x6": max(receipt_sizes) * 1008 * 6,
            "projected_receipt_bytes_hard_bound_1008x6": 32 * 1024 * 1008 * 6,
            "objects_after_two_identical_runs": plan["totals"]["object_count"],
            "new_objects_from_repeat_run": 0,
            "churn_rate_over_time": "UNKNOWN",
        }
        print("\nOFFLINE_CAPACITY_OBSERVATION " + repr(report))
        self.assertEqual(plan["objects"]["size_min"], ordered[0])
        self.assertEqual(plan["objects"]["size_max"], ordered[-1])
        self.assertEqual(plan["totals"]["object_byte_total"], sum(ordered))


class PinIntegrationTests(PlannerTestCase):
    def pin_path(self, pin_id):
        return self.root / "v1" / "pins" / f"{pin_id}.json"

    def make_pin(self, receipt, *, owner="ops", reason="keep for triage"):
        return pin.create_pin(
            self.root,
            source_key=receipt["source_key"],
            receipt_id=receipt["receipt_id"],
            owner=owner,
            reason=reason,
        )

    def two_receipts(self):
        store = self.new_store()
        older = self.put(store, build_result(fetched_at=FIRST_AT), "run-old")
        newer = self.put(
            store,
            build_result(value="b.acme.example", fetched_at=moment_text(10)),
            "run-new",
        )
        return older, newer

    def test_pin_protects_old_receipt_and_keeps_its_object_referenced(self):
        older, _newer = self.two_receipts()
        baseline = self.plan(retention_target=1)
        entry = self.source_entry(baseline, older["source_key"])
        self.assertEqual(entry["candidate_receipt_ids"], [older["receipt_id"]])

        document = self.make_pin(older)
        plan = self.plan(retention_target=1)
        entry = self.source_entry(plan, older["source_key"])
        self.assertEqual(entry["candidate_receipt_ids"], [])
        self.assertEqual(
            entry["protected"]["pin_protected_receipt_ids"], [older["receipt_id"]]
        )
        self.assertIn(
            older["receipt_id"],
            entry["protected"]["protected_beyond_window_receipt_ids"],
        )
        self.assertEqual(entry["retained_receipt_count"], 2)
        self.assertEqual(entry["protected_overflow_count"], 1)
        self.assertIs(entry["retention_target_satisfied"], False)
        self.assertEqual(plan["totals"]["pin_count"], 1)
        self.assertEqual(plan["totals"]["pin_protected_receipt_count"], 1)
        self.assertIs(plan["totals"]["pin_count_exceeds_bound"], False)
        # The pinned receipt keeps its own object marked.
        self.assertEqual(plan["totals"]["object_count"], 2)
        self.assertEqual(plan["totals"]["referenced_object_count"], 2)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 0)
        self.assertTrue(self.pin_path(document["pin_id"]).is_file())

    def test_two_independent_pins_on_one_receipt(self):
        older, _newer = self.two_receipts()
        first = self.make_pin(older, owner="ops")
        second = self.make_pin(older, owner="triage")
        self.assertNotEqual(first["pin_id"], second["pin_id"])
        plan = self.plan(retention_target=1)
        entry = self.source_entry(plan, older["source_key"])
        self.assertEqual(plan["totals"]["pin_count"], 2)
        self.assertEqual(
            entry["protected"]["pin_protected_receipt_ids"], [older["receipt_id"]]
        )
        self.assertEqual(plan["totals"]["pin_protected_receipt_count"], 1)

    def test_malformed_pin_fails_the_plan_closed(self):
        older, _newer = self.two_receipts()
        document = self.make_pin(older)
        path = self.pin_path(document["pin_id"])
        good = _canonical_bytes(document)

        broken = copy.deepcopy(document)
        del broken["reason"]
        tampered = copy.deepcopy(document)
        tampered["reason"] = "tampered without a new identity"
        cases = {
            "not-json": b"not-json",
            "missing-field": _canonical_bytes(broken),
            "identity-mismatch": _canonical_bytes(tampered),
            "non-canonical": good.replace(b'{"', b'{ "', 1),
        }
        for label, payload in cases.items():
            with self.subTest(case=label):
                write_exact(path, payload)
                with self.assertRaises(gc.ObservationGCError):
                    self.plan()
        write_exact(path, good)
        self.assertIsNotNone(self.plan())

    def test_pin_filename_and_target_failures_abort(self):
        older, _newer = self.two_receipts()
        document = self.make_pin(older)
        path = self.pin_path(document["pin_id"])

        with self.subTest(case="filename-mismatch"):
            foreign = path.parent / f"{'a' * 64}.json"
            write_exact(foreign, _canonical_bytes(document))
            with self.assertRaises(gc.ObservationGCError):
                self.plan()
            foreign.unlink()

        with self.subTest(case="unknown-filename"):
            unknown = path.parent / "notes.txt"
            write_exact(unknown, b"{}")
            with self.assertRaises(gc.ObservationGCError):
                self.plan()
            unknown.unlink()

        with self.subTest(case="missing-receipt"):
            receipt_path(self.root, older).unlink()
            with self.assertRaises(gc.ObservationGCError):
                self.plan()

    def test_pin_symlink_and_wrong_mode_abort(self):
        older, _newer = self.two_receipts()
        document = self.make_pin(older)
        path = self.pin_path(document["pin_id"])
        payload = path.read_bytes()

        with self.subTest(case="mode"):
            path.chmod(0o640)
            with self.assertRaises(gc.ObservationGCError):
                self.plan()
            path.chmod(0o600)

        with self.subTest(case="symlink"):
            path.unlink()
            path.symlink_to("/dev/null")
            with self.assertRaises(gc.ObservationGCError):
                self.plan()
            path.unlink()
            write_exact(path, payload)

        with self.subTest(case="directory-mode"):
            path.parent.chmod(0o750)
            with self.assertRaises(gc.ObservationGCError):
                self.plan()
            path.parent.chmod(0o700)

    def test_pin_count_above_the_bound_is_reported_not_fatal(self):
        older, _newer = self.two_receipts()
        pins = self.root / "v1" / "pins"
        pins.mkdir(mode=0o700)
        for index in range(pin.MAX_PINS + 1):
            document = pin.build_pin(
                source_key=older["source_key"],
                receipt_id=older["receipt_id"],
                owner="ops",
                reason=f"bulk-{index}",
            )
            write_exact(
                pins / f"{document['pin_id']}.json", _canonical_bytes(document)
            )
        plan = self.plan(retention_target=1)
        self.assertEqual(plan["totals"]["pin_count"], pin.MAX_PINS + 1)
        self.assertIs(plan["totals"]["pin_count_exceeds_bound"], True)
        self.assertEqual(plan["bounds"]["max_pins"], pin.MAX_PINS)
        entry = self.source_entry(plan, older["source_key"])
        self.assertEqual(entry["candidate_receipt_ids"], [])

    def test_stale_temporary_entries_are_reported_and_left_alone(self):
        older, _newer = self.two_receipts()
        self.make_pin(older)
        suffix = f"-{os.getpid()}-{'0' * 32}"
        stale = [
            receipt_path(self.root, older).parent / f".receipt.tmp{suffix}",
            object_path(self.root, artifact_for(build_result())).parent
            / f".object.tmp{suffix}",
            self.root / "v1" / "pins" / f".pin.tmp{suffix}",
        ]
        for path in stale:
            write_exact(path, b"partial")
        before = tree_state(self.root)

        plan = self.plan()
        self.assertEqual(plan["totals"]["stale_temporary_entry_count"], 3)
        self.assertEqual(tree_state(self.root), before)
        for path in stale:
            self.assertTrue(path.is_file())

        with self.subTest(case="near-miss-name-still-aborts"):
            impostor = self.root / "v1" / "pins" / ".pin.tmp-notapid-0000"
            write_exact(impostor, b"{}")
            with self.assertRaises(gc.ObservationGCError):
                self.plan()


class GCLockTests(PlannerTestCase):
    def context(self):
        return multiprocessing.get_context("fork")

    def test_lock_namespace_accepts_only_the_three_known_lock_names(self):
        store = self.new_store()
        receipt = self.put(store, build_result(), "run-a")
        locks = self.root / "v1" / "locks"
        self.assertEqual(
            sorted(path.name for path in locks.iterdir()),
            sorted(
                [GC_LOCK_NAME, CAPACITY_LOCK_NAME, f"{receipt['source_key']}.lock"]
            ),
        )
        self.assertIsNotNone(self.plan())
        for name in (
            "other.lock",
            "gc.LOCK",
            "capacity.LOCK",
            "capacity.lock.bak",
            "deadbeef.lock",
            "gc.lock.bak",
        ):
            with self.subTest(name=name):
                intruder = locks / name
                write_exact(intruder, b"")
                with self.assertRaises(gc.ObservationGCError):
                    self.plan()
                intruder.unlink()
        self.assertIsNotNone(self.plan())

    def test_missing_gc_lock_fails_closed(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        (self.root / "v1" / "locks" / GC_LOCK_NAME).unlink()
        with self.assertRaises(gc.ObservationGCError):
            self.plan()

    def test_put_between_object_and_receipt_makes_the_planner_busy(self):
        store = self.new_store()
        self.put(store, build_result(fetched_at=FIRST_AT), "run-first")
        context = self.context()
        queue = context.Queue()
        entered = context.Barrier(2)
        released = context.Barrier(2)
        document = build_result(value="b.acme.example")
        process = context.Process(
            target=child_put_gated,
            args=(str(self.root), document, "run-gated", entered, released, queue),
        )
        process.start()
        try:
            entered.wait(timeout=60)
            with self.assertRaises(gc.ObservationGCBusyError):
                self.plan()
            self.assertEqual(
                gc.main(["plan", "--store-root", str(self.root)]), 4
            )
        finally:
            released.wait(timeout=60)
            process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")

        plan = self.plan()
        self.assertEqual(plan["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE)
        self.assertEqual(plan["totals"]["receipt_count"], 2)
        self.assertEqual(plan["totals"]["object_count"], 2)
        self.assertEqual(plan["totals"]["referenced_object_count"], 2)
        self.assertEqual(plan["totals"]["unreferenced_object_count"], 0)

    def test_pin_publication_makes_the_planner_busy(self):
        store = self.new_store()
        receipt = self.put(store, build_result(), "run-a")
        context = self.context()
        queue = context.Queue()
        entered = context.Barrier(2)
        released = context.Barrier(2)
        process = context.Process(
            target=child_pin_gated,
            args=(
                str(self.root),
                receipt["source_key"],
                receipt["receipt_id"],
                entered,
                released,
                queue,
            ),
        )
        process.start()
        try:
            entered.wait(timeout=60)
            with self.assertRaises(gc.ObservationGCBusyError):
                self.plan()
        finally:
            released.wait(timeout=60)
            process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")
        self.assertEqual(self.plan()["totals"]["pin_count"], 1)

    def test_exclusive_lock_blocks_a_put_until_it_is_released(self):
        self.new_store()
        context = self.context()
        queue = context.Queue()
        document = build_result()
        process = context.Process(
            target=child_put, args=(str(self.root), document, "run-blocked", queue)
        )
        with hold_gc_lock(self.root, fcntl.LOCK_EX):
            process.start()
            process.join(2)
            self.assertTrue(process.is_alive(), "a put must wait for the GC lock")
        process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")
        self.assertEqual(self.plan()["totals"]["receipt_count"], 1)

    def test_exclusive_lock_blocks_pin_creation_until_it_is_released(self):
        store = self.new_store()
        receipt = self.put(store, build_result(), "run-a")
        context = self.context()
        queue = context.Queue()
        process = context.Process(
            target=child_pin,
            args=(
                str(self.root),
                receipt["source_key"],
                receipt["receipt_id"],
                queue,
            ),
        )
        with hold_gc_lock(self.root, fcntl.LOCK_EX):
            process.start()
            process.join(2)
            self.assertTrue(process.is_alive(), "a pin must wait for the GC lock")
        process.join(60)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(queue.get(timeout=10)[0], "ok")
        self.assertEqual(self.plan()["totals"]["pin_count"], 1)

    def test_locked_plan_still_holds_the_lock_while_yielding(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        with gc.locked_plan(self.root, toolkit=self.toolkit) as (v1_fd, plan):
            self.assertIsInstance(v1_fd, int)
            self.assertEqual(
                plan["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE
            )
            # An acting caller may delete inside this block precisely because
            # no writer and no other collector can get in.
            with self.assertRaises(gc.ObservationGCBusyError):
                self.plan()
            fd = os.open(
                self.root / "v1" / "locks" / GC_LOCK_NAME, os.O_RDWR
            )
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            finally:
                os.close(fd)
        self.assertEqual(
            self.plan()["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE
        )

    def test_second_collector_is_busy_while_the_first_holds_the_lock(self):
        store = self.new_store()
        self.put(store, build_result(), "run-a")
        with hold_gc_lock(self.root, fcntl.LOCK_EX):
            with self.assertRaises(gc.ObservationGCBusyError):
                self.plan()
        self.assertEqual(
            self.plan()["plan_consistency"], gc.PLAN_CONSISTENCY_AUTHORITATIVE
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
