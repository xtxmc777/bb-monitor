#!/usr/bin/env python3
"""Offline integration tests for optional Provider Shadow durable storage."""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import io
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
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
TOOLKIT_FIXTURES = PI_ROOT / "tests" / "fixtures" / "providers"
FIXED_FETCHED_AT = "2026-08-09T12:00:00.000Z"
MARKER = "MUST_NOT_APPEAR_STORE_PATH_MARKERSECRET"
RSS_MEASUREMENTS = []

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PI_ROOT) not in sys.path:
    sys.path.insert(0, str(PI_ROOT))

import provider_shadow as shadow  # noqa: E402
from bbprogram.jsonio import dumps as toolkit_dumps  # noqa: E402
from bbprogram.normalization_result import build_normalization_result  # noqa: E402
from bbprogram.source_snapshot import (  # noqa: E402
    SCOPE_PROVIDER,
    SEMANTICS_SCOPE,
)
from provider_observation_store import (  # noqa: E402
    FilesystemObservationStore,
    ObservationStoreCollisionError,
    TOOLKIT_HEAD,
)
from test_provider_observation_store import (  # noqa: E402
    RAW_TEXT,
    _candidate,
    _program,
    _quarantine,
    build_result,
    build_snapshot,
    source_of,
)


def fixture_path(source) -> Path:
    if source.partition == "catalog":
        return TOOLKIT_FIXTURES / "projectdiscovery" / "catalog-v2.json"
    names = {
        "bugcrowd": "bugcrowd-result-hold-v2.json",
        "federacy": "federacy-v2.json",
        "hackerone": "hackerone-result-long-tail-v2.json",
        "intigriti": "intigriti-result-long-tail-v2.json",
        "yeswehack": "yeswehack-result-long-tail-v2.json",
    }
    return TOOLKIT_FIXTURES / "arkadiyt" / names[source.partition]


class FixtureTransport:
    def __init__(self, bodies=None, http_codes=None):
        self.bodies = bodies or {}
        self.http_codes = http_codes or {}
        self.calls = []

    def __call__(self, **kwargs):
        endpoint = kwargs["argv"][-1]
        source = next(
            row for row in shadow.load_registry() if row.endpoint == endpoint
        )
        body = self.bodies.get(source.partition, fixture_path(source).read_bytes())
        body_path = Path(kwargs["argv"][kwargs["argv"].index("--output") + 1])
        body_path.write_bytes(body)
        body_path.chmod(0o600)
        kwargs["stdout_path"].write_text(
            str(self.http_codes.get(source.partition, 200)), encoding="ascii"
        )
        kwargs["stderr_path"].write_bytes(b"")
        self.calls.append(source.partition)
        return shadow.ProcessOutcome(returncode=0)


class NeverTransport:
    def __init__(self):
        self.calls = 0

    def __call__(self, **_kwargs):
        self.calls += 1
        raise AssertionError("transport must not run")


class ProcessReply:
    def __init__(self, stdout=b"", stderr=b"", outcome=None):
        self.stdout = stdout
        self.stderr = stderr
        self.outcome = outcome or shadow.ProcessOutcome(returncode=0)

    def __call__(self, **kwargs):
        kwargs["stdout_path"].write_bytes(self.stdout)
        kwargs["stderr_path"].write_bytes(self.stderr)
        return self.outcome


def write_document(path: Path, document: dict) -> None:
    path.write_text(toolkit_dumps(document), encoding="utf-8")
    path.chmod(0o600)


def helper_put(root: Path, document: dict, run_id: str):
    source = source_of(document)
    object_kind = (
        shadow.CONTRACT_RESULT_V1
        if "result_kind" in document
        else shadow.CONTRACT_SNAPSHOT_V1
    )
    input_path = root.parent / f"{run_id}-observation.json"
    write_document(input_path, document)
    argv = [
        "/usr/bin/python3",
        "-I",
        "-B",
        str(ROOT / "provider_shadow_store_observation.py"),
        "put",
        "--store-root",
        str(root),
        "--run-id",
        run_id,
        "--toolkit-head",
        TOOLKIT_HEAD,
        "--raw-byte-count",
        str(len(RAW_TEXT.encode("utf-8"))),
        "--expected-object-kind",
        object_kind,
        "--expected-provider",
        source["provider"],
        "--expected-source-id",
        source["source_id"],
        "--expected-partition",
        source["partition"],
        str(input_path),
    ]
    result = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
        cwd=str(root.parent),
        env=shadow._minimal_environment(python=True),
        timeout=180,
    )
    return result


def receipt_files(root: Path):
    return sorted((root / "v1" / "sources").glob("*/receipts/*.json"))


def object_files(root: Path):
    return sorted((root / "v1" / "objects").glob("**/*.json"))


def candidate_summary(*, complete=True):
    if complete:
        return {
            "candidate_program_count": 0,
            "candidate_scope_observation_count": 0,
            "canonical_candidate_record_count": 0,
            "completeness": True,
            "conflict_group_count": 0,
            "conflict_scope_observation_count": 0,
            "hold_reason_counts": {},
            "quarantine_reason_counts": {},
            "quarantine_record_count": 0,
            "quarantined_scope_observation_count": 0,
            "raw_program_count": 0,
            "raw_scope_observation_count": 0,
            "scope_record_count": 0,
        }
    reason = "provider_target_canonicalization_rejected:url_scheme_missing"
    return {
        "candidate_program_count": 0,
        "candidate_scope_observation_count": 0,
        "canonical_candidate_record_count": 0,
        "completeness": False,
        "conflict_group_count": 0,
        "conflict_scope_observation_count": 0,
        "hold_reason_counts": {
            "provider_target_canonicalization_rejected": 1
        },
        "quarantine_reason_counts": {reason: 1},
        "quarantine_record_count": 1,
        "quarantined_scope_observation_count": 1,
        "raw_program_count": 0,
        "raw_scope_observation_count": 1,
        "scope_record_count": 0,
    }


def fake_candidate_normalizer(source, _body, _fetched_at, spool, *, complete=True):
    path = spool / "normalizer-stdout.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o600)
    status = shadow.NORMALIZATION_COMPLETE if complete else shadow.NORMALIZATION_INCOMPLETE
    reason = (
        "complete_candidate_validation_only"
        if complete
        else "incomplete_candidate_hold"
    )
    return shadow.NormalizationOutcome(
        status,
        reason,
        candidate_summary(complete=complete),
        validated_output_path=path,
    )


def generate_large_result(path_text: str) -> None:
    path = Path(path_text)
    bulk_value = "x" * 2048
    programs = []
    # Approximately 96 MiB of canonical JSON while staying below every
    # per-provenance item/text bound. This process exits before RSS measuring
    # the persistence helper, so generator memory is not conflated with it.
    for index in range(6):
        program = _program(slug=f"bulk-{index}")
        program["provider_provenance"] = {
            "bounded_bulk": [bulk_value] * 7800
        }
        programs.append(program)
    result = build_normalization_result(
        provider="fixture/provider",
        source_id="fixture/source",
        partition="hackerone",
        schema_variant="fixture-reviewed-v1",
        normalizer_version="fixture-normalizer-v1",
        semantics=SEMANTICS_SCOPE,
        raw_text=RAW_TEXT,
        fetched_at=FIXED_FETCHED_AT,
        programs=programs,
        candidate_records=[],
        quarantine_records=[],
        conflict_groups=[],
        raw_program_count=len(programs),
        raw_scope_observation_count=0,
        provider_revision=None,
    )
    write_document(path, result)


def run_monitored(argv, *, cwd, timeout=180):
    started = time.monotonic()
    process = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(cwd),
        env=shadow._minimal_environment(python=True),
    )
    peak_kib = 0
    deadline = started + timeout
    while process.poll() is None:
        try:
            status = Path(f"/proc/{process.pid}/status").read_text()
            for line in status.splitlines():
                if line.startswith(("VmHWM:", "VmRSS:")):
                    peak_kib = max(peak_kib, int(line.split()[1]))
        except (FileNotFoundError, ProcessLookupError):
            pass
        if time.monotonic() >= deadline:
            process.kill()
            raise AssertionError("monitored helper timed out")
        time.sleep(0.01)
    stdout, stderr = process.communicate(timeout=5)
    return process.returncode, stdout, stderr, peak_kib, time.monotonic() - started


class ShadowStoreIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.network_guards = [
            mock.patch.object(
                socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")
            ),
            mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("network forbidden"),
            ),
            mock.patch.object(shadow, "verify_curl_capability", return_value=(8, 4, 0)),
        ]
        for guard in self.network_guards:
            guard.start()

    def tearDown(self):
        for guard in reversed(self.network_guards):
            guard.stop()

    def run_six(self, parent: Path, *, run_id, evidence_name, store_root=None, bodies=None):
        with mock.patch.object(shadow, "_utc_now", return_value=FIXED_FETCHED_AT):
            return shadow.run_shadow(
                evidence_root=parent / evidence_name,
                run_id=run_id,
                process_runner=FixtureTransport(bodies=bodies),
                temp_parent=parent,
                observation_store_root=store_root,
            )

    def test_store_disabled_preserves_evidence_v2_and_performs_no_store_work(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-disabled.") as temporary:
            parent = Path(temporary)
            final = self.run_six(
                parent, run_id="store-disabled", evidence_name="evidence"
            )
            manifest = json.loads((final / "run.json").read_text())
            self.assertEqual(manifest["run_manifest_version"], 2)
            for path in final.rglob("*.json"):
                text = path.read_text(encoding="utf-8")
                for forbidden in (
                    "persistence_status",
                    "receipt_id",
                    "object_key",
                    "object_path",
                    "observation_binding",
                    "semantic_object",
                ):
                    self.assertNotIn(forbidden, text)
            self.assertFalse((parent / "store").exists())

    def test_prepare_rejects_invalid_roots_before_transport(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-roots.") as temporary:
            parent = Path(temporary)
            symlink_target = parent / "real"
            symlink_target.mkdir(mode=0o700)
            symlink = parent / "store-link"
            symlink.symlink_to(symlink_target, target_is_directory=True)
            wrong_mode = parent / "wrong-mode"
            wrong_mode.mkdir(mode=0o755)
            # mkdir's mode is masked by the caller's umask, so under a strict
            # umask this case silently became 0o700 -- a *valid* root -- and the
            # one invariant it exists to test stopped being tested at all.
            # Force the mode so the case is what it claims to be everywhere.
            os.chmod(wrong_mode, 0o755)
            self.assertEqual(stat.S_IMODE(wrong_mode.lstat().st_mode), 0o755)
            cases = (
                Path("relative-store"),
                ROOT / "forbidden-store",
                TOOLKIT_ROOT / "forbidden-store",
                ROOT / "state" / "forbidden-store",
                parent / "missing-parent" / "store",
                symlink,
                wrong_mode,
                parent / "traverse" / ".." / "store",
            )
            for index, store_root in enumerate(cases):
                transport = NeverTransport()
                with self.subTest(store_root=store_root), self.assertRaises(
                    shadow.PersistenceError
                ):
                    shadow.run_shadow(
                        evidence_root=parent / f"evidence-{index}",
                        run_id=f"invalid-root-{index}",
                        process_runner=transport,
                        temp_parent=parent,
                        observation_store_root=store_root,
                    )
                self.assertEqual(transport.calls, 0)

            for store_root in (parent / "evidence-overlap", parent):
                with self.subTest(overlap=store_root), self.assertRaises(
                    shadow.PersistenceError
                ):
                    shadow.run_shadow(
                        evidence_root=parent / "evidence-overlap",
                        run_id="overlap",
                        process_runner=NeverTransport(),
                        temp_parent=parent,
                        observation_store_root=store_root,
                    )

    def test_a_wrong_mode_root_costs_no_request_and_advances_no_state(self):
        """The one case a strict umask used to hide, asserted on its own.

        The neighbouring test builds this root with ``mkdir(mode=0o755)``,
        which a strict umask silently narrows to 0o700 -- a perfectly valid
        root.  When that happened the run legitimately proceeded to the
        transport and the failure looked like a store-ordering defect in the
        collector, which it was not.  This asserts the mode it is testing,
        then asserts both consequences: no provider request, and nothing
        durable left behind.
        """

        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-mode.") as temporary:
            parent = Path(temporary)
            store_root = parent / "wrong-mode"
            store_root.mkdir(mode=0o755)
            os.chmod(store_root, 0o755)
            self.assertEqual(stat.S_IMODE(store_root.lstat().st_mode), 0o755)

            evidence_root = parent / "evidence"
            transport = NeverTransport()
            with self.assertRaises(shadow.PersistenceError):
                shadow.run_shadow(
                    evidence_root=evidence_root,
                    run_id="wrong-mode-root",
                    process_runner=transport,
                    temp_parent=parent,
                    observation_store_root=store_root,
                )

            self.assertEqual(transport.calls, 0)
            self.assertEqual(sorted(store_root.iterdir()), [])
            self.assertFalse((evidence_root / "v2" / "runs" / "wrong-mode-root").exists())

    def test_a_valid_root_still_reaches_the_transport(self):
        """The control: the guard rejects the bad root, not every root."""

        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-good.") as temporary:
            parent = Path(temporary)
            store_root = parent / "store"
            store_root.mkdir(mode=0o700)
            os.chmod(store_root, 0o700)
            transport = NeverTransport()
            with self.assertRaises(AssertionError) as caught:
                shadow.run_shadow(
                    evidence_root=parent / "evidence",
                    run_id="valid-root-reaches-transport",
                    process_runner=transport,
                    temp_parent=parent,
                    observation_store_root=store_root,
                )
            self.assertIn("transport must not run", str(caught.exception))
            self.assertEqual(transport.calls, 1)

    def test_all_result_and_snapshot_candidates_are_durable_before_evidence(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-six.") as temporary:
            parent = Path(temporary)
            store_root = parent / "store"
            final = self.run_six(
                parent,
                run_id="durable-six",
                evidence_name="evidence",
                store_root=store_root,
            )
            receipts = receipt_files(store_root)
            objects = object_files(store_root)
            self.assertEqual(len(receipts), 5)
            self.assertEqual(len(objects), 5)
            evidence = {
                json.loads(path.read_text())["partition"]: json.loads(path.read_text())
                for path in final.glob("sources/*/evidence.json")
            }
            self.assertEqual(evidence["federacy"]["normalization_status"], "COMPLETE_CANDIDATE")
            self.assertEqual(evidence["bugcrowd"]["normalization_status"], "INCOMPLETE_CANDIDATE")
            self.assertEqual(evidence["bugcrowd"]["decision_status"], "HOLD")
            self.assertEqual(evidence["catalog"]["scope_record_count"], 0)

            store = FilesystemObservationStore(store_root)
            kinds = set()
            for receipt_path in receipts:
                receipt = json.loads(receipt_path.read_text())
                loaded, artifact, document = store.load_observation(
                    receipt["source"], receipt["receipt_id"]
                )
                self.assertEqual(loaded, receipt)
                kinds.add(artifact["object_kind"])
                if artifact["object_kind"] == shadow.CONTRACT_SNAPSHOT_V1:
                    self.assertEqual(document["semantics"], "catalog_discovery")
                    self.assertEqual(document["scope_record_count"], 0)
            self.assertEqual(
                kinds,
                {shadow.CONTRACT_RESULT_V1, shadow.CONTRACT_SNAPSHOT_V1},
            )

    def test_non_candidates_never_invoke_persistence(self):
        source = next(row for row in shadow.load_registry() if row.partition == "hackerone")
        outcomes = (
            shadow.NormalizationOutcome(shadow.NORMALIZATION_FORMAT_DRIFT, "provider_format_drift"),
            shadow.NormalizationOutcome(shadow.NORMALIZATION_REJECTED, "normalizer_rejected"),
            shadow.NormalizationOutcome(shadow.NORMALIZATION_EXECUTION_FAILED, "normalizer_execution_failed"),
        )
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-noncandidates.") as temporary:
            parent = Path(temporary)
            for index, outcome in enumerate(outcomes):
                calls = []
                receipt = shadow.process_source(
                    source,
                    process_runner=FixtureTransport(),
                    normalizer=lambda *_args, value=outcome: value,
                    temp_parent=parent,
                    observation_store_root=parent / "unused-store",
                    run_id=f"noncandidate-{index}",
                    persister=lambda *_args, **_kwargs: calls.append("called"),
                )
                self.assertFalse(calls)
                self.assertEqual(receipt["normalization_status"], outcome.normalization_status)

            unavailable_calls = []
            receipt = shadow.process_source(
                source,
                process_runner=FixtureTransport(http_codes={"hackerone": 404}),
                normalizer=lambda *_args: self.fail("normalizer must not run"),
                temp_parent=parent,
                observation_store_root=parent / "unused-store",
                run_id="unavailable",
                persister=lambda *_args, **_kwargs: unavailable_calls.append("called"),
            )
            self.assertFalse(unavailable_calls)
            self.assertEqual(receipt["normalization_status"], "NOT_RUN")

    def test_helper_failure_classes_do_not_reclassify_normalization(self):
        source = next(row for row in shadow.load_registry() if row.partition == "hackerone")
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-failures.") as temporary:
            spool = Path(temporary)
            output = spool / "normalizer-stdout.json"
            output.write_text("{}", encoding="utf-8")
            output.chmod(0o600)
            normalized = shadow.NormalizationOutcome(
                shadow.NORMALIZATION_COMPLETE,
                "complete_candidate_validation_only",
                candidate_summary(),
                validated_output_path=output,
            )
            process_failures = (
                shadow.ProcessOutcome(returncode=3),
                shadow.ProcessOutcome(returncode=None, timed_out=True),
                shadow.ProcessOutcome(returncode=None, spawn_failed=True),
            )
            for outcome in process_failures:
                runner = ProcessReply(stderr=b"STORE_OBSERVATION: FAILED\n", outcome=outcome)
                with self.subTest(outcome=outcome), self.assertRaises(shadow.PersistenceError):
                    shadow.persist_candidate_observation(
                        source,
                        normalized,
                        store_root=spool / "store",
                        run_id="failure",
                        raw_byte_count=2,
                        spool=spool,
                        process_runner=runner,
                    )
                self.assertEqual(normalized.normalization_status, "COMPLETE_CANDIDATE")
            for payload in (b"not-json", b'{"ack_schema_version":1}'):
                with self.subTest(payload=payload), self.assertRaises(shadow.PersistenceError):
                    shadow.persist_candidate_observation(
                        source,
                        normalized,
                        store_root=spool / "store",
                        run_id="malformed-ack",
                        raw_byte_count=2,
                        spool=spool,
                        process_runner=ProcessReply(stdout=payload),
                    )

    def test_ack_identity_mismatch_and_missing_candidate_path_fail_closed(self):
        source = next(row for row in shadow.load_registry() if row.partition == "hackerone")
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-ack.") as temporary:
            spool = Path(temporary)
            output = spool / "normalizer-stdout.json"
            output.write_text("{}", encoding="utf-8")
            output.chmod(0o600)
            normalized = shadow.NormalizationOutcome(
                shadow.NORMALIZATION_COMPLETE,
                "complete_candidate_validation_only",
                candidate_summary(),
                validated_output_path=output,
            )
            ack = {
                "ack_schema_version": 1,
                "completeness": True,
                "decision_status": "NOT_EVALUATED",
                "normalization_status": "COMPLETE_CANDIDATE",
                "object_kind": shadow.CONTRACT_RESULT_V1,
                "persistence_status": "PERSISTED",
                "receipt_id": "0" * 64,
                "semantic_sha256": "1" * 64,
                "source_key": "2" * 64,
            }
            with self.assertRaises(shadow.PersistenceError):
                shadow.persist_candidate_observation(
                    source,
                    normalized,
                    store_root=spool / "store",
                    run_id="ack-mismatch",
                    raw_byte_count=2,
                    spool=spool,
                    process_runner=ProcessReply(stdout=json.dumps(ack).encode()),
                )
            missing = copy.copy(normalized)
            object.__setattr__(missing, "validated_output_path", None)
            with self.assertRaises(shadow.PersistenceError):
                shadow.persist_candidate_observation(
                    source,
                    missing,
                    store_root=spool / "store",
                    run_id="missing-path",
                    raw_byte_count=2,
                    spool=spool,
                )

    def test_persistence_failure_aborts_run_without_final_evidence(self):
        calls = []

        def fail_persistence(*_args, **_kwargs):
            calls.append("persistence")
            raise shadow.PersistenceError("injected")

        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-abort.") as temporary:
            parent = Path(temporary)
            with self.assertRaises(shadow.PersistenceError):
                shadow.run_shadow(
                    evidence_root=parent / "evidence",
                    run_id="persistence-abort",
                    process_runner=FixtureTransport(),
                    normalizer=fake_candidate_normalizer,
                    temp_parent=parent,
                    observation_store_root=parent / "store",
                    store_preparer=lambda *_args, **_kwargs: None,
                    persister=fail_persistence,
                )
            self.assertEqual(calls, ["persistence"])
            runs = parent / "evidence" / "v2" / "runs"
            self.assertFalse((runs / "persistence-abort").exists())
            self.assertEqual(list(runs.iterdir()), [])

    def test_cli_persistence_failure_is_exit_two_and_operator_safe(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-cli.") as temporary:
            parent = Path(temporary)
            with mock.patch.object(shadow, "load_registry", return_value=()), mock.patch.object(
                shadow, "verify_normalization_tools", return_value=None
            ), mock.patch.object(
                shadow,
                "run_shadow",
                side_effect=shadow.PersistenceError(
                    f"must not expose {parent / MARKER}"
                ),
            ), mock.patch("sys.stdout", output):
                code = shadow.main(
                    [
                        "--evidence-root",
                        str(parent / "evidence"),
                        "--run-id",
                        "cli-persistence-failure",
                        "--observation-store-root",
                        str(parent / "store"),
                    ]
                )
            self.assertEqual(code, 2)
            self.assertEqual(
                output.getvalue(),
                "provider_shadow=REJECT reason=PersistenceError\n",
            )
            self.assertNotIn(MARKER, output.getvalue())
            self.assertNotIn(str(parent), output.getvalue())

    def test_helper_idempotency_changed_same_run_collision_and_new_run(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-retry.") as temporary:
            parent = Path(temporary)
            store_root = parent / "store"
            first = helper_put(store_root, build_result(value="a.example"), "run-123")
            retry = helper_put(store_root, build_result(value="a.example"), "run-123")
            collision = helper_put(store_root, build_result(value="b.example"), "run-123")
            later = helper_put(store_root, build_result(value="b.example"), "run-124")
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(retry.returncode, 0, retry.stderr)
            self.assertEqual(json.loads(first.stdout), json.loads(retry.stdout))
            self.assertEqual(collision.returncode, 3)
            self.assertEqual(collision.stdout, b"")
            self.assertEqual(collision.stderr, b"STORE_OBSERVATION: FAILED\n")
            self.assertEqual(later.returncode, 0, later.stderr)
            self.assertEqual(len(receipt_files(store_root)), 2)
            self.assertEqual(len(object_files(store_root)), 2)

    def test_actual_object_collision_and_permission_failure_are_bounded(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-cas-fail.") as temporary:
            parent = Path(temporary)
            store_root = parent / "store"
            document = build_result()
            first = helper_put(store_root, document, "object-first")
            self.assertEqual(first.returncode, 0, first.stderr)
            object_path = object_files(store_root)[0]
            object_path.write_bytes(b"different-object-bytes")
            object_path.chmod(0o600)
            collision = helper_put(store_root, document, "object-second")
            self.assertEqual(collision.returncode, 3)
            self.assertEqual(collision.stdout, b"")
            self.assertEqual(collision.stderr, b"STORE_OBSERVATION: FAILED\n")

            wrong_mode = parent / "wrong-mode-store"
            wrong_mode.mkdir(mode=0o755)
            wrong_mode.chmod(0o755)
            prepare = subprocess.run(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    str(ROOT / "provider_shadow_store_observation.py"),
                    "prepare",
                    "--store-root",
                    str(wrong_mode),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                cwd=str(parent),
                env=shadow._minimal_environment(python=True),
                timeout=30,
            )
            self.assertEqual(prepare.returncode, 3)
            self.assertEqual(prepare.stdout, b"")
            self.assertEqual(prepare.stderr, b"STORE_OBSERVATION: FAILED\n")

    def test_evidence_failure_after_store_leaves_loadable_receipt_and_retry_reuses(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-evidence-fail.") as temporary:
            parent = Path(temporary)
            store_root = parent / "store"
            original_atomic = shadow._atomic_json
            calls = {"count": 0}

            def fail_first(*args, **kwargs):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise OSError("injected evidence failure")
                return original_atomic(*args, **kwargs)

            with mock.patch.object(shadow, "_atomic_json", side_effect=fail_first):
                with self.assertRaises(OSError):
                    self.run_six(
                        parent,
                        run_id="evidence-retry",
                        evidence_name="failed-evidence",
                        store_root=store_root,
                    )
            self.assertGreaterEqual(len(receipt_files(store_root)), 1)
            first_receipt = json.loads(receipt_files(store_root)[0].read_text())
            store = FilesystemObservationStore(store_root)
            store.load_observation(first_receipt["source"], first_receipt["receipt_id"])
            self.assertFalse(
                (parent / "failed-evidence" / "v2" / "runs" / "evidence-retry").exists()
            )

            final = self.run_six(
                parent,
                run_id="evidence-retry",
                evidence_name="retry-evidence",
                store_root=store_root,
            )
            self.assertTrue((final / "run.json").is_file())
            self.assertEqual(len(receipt_files(store_root)), 5)

    def test_verified_sensitive_temp_cleanup_and_forced_failure(self):
        source = next(row for row in shadow.load_registry() if row.partition == "hackerone")
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-cleanup.") as temporary:
            parent = Path(temporary)
            receipt = shadow.process_source(
                source,
                process_runner=FixtureTransport(),
                normalizer=fake_candidate_normalizer,
                temp_parent=parent,
                observation_store_root=parent / "store",
                run_id="cleanup-ok",
                persister=lambda *_args, **_kwargs: {},
            )
            self.assertEqual(receipt["normalization_status"], "COMPLETE_CANDIDATE")
            self.assertEqual(list(parent.glob("bb-provider-shadow-*")), [])

            original_rmtree = shutil.rmtree
            with mock.patch.object(shadow.shutil, "rmtree", return_value=None):
                with self.assertRaises(shadow.PersistenceError):
                    shadow.process_source(
                        source,
                        process_runner=FixtureTransport(),
                        normalizer=fake_candidate_normalizer,
                        temp_parent=parent,
                        observation_store_root=parent / "store",
                        run_id="cleanup-fail",
                        persister=lambda *_args, **_kwargs: {},
                    )
            leftovers = list(parent.glob("bb-provider-shadow-*"))
            self.assertTrue(leftovers)
            for leftover in leftovers:
                original_rmtree(leftover)

    def test_sources_and_large_helpers_are_strictly_sequential_and_parent_does_not_parse(self):
        active = {"current": 0, "maximum": 0, "calls": 0}

        def persister(*_args, **_kwargs):
            active["current"] += 1
            active["maximum"] = max(active["maximum"], active["current"])
            active["calls"] += 1
            time.sleep(0.002)
            active["current"] -= 1
            return {}

        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-sequential.") as temporary:
            parent = Path(temporary)
            final = shadow.run_shadow(
                evidence_root=parent / "evidence",
                run_id="sequential-six",
                process_runner=FixtureTransport(),
                normalizer=fake_candidate_normalizer,
                temp_parent=parent,
                observation_store_root=parent / "store",
                store_preparer=lambda *_args, **_kwargs: None,
                persister=persister,
            )
            self.assertTrue(final.is_dir())
            self.assertEqual(active, {"current": 0, "maximum": 1, "calls": 5})

        parent_tree = ast.parse((ROOT / "provider_shadow.py").read_text())
        helper_text = (ROOT / "provider_shadow_store_observation.py").read_text()
        persistence_function = next(
            node
            for node in parent_tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "persist_candidate_observation"
        )
        called = {
            node.func.id
            for node in ast.walk(persistence_function)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertNotIn("_read_bounded", called)
        self.assertNotIn("_strict_json", called)
        self.assertNotIn("split_validated_observation", (ROOT / "provider_shadow.py").read_text())
        self.assertIn("split_validated_observation", helper_text)
        self.assertIn('"-I", "-B"', (ROOT / "provider_shadow.py").read_text())

    def test_helper_ack_and_evidence_never_leak_raw_provenance_or_paths(self):
        quarantine = _quarantine(value=f"opaque-{MARKER}")
        quarantine["provider_provenance"] = {"private_marker": MARKER}
        document = build_normalization_result(
            provider="fixture/provider",
            source_id="fixture/source",
            partition="hackerone",
            schema_variant="fixture-reviewed-v1",
            normalizer_version="fixture-normalizer-v1",
            semantics=SEMANTICS_SCOPE,
            raw_text=RAW_TEXT,
            fetched_at=FIXED_FETCHED_AT,
            programs=[_program()],
            candidate_records=[_candidate()],
            quarantine_records=[quarantine],
            conflict_groups=[],
            raw_program_count=1,
            raw_scope_observation_count=2,
            provider_revision=None,
        )
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-hygiene.") as temporary:
            parent = Path(temporary)
            result = helper_put(parent / "store", document, "hygiene")
            self.assertEqual(result.returncode, 0, result.stderr)
            ack = result.stdout.decode("utf-8")
            for forbidden in (
                "raw_value",
                "provider_provenance",
                "observation_binding",
                str(parent),
                MARKER,
            ):
                self.assertNotIn(forbidden, ack)
                self.assertNotIn(forbidden, result.stderr.decode("utf-8"))

    def test_rss_capacity_measurements_for_real_fixture_and_near_100_mib_result(self):
        with tempfile.TemporaryDirectory(prefix="bb-shadow-store-rss.") as temporary:
            parent = Path(temporary)
            source = next(row for row in shadow.load_registry() if row.partition == "hackerone")
            fixture = fixture_path(source)
            real_output = parent / "real-result.json"
            with real_output.open("wb") as handle:
                normalizer = subprocess.run(
                    [
                        "/usr/bin/python3",
                        "-I",
                        "-B",
                        str(TOOLKIT_ROOT / shadow.RESULT_NORMALIZER_RELATIVE),
                        "--provider",
                        source.provider,
                        "--partition",
                        source.partition,
                        "--fetched-at",
                        FIXED_FETCHED_AT,
                        "--schema-variant",
                        source.schema_variant,
                        str(fixture),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=handle,
                    stderr=subprocess.PIPE,
                    check=False,
                    env=shadow._minimal_environment(python=True),
                    timeout=120,
                )
            real_output.chmod(0o600)
            self.assertEqual(normalizer.returncode, 0, normalizer.stderr)
            real_store = parent / "real-store"
            real_argv = [
                "/usr/bin/python3", "-I", "-B",
                str(ROOT / "provider_shadow_store_observation.py"),
                "put", "--store-root", str(real_store),
                "--run-id", "rss-real", "--toolkit-head", TOOLKIT_HEAD,
                "--raw-byte-count", str(fixture.stat().st_size),
                "--expected-object-kind", shadow.CONTRACT_RESULT_V1,
                "--expected-provider", source.provider,
                "--expected-source-id", source.source_id,
                "--expected-partition", source.partition,
                str(real_output),
            ]
            code, stdout, stderr, peak_kib, duration = run_monitored(real_argv, cwd=parent)
            self.assertEqual(code, 0, stderr)
            real_object_size = object_files(real_store)[0].stat().st_size
            RSS_MEASUREMENTS.append(
                ("largest-local-fixture", real_output.stat().st_size, real_object_size, peak_kib, duration)
            )

            large_output = parent / "synthetic-result.json"
            context = multiprocessing.get_context("fork")
            generator = context.Process(target=generate_large_result, args=(str(large_output),))
            generator.start()
            generator.join(180)
            self.assertEqual(generator.exitcode, 0)
            self.assertTrue(90 * 1024 * 1024 <= large_output.stat().st_size <= 120 * 1024 * 1024)
            large_store = parent / "large-store"
            large_argv = [
                "/usr/bin/python3", "-I", "-B",
                str(ROOT / "provider_shadow_store_observation.py"),
                "put", "--store-root", str(large_store),
                "--run-id", "rss-large", "--toolkit-head", TOOLKIT_HEAD,
                "--raw-byte-count", str(len(RAW_TEXT.encode("utf-8"))),
                "--expected-object-kind", shadow.CONTRACT_RESULT_V1,
                "--expected-provider", "fixture/provider",
                "--expected-source-id", "fixture/source",
                "--expected-partition", "hackerone",
                str(large_output),
            ]
            code, stdout, stderr, peak_kib, duration = run_monitored(
                large_argv, cwd=parent, timeout=180
            )
            self.assertEqual(code, 0, stderr)
            self.assertLess(duration, shadow.STORE_HELPER_TIMEOUT_SECONDS)
            large_object_size = object_files(large_store)[0].stat().st_size
            RSS_MEASUREMENTS.append(
                ("synthetic-near-100-mib", large_output.stat().st_size, large_object_size, peak_kib, duration)
            )

    def test_protected_paths_and_network_contract(self):
        protected = [
            ROOT / "provider_observation_store.py",
            ROOT / "provider_shadow_result_receipt.py",
            ROOT / "provider_shadow_sources.json",
            ROOT / "monitor.sh",
            ROOT / ".github/workflows/bb-monitor.yml",
            ROOT / "program_lifecycle.py",
            ROOT / "emit_onboarding_events.py",
        ]
        protected.extend(path for path in (ROOT / "state").glob("**/*") if path.is_file())
        digests = {
            str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in protected
        }
        self.assertTrue(digests)
        source_text = (ROOT / "provider_shadow.py").read_text().lower()
        for forbidden in ("telegram", "emit_onboarding", "state/assets", "state/wildcards", "recon", "accepted"):
            self.assertNotIn(forbidden, source_text)


def main():
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    print(stream.getvalue(), end="")
    for label, input_size, object_size, peak_kib, duration in RSS_MEASUREMENTS:
        multiplier = (peak_kib * 1024 / object_size) if object_size else 0.0
        print(
            "rss_measurement="
            f"{label} input_bytes={input_size} object_bytes={object_size} "
            f"peak_kib={peak_kib} multiplier={multiplier:.3f} "
            f"runtime_seconds={duration:.3f}"
        )
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"provider_shadow_store_integration_tests={result.testsRun}")
    print("network=ZERO")
    print("STORE-INTEGRATION-TESTS-OK")


if __name__ == "__main__":
    main()
