#!/usr/bin/env python3
"""Offline Result-v1 to scrubbed Provider Shadow evidence-v2 tests."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent
TOOLKIT_FIXTURES = (
    Path(
        os.environ.get(
            "BB_TOOLKIT_ROOT",
            "/home/mich45/bb-toolkit",
        )
    )
    / "program-intelligence"
    / "tests"
    / "fixtures"
    / "providers"
)
FETCHED_AT = "2026-08-09T12:00:00.000Z"
MARKER = "MUST_NOT_APPEAR_MARKERSECRET_5A"


def load_shadow_module():
    path = ROOT / "provider_shadow.py"
    spec = importlib.util.spec_from_file_location("provider_shadow_v2", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("provider_shadow module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


shadow = load_shadow_module()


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
    """One offline body per reviewed endpoint; never opens a socket."""

    def __init__(self, bodies=None, http_codes=None):
        self.bodies = bodies or {}
        self.http_codes = http_codes or {}
        self.calls = []

    def __call__(self, **kwargs):
        endpoint = kwargs["argv"][-1]
        source = next(
            item for item in shadow.load_registry()
            if item.endpoint == endpoint
        )
        body = self.bodies.get(source.partition, fixture_path(source).read_bytes())
        body_path = Path(kwargs["argv"][kwargs["argv"].index("--output") + 1])
        body_path.write_bytes(body)
        kwargs["stdout_path"].write_text(
            str(self.http_codes.get(source.partition, 200)), encoding="ascii"
        )
        kwargs["stderr_path"].write_bytes(b"")
        self.calls.append(source.partition)
        return shadow.ProcessOutcome(returncode=0)


class MalformedOutputProcess:
    def __call__(self, **kwargs):
        kwargs["stdout_path"].write_text(
            '{"malformed":"' + MARKER + '"', encoding="utf-8"
        )
        kwargs["stderr_path"].write_text(MARKER, encoding="utf-8")
        return shadow.ProcessOutcome(returncode=1)


def read_receipts(final: Path) -> dict:
    result = {}
    for row in json.loads((final / "run.json").read_text())["sources"]:
        result[row["partition"]] = json.loads(
            (final / row["evidence"]).read_text(encoding="utf-8")
        )
    return result


class EvidenceV2IntegrationTests(unittest.TestCase):
    def test_failure_axes_remain_separate_and_never_gain_candidate_data(self):
        source = next(
            row for row in shadow.load_registry() if row.partition == "hackerone"
        )
        cases = (
            (
                shadow.NormalizationOutcome(
                    shadow.NORMALIZATION_REJECTED,
                    "normalizer_rejected",
                    reject_code="provider_scope_membership_conflict",
                    reject_subreason="in_out_conflict",
                ),
                shadow.NORMALIZATION_REJECTED,
                "NOT_EVALUATED",
            ),
            (
                shadow.NormalizationOutcome(
                    shadow.NORMALIZATION_FORMAT_DRIFT,
                    "provider_format_drift",
                ),
                shadow.NORMALIZATION_FORMAT_DRIFT,
                "NOT_EVALUATED",
            ),
            (
                shadow.NormalizationOutcome(
                    shadow.NORMALIZATION_EXECUTION_FAILED,
                    "normalizer_execution_failed",
                ),
                shadow.NORMALIZATION_EXECUTION_FAILED,
                "NOT_EVALUATED",
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            for index, (outcome, expected, decision) in enumerate(cases):
                receipt = shadow.process_source(
                    source,
                    process_runner=FixtureTransport(),
                    normalizer=lambda *_args, value=outcome: value,
                    temp_parent=parent,
                )
                shadow.validate_receipt(receipt, source=source)
                self.assertEqual(receipt["transport_status"], "FETCHED")
                self.assertEqual(receipt["normalization_status"], expected)
                self.assertEqual(receipt["decision_status"], decision)
                self.assertIsNone(receipt["completeness"])
                self.assertIsNone(receipt["quarantine_record_count"])
                if index:
                    self.assertIsNone(receipt["reject_code"])
                    self.assertIsNone(receipt["reject_subreason"])

            unavailable = shadow.process_source(
                source,
                process_runner=FixtureTransport(http_codes={"hackerone": 404}),
                normalizer=lambda *_args: self.fail("normalizer must not run"),
                temp_parent=parent,
            )
            shadow.validate_receipt(unavailable, source=source)
            self.assertEqual(
                unavailable["transport_status"], "SOURCE_UNAVAILABLE"
            )
            self.assertEqual(unavailable["normalization_status"], "NOT_RUN")
            self.assertEqual(unavailable["decision_status"], "NOT_EVALUATED")
            self.assertIsNone(unavailable["completeness"])

    def test_six_source_result_and_snapshot_contracts_publish_only_v2_receipts(self):
        manifests = []
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            sources = shadow.load_registry()
            for label, selected in (
                ("forward", sources),
                ("reverse", tuple(reversed(sources))),
            ):
                runner = FixtureTransport()
                final = shadow.run_shadow(
                    evidence_root=parent / label,
                    run_id="deterministic-six",
                    sources=selected,
                    process_runner=runner,
                    temp_parent=parent,
                )
                self.assertCountEqual(
                    runner.calls,
                    [
                        "hackerone",
                        "bugcrowd",
                        "intigriti",
                        "federacy",
                        "yeswehack",
                        "catalog",
                    ],
                )
                manifest_text = (final / "run.json").read_text(encoding="utf-8")
                manifest = json.loads(manifest_text)
                manifests.append(manifest_text)
                self.assertEqual(manifest["run_manifest_version"], 2)
                self.assertEqual(
                    manifest["normalization_status_counts"],
                    {
                        "COMPLETE_CANDIDATE": 2,
                        "EXECUTION_FAILED": 0,
                        "FORMAT_DRIFT": 0,
                        "INCOMPLETE_CANDIDATE": 4,
                        "NOT_RUN": 0,
                        "REJECTED": 0,
                    },
                )
                self.assertEqual(
                    manifest["decision_status_counts"],
                    {"HOLD": 4, "NOT_EVALUATED": 2},
                )
                receipts = read_receipts(final)
                for partition in ("hackerone", "intigriti", "yeswehack"):
                    receipt = receipts[partition]
                    self.assertEqual(
                        receipt["normalization_status"], "INCOMPLETE_CANDIDATE"
                    )
                    self.assertEqual(receipt["decision_status"], "HOLD")
                    self.assertFalse(receipt["completeness"])
                    self.assertGreater(receipt["quarantine_record_count"], 0)
                bugcrowd = receipts["bugcrowd"]
                self.assertEqual(
                    bugcrowd["quarantined_scope_observation_count"], 19
                )
                self.assertEqual(bugcrowd["conflict_group_count"], 23)
                self.assertGreater(
                    bugcrowd["conflict_scope_observation_count"], 23
                )
                federacy = receipts["federacy"]
                self.assertEqual(
                    federacy["normalization_status"], "COMPLETE_CANDIDATE"
                )
                self.assertTrue(federacy["completeness"])
                self.assertEqual(federacy["decision_status"], "NOT_EVALUATED")
                catalog = receipts["catalog"]
                self.assertEqual(
                    catalog["normalization_contract"],
                    shadow.CONTRACT_SNAPSHOT_V1,
                )
                self.assertEqual(catalog["semantics"], "catalog_discovery")
                self.assertEqual(catalog["scope_record_count"], 0)
                self.assertTrue(catalog["completeness"])
                self.assertEqual(
                    manifest["total_quarantine_record_count"],
                    sum(
                        receipt["quarantine_record_count"] or 0
                        for receipt in receipts.values()
                    ),
                )
                self.assertEqual(
                    manifest["total_conflict_group_count"], 23
                )
                for forbidden in (
                    '"raw_value"',
                    '"provider_provenance"',
                    '"canonical_candidate":',
                    '"quarantine_bundle"',
                    '"conflict_bundle"',
                    '"quarantine_record_id"',
                    '"conflict_group_id"',
                ):
                    self.assertNotIn(forbidden, manifest_text)
                    for evidence in final.glob("sources/*/evidence.json"):
                        self.assertNotIn(
                            forbidden, evidence.read_text(encoding="utf-8")
                        )
                self.assertEqual(list(final.rglob("*stdout*")), [])
                self.assertEqual(list(final.rglob("*stderr*")), [])
            self.assertEqual(manifests[0], manifests[1])

    def test_valid_internal_result_with_raw_and_provenance_markers_is_scrubbed(self):
        sources = shadow.load_registry()
        h1_path = fixture_path(next(row for row in sources if row.partition == "hackerone"))
        h1 = json.loads(h1_path.read_text(encoding="utf-8"))
        h1[0]["instruction"] = MARKER
        h1[0]["targets"]["in_scope"][4]["asset_identifier"] = (
            "bad_" + MARKER.lower() + ".example"
        )
        bug_path = fixture_path(next(row for row in sources if row.partition == "bugcrowd"))
        bug = bug_path.read_text(encoding="utf-8").replace(
            "https://conflict-0.result-bugcrowd.example/v1",
            "https://conflict-0.result-bugcrowd.example/" + MARKER,
        )
        bodies = {
            "hackerone": json.dumps(h1, sort_keys=True).encode("utf-8"),
            "bugcrowd": bug.encode("utf-8"),
        }
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = shadow.run_shadow(
                evidence_root=parent / "evidence",
                run_id="secret-hygiene",
                process_runner=FixtureTransport(bodies),
                temp_parent=parent,
            )
            for artifact in final.rglob("*.json"):
                self.assertNotIn(MARKER, artifact.read_text(encoding="utf-8"))

    def test_malformed_result_stdout_and_stderr_never_reach_artifacts(self):
        def malformed(source, body_path, fetched_at, spool):
            return shadow.normalize_body(
                source,
                body_path,
                fetched_at,
                spool,
                process_runner=MalformedOutputProcess(),
            )

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = shadow.run_shadow(
                evidence_root=parent / "evidence",
                run_id="malformed-result",
                process_runner=FixtureTransport(),
                normalizer=malformed,
                temp_parent=parent,
            )
            manifest = json.loads((final / "run.json").read_text())
            self.assertEqual(
                manifest["normalization_status_counts"]["EXECUTION_FAILED"], 6
            )
            for artifact in final.rglob("*.json"):
                self.assertNotIn(MARKER, artifact.read_text(encoding="utf-8"))

    def test_pinned_validator_rejects_identity_accounting_and_hash_tamper(self):
        source = next(
            row for row in shadow.load_registry() if row.partition == "hackerone"
        )
        raw = fixture_path(source).read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body = root / "body.json"
            body.write_bytes(raw)
            result = subprocess.run(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-B",
                    str(shadow.resolve_toolkit_root() / shadow.RESULT_NORMALIZER_RELATIVE),
                    "--provider",
                    source.provider,
                    "--partition",
                    source.partition,
                    "--fetched-at",
                    FETCHED_AT,
                    "--schema-variant",
                    source.schema_variant,
                    str(body),
                ],
                check=True,
                capture_output=True,
                env=shadow._minimal_environment(python=True),
            )
            baseline = json.loads(result.stdout)
            cases = []
            identity = json.loads(json.dumps(baseline))
            identity["source"]["source_id"] = MARKER
            cases.append(identity)
            accounting = json.loads(json.dumps(baseline))
            accounting["accounting"]["raw_scope_observation_count"] += 1
            cases.append(accounting)
            hashes = json.loads(json.dumps(baseline))
            hashes["hashes"]["normalization_result_semantic_sha256"] = "0" * 64
            cases.append(hashes)
            for index, document in enumerate(cases):
                result_path = root / f"tampered-{index}.json"
                result_path.write_text(json.dumps(document), encoding="utf-8")
                spool = root / f"spool-{index}"
                spool.mkdir()
                with self.subTest(index=index), self.assertRaises(
                    shadow.ShadowError
                ) as caught:
                    shadow.validate_result_output(
                        result_path,
                        source=source,
                        raw_sha256=hashlib.sha256(raw).hexdigest(),
                        fetched_at=FETCHED_AT,
                        spool=spool,
                    )
                self.assertNotIn(MARKER, str(caught.exception))


def main() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    print(stream.getvalue(), end="")
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"provider_shadow_result_evidence_v2_tests={result.testsRun}")
    print("network=ZERO")
    print("RESULT-EVIDENCE-V2-TESTS-OK")


if __name__ == "__main__":
    main()
