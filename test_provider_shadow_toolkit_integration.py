#!/usr/bin/env python3
"""Offline integration tests against the exact pinned bb-toolkit HEAD."""

from __future__ import annotations

import importlib.util
import io
import json
import os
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


def load_shadow_module():
    path = ROOT / "provider_shadow.py"
    spec = importlib.util.spec_from_file_location("provider_shadow", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("provider_shadow module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


shadow = load_shadow_module()


def fixture_for(source) -> Path:
    if source.provider == "arkadiyt/bounty-targets-data":
        names = {
            "bugcrowd": "bugcrowd-result-hold-v2.json",
            "federacy": "federacy-v2.json",
            "hackerone": "hackerone-result-long-tail-v2.json",
            "intigriti": "intigriti-result-long-tail-v2.json",
            "yeswehack": "yeswehack-result-long-tail-v2.json",
        }
        return TOOLKIT_FIXTURES / "arkadiyt" / names[source.partition]
    return TOOLKIT_FIXTURES / "projectdiscovery" / "catalog-v2.json"


def toolkit_bytecode_paths() -> list[Path]:
    return sorted(
        path
        for path in shadow.resolve_toolkit_root().rglob("*")
        if path.name == "__pycache__" or path.suffix == ".pyc"
    )


def normalize_fixture(source, fixture: Path):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        body = root / "body.json"
        body.write_bytes(fixture.read_bytes())
        return shadow.normalize_body(
            source,
            body,
            "2026-08-08T10:00:00.000Z",
            root,
        )


class PinnedToolkitIntegrationTests(unittest.TestCase):
    def test_six_real_provider_fixtures_normalize_offline(self):
        self.assertEqual(toolkit_bytecode_paths(), [])
        self.assertEqual(
            shadow.TOOLKIT_HEAD,
            "26400ba83df19acc0217282df32d050fb337158b",
        )
        sources = shadow.load_registry()
        self.assertEqual(len(sources), 6)
        for source in sources:
            with self.subTest(provider=source.provider, partition=source.partition):
                outcome = normalize_fixture(source, fixture_for(source))
                expected_status = (
                    shadow.NORMALIZATION_COMPLETE
                    if source.partition in {"catalog", "federacy"}
                    else shadow.NORMALIZATION_INCOMPLETE
                )
                self.assertEqual(outcome.normalization_status, expected_status)
                self.assertIsNone(outcome.reject_code)
                self.assertIsNone(outcome.reject_subreason)
                summary = outcome.summary
                self.assertGreater(summary["candidate_program_count"], 0)
                self.assertEqual(
                    summary["raw_program_count"],
                    summary["candidate_program_count"],
                )
                if source.partition == "catalog":
                    self.assertTrue(summary["completeness"])
                    self.assertEqual(summary["scope_record_count"], 0)
                    self.assertEqual(
                        source.normalization_contract,
                        shadow.CONTRACT_SNAPSHOT_V1,
                    )
                elif source.partition == "federacy":
                    self.assertTrue(summary["completeness"])
                    self.assertEqual(summary["quarantine_record_count"], 0)
                    self.assertEqual(summary["conflict_group_count"], 0)
                else:
                    self.assertFalse(summary["completeness"])
                    self.assertGreater(summary["quarantine_record_count"], 0)
                    self.assertEqual(
                        source.normalization_contract,
                        shadow.CONTRACT_RESULT_V1,
                    )
                if source.partition == "bugcrowd":
                    self.assertEqual(
                        summary["quarantined_scope_observation_count"], 19
                    )
                    self.assertEqual(summary["conflict_group_count"], 23)
        self.assertEqual(toolkit_bytecode_paths(), [])

    def test_malformed_and_truncated_json_are_reject_not_format_drift(self):
        source = next(
            row for row in shadow.load_registry() if row.partition == "hackerone"
        )
        for name in ("malformed.json", "truncated.json"):
            with self.subTest(name=name):
                outcome = normalize_fixture(
                    source, TOOLKIT_FIXTURES / "invalid" / name
                )
                self.assertEqual(
                    outcome.normalization_status,
                    shadow.NORMALIZATION_REJECTED,
                )
                self.assertEqual(outcome.reason_code, "normalizer_rejected")
                self.assertEqual(
                    outcome.reject_code, "provider_contract_rejected"
                )
                self.assertIsNone(outcome.reject_subreason)

    def test_critical_schema_drift_is_preserved_as_format_drift(self):
        source = next(
            row for row in shadow.load_registry() if row.partition == "hackerone"
        )
        outcome = normalize_fixture(
            source, TOOLKIT_FIXTURES / "invalid" / "unknown-critical-field.json"
        )
        self.assertEqual(
            outcome.normalization_status, shadow.NORMALIZATION_FORMAT_DRIFT
        )
        self.assertEqual(outcome.reason_code, "provider_format_drift")
        self.assertIsNone(outcome.reject_code)
        self.assertIsNone(outcome.reject_subreason)

    def test_result_path_extracts_scope_conflict_as_incomplete_candidate(self):
        source = next(
            row for row in shadow.load_registry() if row.partition == "hackerone"
        )
        fixture = fixture_for(source)
        document = json.loads(fixture.read_text(encoding="utf-8"))
        target = json.loads(
            json.dumps(document[0]["targets"]["in_scope"][0])
        )
        document[0]["targets"]["out_of_scope"].append(target)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "scope-conflict.json"
            path.write_text(
                json.dumps(document, sort_keys=True), encoding="utf-8"
            )
            outcome = normalize_fixture(source, path)
        self.assertEqual(
            outcome.normalization_status, shadow.NORMALIZATION_INCOMPLETE
        )
        self.assertFalse(outcome.summary["completeness"])
        self.assertGreater(outcome.summary["conflict_group_count"], 0)
        self.assertIn(
            "provider_scope_membership_conflict:in_out_conflict",
            outcome.summary["hold_reason_counts"],
        )


def main() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    print(stream.getvalue(), end="")
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"provider_shadow_toolkit_integration_tests={result.testsRun}")
    print("real_provider_fixtures=6")
    print("projectdiscovery_scope_records=ZERO")
    print("network=ZERO")
    print("PINNED-TOOLKIT-INTEGRATION-TESTS-OK")


if __name__ == "__main__":
    main()
