#!/usr/bin/env python3
"""Offline contract tests for provider_shadow.py."""

from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures" / "provider-shadow"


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


def canonical(document) -> str:
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        allow_nan=False,
        indent=2,
    ) + "\n"


def valid_snapshot(source, raw: bytes, fetched_at: str, *, records=None):
    if records is None:
        records = []
    programs = [] if not records else [{"provider_program_key": "fixture:key"}]
    asset_counts = {key: 0 for key in shadow.ASSET_TYPES}
    scope_counts = {key: 0 for key in shadow.SCOPE_STATUSES}
    for record in records:
        asset_counts[record["asset_type"]] += 1
        scope_counts[record["scope_status"]] += 1
    snapshot = {
        "asset_type_counts": asset_counts,
        "fetched_at": fetched_at,
        "normalizer_version": source.normalizer_version,
        "partition": source.partition,
        "program_count": len(programs),
        "programs": programs,
        "provider": source.provider,
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "records": records,
        "schema_variant": source.schema_variant,
        "schema_version": 1,
        "scope_record_count": len(records),
        "scope_status_counts": scope_counts,
        "semantics": source.semantics,
        "source_id": source.source_id,
        "trust_class": shadow.TRUST_CLASS,
    }
    semantic = {
        key: snapshot[key]
        for key in shadow.SEMANTIC_FIELDS
    }
    snapshot["semantic_sha256"] = hashlib.sha256(
        canonical(semantic).encode("utf-8")
    ).hexdigest()
    return snapshot


def program_eligibility(total, held_programs=(), *, unattributable=None):
    unattributable = dict(unattributable or {})
    rows = [
        {
            "provider_program_key": key,
            "reason_counts": {name: counts[name] for name in sorted(counts)},
        }
        for key, counts in sorted(held_programs)
    ]
    return {
        "eligible_program_count": total - len(rows),
        "held_program_count": len(rows),
        "held_programs": rows,
        "program_eligibility_schema_version": 1,
        "source_hold_required": bool(unattributable),
        "total_program_count": total,
        "unattributable_reason_counts": {
            key: unattributable[key] for key in sorted(unattributable)
        },
        "unattributable_record_count": sum(unattributable.values()),
    }


def valid_candidate_summary(source):
    scope_count = 0 if source.semantics == "catalog_discovery" else 1
    return {
        "program_eligibility": program_eligibility(1),
        "candidate_program_count": 1,
        "candidate_scope_observation_count": scope_count,
        "canonical_candidate_record_count": scope_count,
        "completeness": True,
        "conflict_group_count": 0,
        "conflict_scope_observation_count": 0,
        "hold_reason_counts": {},
        "quarantine_reason_counts": {},
        "quarantine_record_count": 0,
        "quarantined_scope_observation_count": 0,
        "raw_program_count": 1,
        "raw_scope_observation_count": scope_count,
        "scope_record_count": scope_count,
    }


class FakeCurl:
    def __init__(
        self,
        body=b'{"fixture":"provider-shadow"}',
        *,
        http_code=200,
        returncode=0,
        timed_out=False,
        stdout_too_large=False,
        stderr_too_large=False,
        spawn_failed=False,
        stderr=b"",
    ):
        self.body = body
        self.http_code = http_code
        self.returncode = returncode
        self.timed_out = timed_out
        self.stdout_too_large = stdout_too_large
        self.stderr_too_large = stderr_too_large
        self.spawn_failed = spawn_failed
        self.stderr = stderr
        self.calls = []

    def __call__(self, **kwargs):
        argv = kwargs["argv"]
        body_path = Path(argv[argv.index("--output") + 1])
        call = dict(kwargs)
        call["body_mode_before_transfer"] = stat_mode(body_path)
        call["temp_dir_mode"] = stat_mode(Path(kwargs["cwd"]))
        self.calls.append(call)
        body_path.write_bytes(self.body)
        kwargs["stdout_path"].write_text(str(self.http_code), encoding="ascii")
        kwargs["stderr_path"].write_bytes(self.stderr)
        return shadow.ProcessOutcome(
            returncode=self.returncode,
            timed_out=self.timed_out,
            stdout_too_large=self.stdout_too_large,
            stderr_too_large=self.stderr_too_large,
            spawn_failed=self.spawn_failed,
        )


class FakeNormalizerProcess:
    def __init__(
        self,
        payload=b"",
        *,
        stderr=b"",
        returncode=0,
        timed_out=False,
        stdout_too_large=False,
        stderr_too_large=False,
        spawn_failed=False,
    ):
        self.payload = payload
        self.stderr = stderr
        self.returncode = returncode
        self.timed_out = timed_out
        self.stdout_too_large = stdout_too_large
        self.stderr_too_large = stderr_too_large
        self.spawn_failed = spawn_failed
        self.calls = []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        kwargs["stdout_path"].write_bytes(self.payload)
        kwargs["stderr_path"].write_bytes(self.stderr)
        return shadow.ProcessOutcome(
            returncode=self.returncode,
            timed_out=self.timed_out,
            stdout_too_large=self.stdout_too_large,
            stderr_too_large=self.stderr_too_large,
            spawn_failed=self.spawn_failed,
        )


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        [str(shadow.GIT), "-C", str(root), *args],
        check=True,
        capture_output=True,
        text=True,
        env=shadow._minimal_environment(git=True),
    )
    return result.stdout.strip()


def make_toolkit(parent: Path) -> tuple[Path, str]:
    root = parent / "toolkit"
    normalizer = root / shadow.SNAPSHOT_NORMALIZER_RELATIVE
    normalizer.parent.mkdir(parents=True)
    normalizer.write_text("#!/usr/bin/python3\n", encoding="utf-8")
    git(root.parent, "init", "-q", str(root))
    git(root, "config", "user.name", "Fixture")
    git(root, "config", "user.email", "fixture@example.test")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "fixture")
    return root, git(root, "rev-parse", "HEAD")


def tree_digest(path: Path) -> str:
    digest = hashlib.sha256()
    for item in sorted(path.rglob("*")):
        if item.is_file():
            digest.update(item.relative_to(path).as_posix().encode("utf-8"))
            digest.update(b"\0")
            digest.update(item.read_bytes())
            digest.update(b"\0")
    return digest.hexdigest()


class RegistryTests(unittest.TestCase):
    def test_registry_is_exactly_the_six_reviewed_sources(self):
        sources = shadow.load_registry()
        identities = {(row.provider, row.partition) for row in sources}
        self.assertEqual(len(sources), 6)
        self.assertEqual(identities, set(shadow.EXPECTED_SOURCES))
        self.assertEqual(len({row.source_id for row in sources}), 6)
        self.assertTrue(all(row.endpoint.startswith("https://") for row in sources))
        health_dimensions = {
            row.partition: (row.upstream_id, row.logical_provider)
            for row in sources
        }
        self.assertEqual(
            health_dimensions,
            {
                "bugcrowd": ("arkadiyt", "bugcrowd"),
                "catalog": ("projectdiscovery", "catalog"),
                "federacy": ("arkadiyt", "federacy"),
                "hackerone": ("arkadiyt", "hackerone"),
                "intigriti": ("arkadiyt", "intigriti"),
                "yeswehack": ("arkadiyt", "yeswehack"),
            },
        )
        self.assertEqual(
            {
                row.partition: (row.schema_variant, row.normalizer_version)
                for row in sources
            },
            {
                "bugcrowd": ("arkadiyt-bugcrowd-v2", "bb-provider-normalize-v2"),
                "catalog": (
                    "projectdiscovery-dist-data-v2",
                    "bb-provider-normalize-v2",
                ),
                "federacy": ("arkadiyt-federacy-v2", "bb-provider-normalize-v2"),
                "hackerone": ("arkadiyt-hackerone-v2", "bb-provider-normalize-v2"),
                "intigriti": ("arkadiyt-intigriti-v2", "bb-provider-normalize-v2"),
                "yeswehack": ("arkadiyt-yeswehack-v2", "bb-provider-normalize-v2"),
            },
        )
        self.assertEqual(
            {
                row.partition: row.normalization_contract
                for row in sources
            },
            {
                "bugcrowd": shadow.CONTRACT_RESULT_V1,
                "catalog": shadow.CONTRACT_SNAPSHOT_V1,
                "federacy": shadow.CONTRACT_RESULT_V1,
                "hackerone": shadow.CONTRACT_RESULT_V1,
                "intigriti": shadow.CONTRACT_RESULT_V1,
                "yeswehack": shadow.CONTRACT_RESULT_V1,
            },
        )

    def test_arbitrary_url_is_impossible_through_cli_and_api(self):
        options = {
            option
            for action in shadow.build_parser()._actions
            for option in action.option_strings
        }
        self.assertNotIn("--url", options)
        source = shadow.load_registry()[0]
        unreviewed = dataclasses.replace(source, endpoint="https://example.test/data")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(shadow.ShadowError):
                shadow.fetch_source(
                    unreviewed,
                    body_path=root / "body",
                    spool=root,
                    process_runner=FakeCurl(),
                )

    def test_https_is_enforced_before_process_execution(self):
        source = shadow.load_registry()[0]
        source = dataclasses.replace(source, endpoint=source.endpoint.replace("https:", "http:"))
        runner = FakeCurl()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(shadow.ShadowError):
                shadow.fetch_source(
                    source,
                    body_path=root / "body",
                    spool=root,
                    process_runner=runner,
                )
        self.assertEqual(runner.calls, [])

    def test_run_api_rejects_a_substituted_source(self):
        sources = list(shadow.load_registry())
        sources[0] = dataclasses.replace(
            sources[0], endpoint="https://example.test/substituted"
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "evidence"
            with self.assertRaises(shadow.ShadowError):
                shadow.run_shadow(
                    evidence_root=root,
                    run_id="substituted",
                    sources=tuple(sources),
                )

    def test_health_dimensions_are_fail_closed(self):
        source = shadow.load_registry()[0]
        for field, value in (
            ("upstream_id", "unreviewed-upstream"),
            ("logical_provider", "unreviewed-logical-provider"),
        ):
            runner = FakeCurl()
            changed = dataclasses.replace(source, **{field: value})
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with self.assertRaises(shadow.ShadowError):
                    shadow.fetch_source(
                        changed,
                        body_path=root / "body",
                        spool=root,
                        process_runner=runner,
                    )
                self.assertEqual(runner.calls, [])

                receipt = shadow._receipt_base(source)
                receipt["transport_status"] = shadow.TRANSPORT_SOURCE_UNAVAILABLE
                receipt["reason_code"] = "transport_error"
                receipt[field] = value
                with self.assertRaisesRegex(shadow.ShadowError, "health dimension"):
                    shadow.validate_receipt(receipt, source=source)


class TransportTests(unittest.TestCase):
    def run_fetch(self, runner, *, max_raw_bytes=shadow.MAX_RAW_BYTES):
        source = shadow.load_registry()[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = shadow.fetch_source(
                source,
                body_path=root / "body",
                spool=root,
                process_runner=runner,
                max_raw_bytes=max_raw_bytes,
            )
            calls = list(runner.calls)
        return source, result, calls

    def test_200_passes_transport_prevalidation_with_one_fixed_request(self):
        runner = FakeCurl(body=(FIXTURES / "valid.json").read_bytes())
        source, result, calls = self.run_fetch(runner)
        self.assertEqual(result.transport_status, shadow.TRANSPORT_FETCHED)
        self.assertEqual(result.normalization_status, shadow.NORMALIZATION_NOT_RUN)
        self.assertEqual(result.http_code, 200)
        self.assertEqual(result.byte_count, len(runner.body))
        self.assertEqual(result.raw_sha256, hashlib.sha256(runner.body).hexdigest())
        self.assertEqual(len(calls), 1)
        argv = calls[0]["argv"]
        self.assertEqual(argv[0], str(shadow.resolve_curl_path()))
        self.assertEqual(argv.count(source.endpoint), 1)
        self.assertNotIn("-L", argv)
        self.assertNotIn("--location", argv)
        self.assertNotIn("--retry", argv)
        self.assertEqual(argv[argv.index("--max-redirs") + 1], "0")
        self.assertEqual(argv[argv.index("--proto") + 1], "=https")
        self.assertEqual(argv[argv.index("--request") + 1], "GET")
        self.assertEqual(
            set(calls[0]["environment"]), {"LANG", "LC_ALL", "PATH"}
        )

    def test_204_empty_and_whitespace_are_rejected(self):
        for body in (b"", b" \t\r\n"):
            with self.subTest(body=body):
                _, result, _ = self.run_fetch(FakeCurl(body=body, http_code=204))
                self.assertEqual(result.transport_status, shadow.TRANSPORT_FETCHED)
                self.assertEqual(
                    result.normalization_status, shadow.NORMALIZATION_REJECTED
                )
                self.assertEqual(result.reason_code, "empty_body")

    def test_redirects_and_non_2xx_are_source_unavailable(self):
        for code, reason in (
            (301, "http_redirect"),
            (302, "http_redirect"),
            (404, "http_non_2xx"),
            (429, "http_non_2xx"),
            (500, "http_non_2xx"),
        ):
            with self.subTest(code=code):
                _, result, _ = self.run_fetch(FakeCurl(http_code=code))
                self.assertEqual(
                    result.transport_status, shadow.TRANSPORT_SOURCE_UNAVAILABLE
                )
                self.assertEqual(result.reason_code, reason)
                self.assertEqual(result.http_code, code)

    def test_timeout_is_source_unavailable(self):
        _, result, _ = self.run_fetch(
            FakeCurl(returncode=None, timed_out=True, http_code=0)
        )
        self.assertEqual(result.transport_status, shadow.TRANSPORT_SOURCE_UNAVAILABLE)
        self.assertEqual(result.reason_code, "transport_timeout")

    def test_oversized_body_is_rejected(self):
        _, result, _ = self.run_fetch(FakeCurl(body=b"x" * 17), max_raw_bytes=16)
        self.assertEqual(result.transport_status, shadow.TRANSPORT_SOURCE_UNAVAILABLE)
        self.assertEqual(result.reason_code, "body_too_large")

    def test_api_cannot_raise_transport_bounds(self):
        source = shadow.load_registry()[0]
        for kwargs in (
            {"max_raw_bytes": shadow.MAX_RAW_BYTES + 1},
            {"connect_timeout": shadow.CONNECT_TIMEOUT_SECONDS + 1},
            {"total_timeout": shadow.TOTAL_TIMEOUT_SECONDS + 1},
        ):
            runner = FakeCurl()
            with self.subTest(kwargs=kwargs), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                with self.assertRaises(shadow.ShadowError):
                    shadow.fetch_source(
                        source,
                        body_path=root / "body",
                        spool=root,
                        process_runner=runner,
                        **kwargs,
                    )
                self.assertEqual(runner.calls, [])

    def test_interrupted_transfer_is_source_unavailable(self):
        _, result, _ = self.run_fetch(FakeCurl(returncode=18, http_code=200))
        self.assertEqual(result.transport_status, shadow.TRANSPORT_SOURCE_UNAVAILABLE)
        self.assertEqual(result.reason_code, "transport_interrupted")

    def test_invalid_utf8_and_html_are_rejected(self):
        cases = (
            (b"\xff\xfe", "invalid_utf8"),
            ((FIXTURES / "html.txt").read_bytes(), "html_body"),
        )
        for body, reason in cases:
            with self.subTest(reason=reason):
                _, result, _ = self.run_fetch(FakeCurl(body=body))
                self.assertEqual(result.transport_status, shadow.TRANSPORT_FETCHED)
                self.assertEqual(
                    result.normalization_status, shadow.NORMALIZATION_REJECTED
                )
                self.assertEqual(result.reason_code, reason)

    def test_invalid_transport_metadata_and_bounded_diagnostics_fail_closed(self):
        invalid = FakeCurl()
        invalid.http_code = "not-a-code"
        _, result, _ = self.run_fetch(invalid)
        self.assertEqual(result.reason_code, "transport_metadata_invalid")
        for flag in ("stdout_too_large", "stderr_too_large"):
            runner = FakeCurl(**{flag: True})
            _, result, _ = self.run_fetch(runner)
            self.assertEqual(result.transport_status, shadow.TRANSPORT_SOURCE_UNAVAILABLE)
            self.assertEqual(result.reason_code, "transport_output_too_large")


class ToolkitPinTests(unittest.TestCase):
    def test_real_pin_is_exact_and_clean(self):
        self.assertEqual(
            shadow.TOOLKIT_HEAD,
            "efabeea3e877388e9c14a4f1340d34665f59f7fd",
        )
        normalizer = shadow.verify_toolkit_pin()
        self.assertEqual(
            normalizer,
            shadow.resolve_toolkit_root() / shadow.SNAPSHOT_NORMALIZER_RELATIVE,
        )
        shadow.verify_normalization_tools()

    def test_wrong_head_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _ = make_toolkit(Path(temporary))
            with self.assertRaisesRegex(shadow.ToolkitError, "HEAD differs"):
                shadow.verify_toolkit_pin(
                    root,
                    expected_root=root,
                    expected_head="0" * 40,
                )

    def test_dirty_and_untracked_toolkit_are_rejected(self):
        for kind in ("dirty", "untracked"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root, head = make_toolkit(Path(temporary))
                if kind == "dirty":
                    (root / shadow.SNAPSHOT_NORMALIZER_RELATIVE).write_text(
                        "changed\n"
                    )
                else:
                    (root / "untracked.txt").write_text("untracked\n")
                with self.assertRaisesRegex(shadow.ToolkitError, "not clean"):
                    shadow.verify_toolkit_pin(
                        root, expected_root=root, expected_head=head
                    )

    def test_normalizer_must_resolve_inside_pinned_repo(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root, head = make_toolkit(parent)
            outside = parent / "outside-normalizer"
            outside.write_text("#!/usr/bin/python3\n")
            with self.assertRaisesRegex(shadow.ToolkitError, "escaped"):
                shadow.verify_toolkit_pin(
                    root,
                    expected_root=root,
                    expected_head=head,
                    normalizer_relative=Path("../outside-normalizer"),
                )


class PinnedCurlBinaryTests(unittest.TestCase):
    """BB_CURL_PATH selects which curl, never what is accepted of it."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-pinned-curl.")
        self.parent = Path(self.temporary.name)
        self.release = self.parent / "release" / "bin"
        self.release.mkdir(parents=True)
        self.binary = self.release / "curl"
        self.binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.binary.chmod(0o755)

    def tearDown(self):
        self.temporary.cleanup()

    def test_unset_keeps_the_system_binary(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(shadow.resolve_curl_path(), Path("/usr/bin/curl"))

    def test_valid_override_is_used_by_the_capability_check(self):
        calls = []

        def fake_curl(argv, **_kwargs):
            calls.append(list(argv))
            return subprocess.CompletedProcess(
                argv, 0, stdout=b"curl 8.21.0 fixture\n", stderr=b""
            )

        with unittest.mock.patch.dict(
            os.environ, {"BB_CURL_PATH": str(self.binary)}, clear=False
        ):
            self.assertEqual(shadow.resolve_curl_path(), self.binary)
            self.assertEqual(shadow.verify_curl_capability(fake_curl), (8, 21, 0))
        self.assertEqual(calls[0], [str(self.binary), "--version"])

    def test_transport_uses_the_same_binary(self):
        source = shadow.load_registry()[0]
        curl = FakeCurl()
        with unittest.mock.patch.dict(
            os.environ, {"BB_CURL_PATH": str(self.binary)}, clear=False
        ), tempfile.TemporaryDirectory(prefix="bb-pinned-curl-spool.") as spool:
            spool = Path(spool)
            spool.chmod(0o700)
            shadow.fetch_source(
                source, body_path=spool / "body.json", spool=spool,
                process_runner=curl,
            )
        self.assertEqual(curl.calls[0]["argv"][0], str(self.binary))

    def test_capability_check_and_transport_share_one_resolver(self):
        """Neither call site may reach for /usr/bin/curl on its own."""

        text = (ROOT / "provider_shadow.py").read_text(encoding="utf-8")
        self.assertEqual(text.count("str(resolve_curl_path())"), 2)
        self.assertEqual(text.count("str(CURL)"), 0)

    def test_invalid_overrides_are_refused_before_any_process(self):
        directory = self.parent / "release"
        link_file = self.parent / "curl-link"
        link_file.symlink_to(self.binary)
        link_dir = self.parent / "bin-link"
        link_dir.symlink_to(self.release, target_is_directory=True)
        not_executable = self.parent / "curl-noexec"
        not_executable.write_text("", encoding="utf-8")
        not_executable.chmod(0o644)

        cases = {
            "empty": "",
            "relative": "release/bin/curl",
            "nonexistent": str(self.parent / "absent"),
            "directory": str(directory),
            "symlink-file": str(link_file),
            "symlink-component": str(link_dir / "curl"),
            "not-executable": str(not_executable),
            "non-canonical": f"{self.release}/./curl",
            "filesystem-root": "/",
        }

        def never(*_args, **_kwargs):
            raise AssertionError("no process may run for an invalid curl path")

        for label, value in cases.items():
            with self.subTest(case=label), unittest.mock.patch.dict(
                os.environ, {"BB_CURL_PATH": value}, clear=False
            ):
                with self.assertRaises(shadow.ShadowError):
                    shadow.resolve_curl_path()
                with self.assertRaises(shadow.ShadowError):
                    shadow.verify_curl_capability(never)

    def test_override_cannot_bypass_the_minimum_version(self):
        def old_curl(argv, **_kwargs):
            return subprocess.CompletedProcess(
                argv, 0, stdout=b"curl 8.3.9 fixture\n", stderr=b""
            )

        with unittest.mock.patch.dict(
            os.environ, {"BB_CURL_PATH": str(self.binary)}, clear=False
        ):
            with self.assertRaises(shadow.ShadowError):
                shadow.verify_curl_capability(old_curl)
        self.assertEqual(shadow.MINIMUM_CURL_VERSION, (8, 4, 0))


def load_result_receipt_helper():
    """Load the helper and bind the closed vocabulary without the toolkit.

    The attribution logic is pure; only the reason vocabulary comes from the
    pinned release, so the shadow's own copy of it stands in here and keeps
    the two sides of the contract honest about each other.
    """

    path = ROOT / "provider_shadow_result_receipt.py"
    spec = importlib.util.spec_from_file_location(
        "provider_shadow_result_receipt_test", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ContractError = ValueError
    module.CLOSED_REASON_CODES = shadow.CLOSED_REJECT_CODES
    module.CLOSED_REASON_SUBREASONS = shadow.CLOSED_REJECT_SUBREASONS
    return module


QUARANTINE_REASON = "provider_target_canonicalization_rejected"
QUARANTINE_SUBREASON = "invalid_dns_host"
CONFLICT_REASON = "provider_scope_membership_conflict"
CONFLICT_SUBREASON = "in_out_conflict"


class ProgramLocalHoldTests(unittest.TestCase):
    """A problem holds its own program, not the whole feed."""

    @classmethod
    def setUpClass(cls):
        cls.helper = load_result_receipt_helper()

    def result(self, keys, *, quarantine=(), conflicts=()):
        return {
            "canonical_candidate": {
                "programs": [
                    {"provider_program_key": key} for key in keys
                ],
            },
            "quarantine_bundle": {
                "records": [
                    {
                        "provider_program_key": key,
                        "reason_code": QUARANTINE_REASON,
                        "subreason": QUARANTINE_SUBREASON,
                        "occurrence_count": occurrences,
                    }
                    for key, occurrences in quarantine
                ],
            },
            "conflict_bundle": {
                "groups": [
                    {
                        "provider_program_key": key,
                        "reason_code": CONFLICT_REASON,
                        "subreason": CONFLICT_SUBREASON,
                    }
                    for key in conflicts
                ],
            },
        }

    def eligibility(self, *args, **kwargs):
        return self.helper.build_program_eligibility(
            self.result(*args, **kwargs)
        )

    def held_keys(self, document):
        return [row["provider_program_key"] for row in document["held_programs"]]

    def test_a_clean_feed_holds_nothing(self):
        document = self.eligibility(["p:a", "p:b", "p:c"])
        self.assertEqual(document["total_program_count"], 3)
        self.assertEqual(document["eligible_program_count"], 3)
        self.assertEqual(document["held_program_count"], 0)
        self.assertEqual(document["held_programs"], [])
        self.assertFalse(document["source_hold_required"])

    def test_b_quarantine_holds_only_its_own_program(self):
        document = self.eligibility(
            ["p:a", "p:b", "p:c"], quarantine=[("p:b", 2)]
        )
        self.assertEqual(self.held_keys(document), ["p:b"])
        self.assertEqual(document["eligible_program_count"], 2)
        self.assertEqual(
            document["held_programs"][0]["reason_counts"],
            {f"{QUARANTINE_REASON}:{QUARANTINE_SUBREASON}": 2},
        )
        self.assertFalse(document["source_hold_required"])

    def test_c_conflict_holds_only_its_own_program(self):
        document = self.eligibility(["p:a", "p:b"], conflicts=["p:a"])
        self.assertEqual(self.held_keys(document), ["p:a"])
        self.assertEqual(document["eligible_program_count"], 1)
        self.assertEqual(
            document["held_programs"][0]["reason_counts"],
            {f"{CONFLICT_REASON}:{CONFLICT_SUBREASON}": 1},
        )

    def test_d_other_programs_in_the_same_feed_stay_eligible(self):
        document = self.eligibility(
            ["p:a", "p:b", "p:c", "p:d"],
            quarantine=[("p:b", 1)],
            conflicts=["p:d"],
        )
        self.assertEqual(self.held_keys(document), ["p:b", "p:d"])
        self.assertEqual(document["held_program_count"], 2)
        self.assertEqual(document["eligible_program_count"], 2)
        self.assertFalse(document["source_hold_required"])

    def test_e_an_unattributable_record_is_never_silently_dropped(self):
        for missing in (None, "", "p:not-a-known-program", 7):
            with self.subTest(key=missing):
                document = self.eligibility(
                    ["p:a", "p:b"], quarantine=[(missing, 3)]
                )
                # Not attributed to any program, and never discarded either.
                self.assertEqual(document["held_program_count"], 0)
                self.assertEqual(document["unattributable_record_count"], 3)
                self.assertEqual(
                    document["unattributable_reason_counts"],
                    {f"{QUARANTINE_REASON}:{QUARANTINE_SUBREASON}": 3},
                )
                # The undecidable part keeps the whole source on hold.
                self.assertTrue(document["source_hold_required"])

    def test_f_output_is_deterministically_ordered(self):
        keys = ["p:c", "p:a", "p:b"]
        first = self.eligibility(
            keys,
            quarantine=[("p:c", 1), ("p:a", 1)],
            conflicts=["p:b"],
        )
        second = self.eligibility(
            list(reversed(keys)),
            conflicts=["p:b"],
            quarantine=[("p:a", 1), ("p:c", 1)],
        )
        self.assertEqual(first, second)
        self.assertEqual(self.held_keys(first), ["p:a", "p:b", "p:c"])
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )

    def test_g_one_program_may_carry_several_reasons(self):
        document = self.eligibility(
            ["p:a", "p:b"], quarantine=[("p:a", 2)], conflicts=["p:a"]
        )
        self.assertEqual(self.held_keys(document), ["p:a"])
        self.assertEqual(
            document["held_programs"][0]["reason_counts"],
            {
                f"{CONFLICT_REASON}:{CONFLICT_SUBREASON}": 1,
                f"{QUARANTINE_REASON}:{QUARANTINE_SUBREASON}": 2,
            },
        )
        self.assertEqual(document["eligible_program_count"], 1)

    def test_h_too_many_held_programs_keeps_the_whole_source_on_hold(self):
        bound = self.helper.MAX_HELD_PROGRAM_IDENTITIES
        keys = [f"p:{index:05d}" for index in range(bound + 1)]
        document = self.eligibility(
            keys, quarantine=[(key, 1) for key in keys]
        )
        self.assertEqual(document["held_program_count"], bound + 1)
        self.assertEqual(document["held_programs"], [])
        self.assertTrue(document["source_hold_required"])

    def test_duplicate_program_keys_are_refused(self):
        with self.assertRaises(ValueError):
            self.eligibility(["p:a", "p:a"])

    def test_the_parent_refuses_an_inconsistent_helper_answer(self):
        accounting = {"candidate_program_count": 3}
        good = program_eligibility(3, [("p:b", {f"{QUARANTINE_REASON}:{QUARANTINE_SUBREASON}": 1})])
        self.assertEqual(
            shadow._validate_program_eligibility(good, accounting=accounting),
            good,
        )
        for label, mutate in (
            ("counts do not add up", lambda d: d.update(eligible_program_count=3)),
            ("total disagrees", lambda d: d.update(total_program_count=4)),
            ("held rows lie", lambda d: d.update(held_programs=[])),
            ("unsorted", lambda d: d["held_programs"].append(
                {"provider_program_key": "p:a", "reason_counts": {
                    f"{QUARANTINE_REASON}:{QUARANTINE_SUBREASON}": 1}}
            )),
            ("hold flag missing", lambda d: d.update(
                unattributable_record_count=1,
                unattributable_reason_counts={
                    f"{QUARANTINE_REASON}:{QUARANTINE_SUBREASON}": 1},
            )),
            ("reason free hold", lambda d: d["held_programs"][0].update(
                reason_counts={}
            )),
            ("unknown field", lambda d: d.update(extra=1)),
        ):
            with self.subTest(case=label):
                broken = json.loads(json.dumps(good))
                mutate(broken)
                with self.assertRaises(shadow.ShadowError):
                    shadow._validate_program_eligibility(
                        broken, accounting=accounting
                    )

    def test_a_deferred_source_contributes_no_eligibility_at_all(self):
        runner = FakeCurl()
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = shadow.run_shadow(
                evidence_root=parent / "evidence",
                run_id="program-local-active-only",
                process_runner=runner,
                normalizer=EvidenceTests.fake_normalizer,
                temp_parent=parent,
            )
            receipts = [
                json.loads(path.read_text(encoding="utf-8"))
                for path in sorted(final.glob("sources/*/evidence.json"))
            ]
            self.assertEqual(len(receipts), 5)
            self.assertNotIn(
                "hackerone", {row["partition"] for row in receipts}
            )
            for receipt in receipts:
                document = receipt["program_eligibility"]
                self.assertEqual(document["held_program_count"], 0)
                self.assertFalse(document["source_hold_required"])
                self.assertEqual(
                    document["eligible_program_count"],
                    document["total_program_count"],
                )


class DeferredSourceTests(unittest.TestCase):
    """A deferred source stays configured and reviewed but never runs."""

    @staticmethod
    def candidate_normalizer(source, body_path, fetched_at, spool):
        return shadow.NormalizationOutcome(
            shadow.NORMALIZATION_COMPLETE,
            "complete_candidate_validation_only",
            valid_candidate_summary(source),
        )

    def run_once(self, parent, *, runner=None, normalizer=None, sources=None):
        return shadow.run_shadow(
            evidence_root=parent / "evidence",
            run_id="deferred-source-run",
            sources=sources,
            process_runner=runner if runner is not None else FakeCurl(),
            normalizer=normalizer or self.candidate_normalizer,
            temp_parent=parent,
        )

    def test_hackerone_stays_configured_while_deferred(self):
        """The registry must still know HackerOne exists."""

        sources = shadow.load_registry()
        self.assertEqual(len(sources), 6)
        hackerone = next(row for row in sources if row.partition == "hackerone")
        self.assertFalse(hackerone.enabled)
        self.assertEqual(
            hackerone.source_id, "arkadiyt:bounty-targets-data:hackerone"
        )
        self.assertEqual(hackerone.schema_variant, "arkadiyt-hackerone-v2")
        self.assertEqual(
            hackerone.normalization_contract, shadow.CONTRACT_RESULT_V1
        )
        self.assertEqual(hackerone.normalizer_version, shadow.NORMALIZER_VERSION)
        self.assertTrue(hackerone.endpoint.endswith("hackerone_data.json"))
        self.assertIn(
            ("arkadiyt/bounty-targets-data", "hackerone"),
            shadow.EXPECTED_SOURCES,
        )
        active = [row for row in sources if row.enabled]
        self.assertEqual(
            sorted(row.partition for row in active),
            ["bugcrowd", "catalog", "federacy", "intigriti", "yeswehack"],
        )

    def test_deferred_source_is_never_fetched_and_leaves_no_evidence(self):
        runner = FakeCurl()
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = self.run_once(parent, runner=runner)
            self.assertEqual(len(runner.calls), 5)
            endpoints = [call["argv"][-1] for call in runner.calls]
            self.assertTrue(
                all("hackerone_data.json" not in item for item in endpoints)
            )
            manifest = json.loads((final / "run.json").read_text())
            self.assertEqual(manifest["source_count"], 5)
            partitions = {row["partition"] for row in manifest["sources"]}
            self.assertNotIn("hackerone", partitions)
            # No status is invented for it: it is simply absent.
            self.assertEqual(len(list(final.glob("sources/*/evidence.json"))), 5)
            hackerone = next(
                row for row in shadow.load_registry()
                if row.partition == "hackerone"
            )
            self.assertFalse(
                (final / "sources" / hackerone.source_key).exists()
            )

    def test_success_follows_the_active_count_not_a_constant(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = self.run_once(parent)
            manifest = json.loads((final / "run.json").read_text())
            counts = manifest["normalization_status_counts"]
            candidates = (
                counts[shadow.NORMALIZATION_COMPLETE]
                + counts[shadow.NORMALIZATION_INCOMPLETE]
            )
            self.assertEqual(candidates, manifest["source_count"])
            self.assertEqual(self.exit_code_for(manifest), 0)

    def test_one_short_candidate_of_five_is_not_success(self):
        def one_failure(source, body_path, fetched_at, spool):
            if source.partition == "yeswehack":
                return shadow.NormalizationOutcome(
                    shadow.NORMALIZATION_EXECUTION_FAILED, "normalizer_timeout"
                )
            return self.candidate_normalizer(source, body_path, fetched_at, spool)

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = self.run_once(parent, normalizer=one_failure)
            manifest = json.loads((final / "run.json").read_text())
            counts = manifest["normalization_status_counts"]
            candidates = (
                counts[shadow.NORMALIZATION_COMPLETE]
                + counts[shadow.NORMALIZATION_INCOMPLETE]
            )
            self.assertEqual(manifest["source_count"], 5)
            self.assertEqual(candidates, 4)
            self.assertEqual(self.exit_code_for(manifest), 1)

    @staticmethod
    def exit_code_for(manifest):
        """The success rule main() applies, evaluated on a real manifest."""

        counts = manifest["normalization_status_counts"]
        candidates = (
            counts[shadow.NORMALIZATION_COMPLETE]
            + counts[shadow.NORMALIZATION_INCOMPLETE]
        )
        return 0 if candidates == manifest["source_count"] else 1

    def test_an_empty_active_set_fails_closed(self):
        deferred = tuple(
            dataclasses.replace(row, enabled=False)
            for row in shadow.load_registry()
        )
        runner = FakeCurl()
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            with unittest.mock.patch.object(
                shadow, "load_registry", return_value=deferred
            ), self.assertRaisesRegex(
                shadow.ShadowError, "at least one active source"
            ):
                self.run_once(parent, runner=runner)
            self.assertEqual(runner.calls, [])
            self.assertEqual(
                list((parent / "evidence" / "v2" / "runs").iterdir()), []
            )

    def test_a_caller_may_not_flip_the_reviewed_active_decision(self):
        """Active/deferred is the registry's call, not the caller's."""

        enabled = tuple(
            dataclasses.replace(row, enabled=True)
            for row in shadow.load_registry()
        )
        runner = FakeCurl()
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            with self.assertRaisesRegex(
                shadow.ShadowError, "exactly the reviewed sources"
            ):
                self.run_once(parent, runner=runner, sources=enabled)
            self.assertEqual(runner.calls, [])

    def test_enabled_flag_is_validated_and_defaults_to_active(self):
        document = json.loads(
            (ROOT / "provider_shadow_sources.json").read_text(encoding="utf-8")
        )
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "registry.json"

            # Absent means active: the five other rows carry no flag at all.
            self.assertEqual(
                sum(1 for row in document["sources"] if "enabled" in row), 1
            )

            for row in document["sources"]:
                row.pop("enabled", None)
            path.write_text(json.dumps(document), encoding="utf-8")
            self.assertTrue(all(row.enabled for row in shadow.load_registry(path)))

            for row in document["sources"]:
                row["enabled"] = "false"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(shadow.ShadowError, "enabled flag"):
                shadow.load_registry(path)

            for row in document["sources"]:
                row.pop("enabled")
                row["unreviewed"] = "value"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(shadow.ShadowError, "contract changed"):
                shadow.load_registry(path)


class PortableToolkitRootTests(unittest.TestCase):
    """BB_TOOLKIT_ROOT moves where the release is, never what is accepted."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="bb-portable-root.")
        self.parent = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_unset_environment_keeps_the_legacy_developer_root(self):
        # Both halves must observe the same unset environment; a deployment
        # that exports BB_TOOLKIT_ROOT must not decide what this test sees.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                shadow.resolve_toolkit_root(), Path("/home/mich45/bb-toolkit")
            )
            environment = shadow._minimal_environment(python=True)
        self.assertNotIn("BB_TOOLKIT_ROOT", environment)

    def test_validated_root_is_the_only_variable_added_for_children(self):
        release = self.parent / "release"
        release.mkdir(mode=0o700)
        with unittest.mock.patch.dict(
            os.environ,
            {"BB_TOOLKIT_ROOT": str(release), "UNRELATED_SECRET": "must-not-leak"},
            clear=False,
        ):
            self.assertEqual(shadow.resolve_toolkit_root(), release)
            environment = shadow._minimal_environment(python=True)
        self.assertEqual(environment["BB_TOOLKIT_ROOT"], str(release))
        self.assertNotIn("UNRELATED_SECRET", environment)
        self.assertEqual(
            set(environment),
            {
                "BB_TOOLKIT_ROOT",
                "LANG",
                "LC_ALL",
                "PATH",
                "PYTHONDONTWRITEBYTECODE",
                "PYTHONIOENCODING",
                "PYTHONNOUSERSITE",
            },
        )

    def test_invalid_root_is_refused_before_any_request(self):
        release = self.parent / "release"
        release.mkdir(mode=0o700)
        link = self.parent / "current"
        link.symlink_to(release, target_is_directory=True)
        regular = self.parent / "file"
        regular.write_text("", encoding="utf-8")

        class NeverRuns:
            def __init__(self):
                self.calls = 0

            def __call__(self, *_args, **_kwargs):
                self.calls += 1
                raise AssertionError("no process may run with an invalid root")

        for label, value in {
            "relative": "release",
            "nonexistent": str(self.parent / "absent"),
            "symlink": str(link),
            "regular-file": str(regular),
        }.items():
            with self.subTest(case=label), unittest.mock.patch.dict(
                os.environ, {"BB_TOOLKIT_ROOT": value}, clear=False
            ):
                runner = NeverRuns()
                with self.assertRaises(shadow.ToolkitError):
                    shadow.resolve_toolkit_root()
                with self.assertRaises(shadow.ToolkitError):
                    shadow.verify_toolkit_pin()
                with self.assertRaises(shadow.ShadowError):
                    shadow.verify_normalization_tools()
                with self.assertRaises(shadow.ShadowError):
                    shadow.run_shadow(
                        evidence_root=self.parent / "evidence",
                        run_id="invalid-root",
                        process_runner=runner,
                    )
                self.assertEqual(runner.calls, 0)

    def test_both_git_call_sites_trust_exactly_the_resolved_toolkit_root(self):
        """Two independent call sites run git; both must trust only the pin."""

        root = shadow.resolve_toolkit_root().resolve()
        calls = []

        class Completed:
            returncode = 0
            stderr = ""

            def __init__(self, stdout=""):
                self.stdout = stdout

        def fake_run(argv, **_kwargs):
            calls.append(list(argv))
            if "--show-toplevel" in argv:
                return Completed(f"{root}\n")
            if "HEAD" in argv:
                return Completed(f"{shadow.TOOLKIT_HEAD}\n")
            return Completed("")

        with unittest.mock.patch.object(shadow.subprocess, "run", fake_run):
            shadow.verify_toolkit_pin()

        self.assertGreaterEqual(len(calls), 3)
        for argv in calls:
            self.assertEqual(argv[:5], [
                str(shadow.GIT), "-c", f"safe.directory={root}", "-C", str(root)
            ])
            self.assertNotIn("safe.directory=*", argv)

        # Source-level guard for both production call sites at once.
        for name in ("provider_shadow.py", "provider_observation_store.py"):
            with self.subTest(module=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                self.assertIn('"-c",', text)
                self.assertIn('f"safe.directory={', text)
                self.assertNotIn("safe.directory=*", text)

    def test_every_production_consumer_shares_one_resolution_contract(self):
        sources = {
            name: (ROOT / name).read_text(encoding="utf-8")
            for name in (
                "provider_shadow.py",
                "provider_shadow_store_observation.py",
                "provider_observation_store.py",
                "provider_observation_gc.py",
                "provider_shadow_result_receipt.py",
            )
        }
        for name, text in sources.items():
            with self.subTest(module=name):
                self.assertNotIn("/home/mich45/bb-github/bb-monitor", text)
                if name == "provider_observation_store.py":
                    # The single legacy fallback lives here and nowhere else.
                    self.assertEqual(text.count("/home/mich45/bb-toolkit"), 1)
                else:
                    self.assertNotIn("/home/mich45", text)
                self.assertIn("resolve_toolkit_root", text)


class ProcessBoundaryTests(unittest.TestCase):
    def run_process(self, script, *, timeout=2, stdout_limit=4096, stderr_limit=4096):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outcome = shadow.run_bounded_process(
                argv=["/usr/bin/python3", "-I", "-c", script],
                stdout_path=root / "stdout",
                stderr_path=root / "stderr",
                timeout_seconds=timeout,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
                environment=shadow._minimal_environment(python=True),
                cwd=root,
            )
        return outcome

    def test_process_timeout_is_actually_enforced(self):
        started = time.monotonic()
        outcome = self.run_process(
            "import time; time.sleep(10)", timeout=0.1
        )
        self.assertTrue(outcome.timed_out)
        self.assertLess(time.monotonic() - started, 2)

    def test_stdout_and_stderr_limits_are_actually_enforced(self):
        stdout = self.run_process(
            "import sys; sys.stdout.write('x' * 100000)", stdout_limit=128
        )
        stderr = self.run_process(
            "import sys; sys.stderr.write('x' * 100000)", stderr_limit=128
        )
        self.assertTrue(stdout.stdout_too_large)
        self.assertTrue(stderr.stderr_too_large)

    def test_curl_capability_is_pinned_before_transport(self):
        self.assertGreaterEqual(
            shadow.verify_curl_capability(), shadow.MINIMUM_CURL_VERSION
        )
        calls = []

        def old_curl(argv, **kwargs):
            calls.append((argv, kwargs))
            return subprocess.CompletedProcess(
                argv,
                0,
                stdout=b"curl 8.3.0 fixture\n",
                stderr=b"",
            )

        with self.assertRaisesRegex(shadow.ShadowError, "too old"):
            shadow.verify_curl_capability(old_curl)
        self.assertEqual(
            calls[0][0], [str(shadow.resolve_curl_path()), "--version"]
        )
        self.assertEqual(
            set(calls[0][1]["env"]), {"LANG", "LC_ALL", "PATH"}
        )


class NormalizerTests(unittest.TestCase):
    def invoke(self, runner, *, mutate=None, body=None):
        source = next(
            item for item in shadow.load_registry()
            if item.partition == "catalog"
        )
        fetched_at = "2026-08-08T10:00:00.000Z"
        raw = body if body is not None else (FIXTURES / "valid.json").read_bytes()
        if runner is None:
            snapshot = valid_snapshot(source, raw, fetched_at)
            if mutate is not None:
                mutate(snapshot)
            runner = FakeNormalizerProcess(canonical(snapshot).encode("utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body_path = root / "body.json"
            body_path.write_bytes(raw)
            result = shadow.normalize_body(
                source,
                body_path,
                fetched_at,
                root,
                process_runner=runner,
            )
            calls = list(runner.calls)
        return result, calls

    def test_isolated_fixed_python_and_sanitized_environment(self):
        # What a deployment with no overrides set passes on, asserted without
        # a normalizer run: clearing the environment around invoke() would
        # send resolve_toolkit_root() to the legacy developer path, which only
        # exists on a developer machine.
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                set(shadow._minimal_environment(python=True)),
                {
                    "LANG",
                    "LC_ALL",
                    "PATH",
                    "PYTHONDONTWRITEBYTECODE",
                    "PYTHONIOENCODING",
                    "PYTHONNOUSERSITE",
                },
            )
        result, calls = self.invoke(None)
        self.assertEqual(
            result.normalization_status, shadow.NORMALIZATION_COMPLETE
        )
        self.assertEqual(
            result.reason_code, "complete_candidate_validation_only"
        )
        self.assertIsNone(result.reject_code)
        self.assertIsNone(result.reject_subreason)
        self.assertEqual(len(calls), 1)
        argv = calls[0]["argv"]
        self.assertEqual(argv[:3], ["/usr/bin/python3", "-I", "-B"])
        self.assertNotIn("--provider-revision", argv)
        environment = calls[0]["environment"]
        self.assertNotIn("PYTHONPATH", environment)
        self.assertNotIn("HOME", environment)
        self.assertNotIn("GITHUB_TOKEN", environment)
        self.assertNotIn("TELEGRAM_BOT_TOKEN", environment)
        expected = {
            "LANG",
            "LC_ALL",
            "PATH",
            "PYTHONDONTWRITEBYTECODE",
            "PYTHONIOENCODING",
            "PYTHONNOUSERSITE",
        }
        if os.environ.get("BB_TOOLKIT_ROOT") is not None:
            # A deployment that pins the release passes exactly that on, and
            # test_validated_root_is_the_only_variable_added_for_children
            # pins the value; nothing else may ever be added here.
            expected.add("BB_TOOLKIT_ROOT")
        self.assertEqual(set(environment), expected)

    def test_exit_1_2_and_non_format_exit_3_are_rejected(self):
        for code in (1, 2, 3):
            with self.subTest(code=code):
                runner = FakeNormalizerProcess(
                    returncode=code,
                    stderr=b"BLOCKED: malformed or usage error\n",
                )
                result, _ = self.invoke(runner)
                expected_status = (
                    shadow.NORMALIZATION_REJECTED
                    if code == 3
                    else shadow.NORMALIZATION_EXECUTION_FAILED
                )
                self.assertEqual(result.normalization_status, expected_status)
                expected = "normalizer_rejected" if code == 3 else "normalizer_execution_failed"
                self.assertEqual(result.reason_code, expected)
                self.assertIsNone(result.reject_code)
                self.assertIsNone(result.reject_subreason)

    def test_only_explicit_pinned_format_drift_gets_format_drift(self):
        runner = FakeNormalizerProcess(
            returncode=3,
            stderr=shadow.FORMAT_DRIFT_STDERR.encode("utf-8"),
        )
        result, _ = self.invoke(runner)
        self.assertEqual(
            result.normalization_status, shadow.NORMALIZATION_FORMAT_DRIFT
        )
        self.assertEqual(result.reason_code, "provider_format_drift")
        self.assertIsNone(result.reject_code)
        self.assertIsNone(result.reject_subreason)

    def test_closed_reject_top_level_and_compatible_subreason_are_preserved(self):
        cases = (
            (
                "provider_metadata_rejected",
                None,
            ),
            (
                "provider_scope_membership_conflict",
                "in_out_conflict",
            ),
            (
                "provider_target_canonicalization_rejected",
                "invalid_dns_host",
            ),
            (
                "provider_program_identity_collision",
                "duplicate_provider_program_key",
            ),
            (
                "provider_contract_rejected",
                None,
            ),
        )
        for reason_code, subreason in cases:
            suffix = "" if subreason is None else f";{subreason}"
            runner = FakeNormalizerProcess(
                returncode=3,
                stderr=(
                    f"BLOCKED_CODE: {reason_code}{suffix}\n"
                ).encode("utf-8"),
            )
            with self.subTest(reason_code=reason_code, subreason=subreason):
                result, _ = self.invoke(runner)
                self.assertEqual(
                    result.normalization_status, shadow.NORMALIZATION_REJECTED
                )
                self.assertEqual(result.reason_code, "normalizer_rejected")
                self.assertEqual(result.reject_code, reason_code)
                self.assertEqual(result.reject_subreason, subreason)

    def test_closed_reject_protocol_allowlist_is_exact(self):
        self.assertEqual(
            shadow.CLOSED_REJECT_SUBREASONS,
            {
                "provider_target_canonicalization_rejected": frozenset(
                    {
                        "url_scheme_missing",
                        "invalid_dns_host",
                        "invalid_host_label",
                        "invalid_url_host",
                        "url_fragment_rejected",
                        "unsupported_target_representation",
                    }
                ),
                "provider_scope_membership_conflict": frozenset(
                    {"in_out_conflict"}
                ),
                "provider_program_identity_collision": frozenset(
                    {"duplicate_provider_program_key"}
                ),
                "provider_metadata_rejected": frozenset(
                    {"metadata_too_long", "metadata_control_rejected"}
                ),
                "provider_contract_rejected": frozenset(),
            },
        )

    def test_invalid_or_nonexact_exit_three_protocol_is_not_published(self):
        marker = "RAW_SECRET_MARKER"
        invalid = (
            "BLOCKED_CODE: unknown_code\n",
            "BLOCKED_CODE: dynamic-value\n",
            "BLOCKED_CODE: provider_metadata_rejected;in_out_conflict\n",
            "BLOCKED_CODE: provider_scope_membership_conflict;invalid_dns_host\n",
            "BLOCKED_CODE: provider_contract_rejected;in_out_conflict\n",
            "BLOCKED_CODE: provider_scope_membership_conflict;in_out_conflict;extra\n",
            "BLOCKED_CODE:  provider_contract_rejected\n",
            "BLOCKED_CODE: provider_contract_rejected \n",
            "BLOCKED_CODE: provider_contract_rejected\r\n",
            "BLOCKED_CODE: provider_contract_rejected\nadditional provider text\n",
            f"BLOCKED_CODE: provider_contract_rejected;{marker}\n",
            "BLOCKED: FORMAT_DRIFT: provider dynamic text\n",
        )
        for stderr in invalid:
            with self.subTest(stderr=stderr):
                result, _ = self.invoke(
                    FakeNormalizerProcess(
                        returncode=3,
                        stderr=stderr.encode("utf-8"),
                    )
                )
                self.assertEqual(
                    result.normalization_status, shadow.NORMALIZATION_REJECTED
                )
                self.assertEqual(result.reason_code, "normalizer_rejected")
                self.assertIsNone(result.reject_code)
                self.assertIsNone(result.reject_subreason)
                self.assertNotIn(marker, repr(result))

    def test_runtime_failure_cannot_become_structured_reject(self):
        runner = FakeNormalizerProcess(
            returncode=1,
            stderr=(
                "BLOCKED_CODE: provider_scope_membership_conflict;"
                "in_out_conflict\n"
            ).encode("utf-8"),
        )
        result, _ = self.invoke(runner)
        self.assertEqual(
            result.normalization_status, shadow.NORMALIZATION_EXECUTION_FAILED
        )
        self.assertEqual(result.reason_code, "normalizer_execution_failed")
        self.assertIsNone(result.reject_code)
        self.assertIsNone(result.reject_subreason)

    def test_timeout_spawn_and_oversized_output_are_rejected(self):
        cases = (
            (FakeNormalizerProcess(timed_out=True), "normalizer_timeout"),
            (FakeNormalizerProcess(spawn_failed=True), "normalizer_execution_failed"),
            (FakeNormalizerProcess(stdout_too_large=True), "normalizer_output_too_large"),
            (FakeNormalizerProcess(stderr_too_large=True), "normalizer_output_too_large"),
        )
        for runner, reason in cases:
            with self.subTest(reason=reason):
                result, _ = self.invoke(runner)
                self.assertEqual(
                    result.normalization_status,
                    shadow.NORMALIZATION_EXECUTION_FAILED,
                )
                self.assertEqual(result.reason_code, reason)

    def test_api_cannot_raise_normalizer_bounds(self):
        source = shadow.load_registry()[0]
        fetched_at = "2026-08-08T10:00:00.000Z"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            body = root / "body.json"
            body.write_bytes((FIXTURES / "valid.json").read_bytes())
            for kwargs in (
                {"timeout_seconds": shadow.NORMALIZER_TIMEOUT_SECONDS + 1},
                {"stdout_limit": shadow.MAX_NORMALIZER_STDOUT_BYTES + 1},
                {"stderr_limit": shadow.MAX_NORMALIZER_STDERR_BYTES + 1},
            ):
                with self.subTest(kwargs=kwargs), self.assertRaises(shadow.ShadowError):
                    shadow.normalize_body(
                        source,
                        body,
                        fetched_at,
                        root,
                        process_runner=FakeNormalizerProcess(),
                        **kwargs,
                    )

    def test_malformed_stdout_is_rejected(self):
        for payload in (b"", b"{", b"[]", b'{"duplicate":1,"duplicate":2}'):
            with self.subTest(payload=payload):
                result, _ = self.invoke(FakeNormalizerProcess(payload))
                self.assertEqual(
                    result.normalization_status,
                    shadow.NORMALIZATION_EXECUTION_FAILED,
                )
                self.assertEqual(result.reason_code, "normalizer_output_mismatch")

    def test_identity_and_contract_mismatches_are_rejected(self):
        mutations = (
            lambda row: row.__setitem__("provider", "wrong/provider"),
            lambda row: row.__setitem__("source_id", "wrong:source"),
            lambda row: row.__setitem__("partition", "wrong"),
            lambda row: row.__setitem__("schema_variant", "wrong-v1"),
            lambda row: row.__setitem__("normalizer_version", "wrong-v1"),
            lambda row: row.__setitem__("trust_class", "trusted"),
            lambda row: row.__setitem__("semantics", "program_scope"),
            lambda row: row.__setitem__("raw_sha256", "0" * 64),
            lambda row: row.__setitem__("program_count", 7),
            lambda row: row.__setitem__("scope_record_count", 7),
        )
        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                result, _ = self.invoke(None, mutate=mutation)
                self.assertEqual(
                    result.normalization_status,
                    shadow.NORMALIZATION_EXECUTION_FAILED,
                )
                self.assertEqual(result.reason_code, "normalizer_output_mismatch")

    def test_derived_asset_and_scope_counts_are_rechecked(self):
        def mutate(snapshot):
            snapshot["records"] = [
                {"asset_type": "host", "scope_status": "in_scope"}
            ]
            snapshot["scope_record_count"] = 1
            snapshot["asset_type_counts"]["host"] = 0
            snapshot["scope_status_counts"]["in_scope"] = 1

        result, _ = self.invoke(None, mutate=mutate)
        self.assertEqual(
            result.normalization_status,
            shadow.NORMALIZATION_EXECUTION_FAILED,
        )


class EvidenceTests(unittest.TestCase):
    RAW_MARKER = "RAW_BODY_SECRET_MARKER"
    STDERR_MARKER = "STDERR_SECRET_MARKER"

    @staticmethod
    def fake_normalizer(source, body_path, fetched_at, spool):
        return shadow.NormalizationOutcome(
            shadow.NORMALIZATION_COMPLETE,
            "complete_candidate_validation_only",
            valid_candidate_summary(source),
        )

    def protected_hashes(self):
        paths = (
            ROOT / "monitor.sh",
            ROOT / ".github" / "workflows" / "bb-monitor.yml",
            ROOT / "program_lifecycle.py",
            ROOT / "emit_onboarding_events.py",
        )
        return {
            path: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in paths
        }, tree_digest(ROOT / "state")

    def test_summary_only_atomic_run_and_production_isolation(self):
        before_files, before_state = self.protected_hashes()
        runner = FakeCurl(
            body=(f'{{"fixture":"{self.RAW_MARKER}"}}').encode("utf-8"),
            stderr=self.STDERR_MARKER.encode("utf-8"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            evidence_root = parent / "evidence"
            final = shadow.run_shadow(
                evidence_root=evidence_root,
                run_id="offline-six",
                process_runner=runner,
                normalizer=self.fake_normalizer,
                temp_parent=parent,
            )
            self.assertEqual(len(runner.calls), 5)
            self.assertEqual(stat_mode(evidence_root), 0o700)
            self.assertTrue(
                all(call["body_mode_before_transfer"] == 0o600 for call in runner.calls)
            )
            self.assertTrue(
                all(call["temp_dir_mode"] == 0o700 for call in runner.calls)
            )
            manifest = json.loads((final / "run.json").read_text())
            self.assertEqual(stat_mode(final), 0o700)
            self.assertEqual(stat_mode(final / "run.json"), 0o600)
            self.assertEqual(manifest["source_count"], 5)
            self.assertEqual(manifest["run_manifest_version"], 2)
            self.assertEqual(manifest["transport_status_counts"]["FETCHED"], 5)
            self.assertEqual(
                manifest["normalization_status_counts"]["COMPLETE_CANDIDATE"],
                5,
            )
            self.assertEqual(
                manifest["decision_status_counts"]["NOT_EVALUATED"], 5
            )
            self.assertEqual(manifest["reject_code_counts"], {})
            self.assertEqual(manifest["reject_subreason_counts"], {})
            self.assertEqual(
                manifest["upstream_normalization_status_counts"]["arkadiyt"]
                ["COMPLETE_CANDIDATE"],
                4,
            )
            self.assertEqual(
                manifest["upstream_normalization_status_counts"]
                ["projectdiscovery"]["COMPLETE_CANDIDATE"],
                1,
            )
            self.assertEqual(manifest["total_quarantine_record_count"], 0)
            self.assertEqual(manifest["total_conflict_group_count"], 0)
            self.assertEqual(
                {row["upstream_id"] for row in manifest["sources"]},
                {"arkadiyt", "projectdiscovery"},
            )
            receipts = sorted(final.glob("sources/*/evidence.json"))
            self.assertEqual(len(receipts), 5)
            for path in receipts:
                self.assertEqual(stat_mode(path), 0o600)
                self.assertEqual(stat_mode(path.parent), 0o700)
                data = path.read_text(encoding="utf-8")
                receipt = json.loads(data)
                self.assertEqual(set(receipt), shadow.RECEIPT_FIELDS)
                self.assertEqual(receipt["evidence_schema_version"], 2)
                self.assertEqual(receipt["transport_status"], "FETCHED")
                self.assertEqual(
                    receipt["normalization_status"], "COMPLETE_CANDIDATE"
                )
                self.assertEqual(receipt["decision_status"], "NOT_EVALUATED")
                self.assertTrue(receipt["completeness"])
                self.assertEqual(
                    receipt["reason_code"],
                    "complete_candidate_validation_only",
                )
                self.assertIsNone(receipt["reject_code"])
                self.assertIsNone(receipt["reject_subreason"])
                self.assertIn(receipt["upstream_id"], {"arkadiyt", "projectdiscovery"})
                self.assertEqual(receipt["logical_provider"], receipt["partition"])
                self.assertNotIn(self.RAW_MARKER, data)
                self.assertNotIn(self.STDERR_MARKER, data)
                self.assertNotIn("GITHUB_TOKEN", data)
                self.assertNotIn("TELEGRAM", data.upper())
                self.assertNotIn("records", receipt)
                self.assertNotIn("programs", receipt)
                self.assertNotIn("raw_value", data)
                self.assertNotIn("provider_provenance", data)
            self.assertEqual(list((evidence_root / "v2" / "runs").glob(".*")), [])
            self.assertEqual(list(evidence_root.rglob("*.tmp")), [])
            self.assertFalse(any(path.name == "body.json" for path in parent.rglob("*")))

        after_files, after_state = self.protected_hashes()
        self.assertEqual(before_files, after_files)
        self.assertEqual(before_state, after_state)

    def test_structured_reject_evidence_and_run_counts_are_deterministic(self):
        rejects = {
            "bugcrowd": (
                "provider_target_canonicalization_rejected",
                "invalid_dns_host",
            ),
            "federacy": ("provider_metadata_rejected", None),
            "hackerone": (
                "provider_scope_membership_conflict",
                "in_out_conflict",
            ),
            "intigriti": (
                "provider_target_canonicalization_rejected",
                "invalid_dns_host",
            ),
            "yeswehack": ("provider_contract_rejected", None),
        }

        def structured_normalizer(source, body_path, fetched_at, spool):
            if source.partition == "catalog":
                return self.fake_normalizer(
                    source, body_path, fetched_at, spool
                )
            reject_code, reject_subreason = rejects[source.partition]
            return shadow.NormalizationOutcome(
                shadow.NORMALIZATION_REJECTED,
                "normalizer_rejected",
                reject_code=reject_code,
                reject_subreason=reject_subreason,
            )

        manifests = []
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            sources = shadow.load_registry()
            for run_id, selected in (
                ("structured-forward", sources),
                ("structured-reverse", tuple(reversed(sources))),
            ):
                final = shadow.run_shadow(
                    evidence_root=parent / run_id,
                    run_id=run_id,
                    sources=selected,
                    process_runner=FakeCurl(),
                    normalizer=structured_normalizer,
                    temp_parent=parent,
                )
                manifest_text = (final / "run.json").read_text(
                    encoding="utf-8"
                )
                manifest = json.loads(manifest_text)
                manifests.append(manifest)
                self.assertNotIn(self.RAW_MARKER, manifest_text)
                self.assertNotIn(self.STDERR_MARKER, manifest_text)
                for row in manifest["sources"]:
                    receipt_text = (
                        final / row["evidence"]
                    ).read_text(encoding="utf-8")
                    receipt = json.loads(receipt_text)
                    self.assertEqual(row["reject_code"], receipt["reject_code"])
                    self.assertEqual(
                        row["reject_subreason"],
                        receipt["reject_subreason"],
                    )

        expected_codes = {
            "provider_contract_rejected": 1,
            "provider_metadata_rejected": 1,
            "provider_target_canonicalization_rejected": 2,
        }
        expected_subreasons = {
            "provider_target_canonicalization_rejected:invalid_dns_host": 2,
        }
        for manifest in manifests:
            self.assertEqual(manifest["reject_code_counts"], expected_codes)
            self.assertEqual(
                manifest["reject_subreason_counts"], expected_subreasons
            )
            self.assertEqual(
                list(manifest["reject_code_counts"]), sorted(expected_codes)
            )
            self.assertEqual(
                list(manifest["reject_subreason_counts"]),
                sorted(expected_subreasons),
            )
        self.assertEqual(
            manifests[0]["reject_code_counts"],
            manifests[1]["reject_code_counts"],
        )
        self.assertEqual(
            manifests[0]["reject_subreason_counts"],
            manifests[1]["reject_subreason_counts"],
        )

    def test_arbitrary_stderr_never_reaches_receipts_or_manifest(self):
        marker = f"{self.STDERR_MARKER}_{self.RAW_MARKER}"

        def invalid_protocol(source, body_path, fetched_at, spool):
            return shadow.normalize_body(
                source,
                body_path,
                fetched_at,
                spool,
                process_runner=FakeNormalizerProcess(
                    returncode=3,
                    stderr=(
                        "BLOCKED_CODE: provider_contract_rejected\n"
                        f"{marker}\n"
                    ).encode("utf-8"),
                ),
            )

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = shadow.run_shadow(
                evidence_root=parent / "evidence",
                run_id="invalid-stderr",
                process_runner=FakeCurl(
                    body=marker.encode("utf-8"),
                    stderr=marker.encode("utf-8"),
                ),
                normalizer=invalid_protocol,
                temp_parent=parent,
            )
            for path in final.rglob("*.json"):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(marker, text)
            manifest = json.loads((final / "run.json").read_text())
            self.assertEqual(manifest["reject_code_counts"], {})
            self.assertEqual(manifest["reject_subreason_counts"], {})
            for row in manifest["sources"]:
                self.assertIsNone(row["reject_code"])
                self.assertIsNone(row["reject_subreason"])

    def test_receipt_reject_protocol_validation_is_fail_closed(self):
        source = shadow.load_registry()[0]
        invalid_pairs = (
            ("unknown_code", None),
            ("provider_metadata_rejected", "in_out_conflict"),
            ("provider_contract_rejected", "in_out_conflict"),
            (None, "in_out_conflict"),
        )
        for reject_code, reject_subreason in invalid_pairs:
            receipt = shadow._receipt_base(source)
            receipt.update(
                {
                    "transport_status": shadow.TRANSPORT_FETCHED,
                    "normalization_status": shadow.NORMALIZATION_REJECTED,
                    "reason_code": "normalizer_rejected",
                    "reject_code": reject_code,
                    "reject_subreason": reject_subreason,
                }
            )
            with self.subTest(
                reject_code=reject_code,
                reject_subreason=reject_subreason,
            ), self.assertRaises(shadow.ShadowError):
                shadow.validate_receipt(receipt, source=source)

    def test_one_arkadiyt_partition_failure_is_correlated_without_fallback(self):
        class PartitionFailure(FakeCurl):
            def __call__(self, **kwargs):
                endpoint = kwargs["argv"][-1]
                self.http_code = 500 if "bugcrowd_data.json" in endpoint else 200
                return super().__call__(**kwargs)

        runner = PartitionFailure()
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            final = shadow.run_shadow(
                evidence_root=parent / "evidence",
                run_id="one-arkadiyt-failure",
                process_runner=runner,
                normalizer=self.fake_normalizer,
                temp_parent=parent,
            )
            manifest = json.loads((final / "run.json").read_text())
            arkadiyt_transport = manifest[
                "upstream_transport_status_counts"
            ]["arkadiyt"]
            arkadiyt_normalization = manifest[
                "upstream_normalization_status_counts"
            ]["arkadiyt"]
            self.assertEqual(arkadiyt_transport["SOURCE_UNAVAILABLE"], 1)
            self.assertEqual(arkadiyt_transport["FETCHED"], 3)
            self.assertEqual(
                arkadiyt_normalization["COMPLETE_CANDIDATE"], 3
            )
            self.assertEqual(arkadiyt_normalization["NOT_RUN"], 1)
            self.assertEqual(
                manifest["upstream_normalization_status_counts"]
                ["projectdiscovery"]["COMPLETE_CANDIDATE"],
                1,
            )
            self.assertEqual(len(runner.calls), 5)
            failed = next(
                row for row in manifest["sources"]
                if row["logical_provider"] == "bugcrowd"
            )
            self.assertEqual(failed["upstream_id"], "arkadiyt")
            self.assertEqual(
                failed["transport_status"], "SOURCE_UNAVAILABLE"
            )
            self.assertEqual(failed["normalization_status"], "NOT_RUN")
            self.assertIsNone(failed["reject_code"])
            self.assertIsNone(failed["reject_subreason"])
            receipt = json.loads(
                (final / failed["evidence"]).read_text(encoding="utf-8")
            )
            self.assertIsNone(receipt["reject_code"])
            self.assertIsNone(receipt["reject_subreason"])

    def test_failure_does_not_publish_partial_run(self):
        calls = {"count": 0}

        def fail_on_third(source, body_path, fetched_at, spool):
            calls["count"] += 1
            if calls["count"] == 3:
                raise RuntimeError("injected atomicity failure")
            return self.fake_normalizer(source, body_path, fetched_at, spool)

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = parent / "evidence"
            with self.assertRaisesRegex(RuntimeError, "atomicity"):
                shadow.run_shadow(
                    evidence_root=root,
                    run_id="must-not-publish",
                    process_runner=FakeCurl(),
                    normalizer=fail_on_third,
                    temp_parent=parent,
                )
            runs = root / "v2" / "runs"
            self.assertFalse((runs / "must-not-publish").exists())
            self.assertEqual(list(runs.iterdir()), [])

    def test_code_has_no_production_integration_path(self):
        text = (ROOT / "provider_shadow.py").read_text(encoding="utf-8").lower()
        self.assertNotIn("telegram", text)
        self.assertNotIn("emit_onboarding", text)
        self.assertNotIn("program_lifecycle", text)
        self.assertNotIn("state/assets", text)
        self.assertNotIn("state/wildcards", text)
        self.assertNotIn("recon", text)
        self.assertNotIn("baseline_no_prior_snapshot", text)
        self.assertNotIn("accepted", text)
        self.assertIn("complete_candidate_validation_only", text)

    def test_temp_and_evidence_paths_must_be_disjoint_from_repositories(self):
        for path in (ROOT / "shadow", shadow.resolve_toolkit_root() / "shadow"):
            with self.subTest(path=path), self.assertRaises(shadow.ShadowError):
                shadow._assert_disjoint(path)


def stat_mode(path: Path) -> int:
    return path.stat().st_mode & 0o777


def main() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    print(stream.getvalue(), end="")
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"provider_shadow_unit_tests={result.testsRun}")
    print("network=ZERO")
    print("production_state_mutations=ZERO")
    print("PROVIDER-SHADOW-TESTS-OK")


if __name__ == "__main__":
    main()
