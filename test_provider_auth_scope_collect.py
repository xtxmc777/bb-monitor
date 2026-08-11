#!/usr/bin/env python3

"""Offline tests for the authenticated Bugcrowd scope collector (AUTH-1A).

No test here reaches the network. `BB_CURL_PATH` points at a stub written
per test, which decides its response from the UUID in the URL it is given,
so every transport shape is exercised against the real argv the collector
builds rather than against a mocked function.
"""

import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
TOOLKIT_ROOT = Path(os.environ.get("BB_TOOLKIT_ROOT", "/home/mich45/bb-toolkit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_auth_scope_collect as collector  # noqa: E402


def _helper_toolkit_head():
    path = ROOT / "provider_shadow_store_observation.py"
    spec = importlib.util.spec_from_file_location("_helper_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.TOOLKIT_HEAD


TOOLKIT_HEAD = _helper_toolkit_head()
RUN_ID = "2026-08-11T12-00-00Z"
FETCHED_AT = "2026-08-11T12:00:00Z"

OK_UUID = "11111111-1111-4111-8111-111111111111"
UNAUTHORIZED_UUID = "22222222-2222-4222-8222-222222222222"
FORBIDDEN_UUID = "33333333-3333-4333-8333-333333333333"
MISSING_UUID = "44444444-4444-4444-8444-444444444444"
LOGIN_UUID = "55555555-5555-4555-8555-555555555555"
HUGE_UUID = "66666666-6666-4666-8666-666666666666"
GARBAGE_UUID = "77777777-7777-4777-8777-777777777777"
DEEP_UUID = "88888888-8888-4888-8888-888888888888"

# The one value that must never appear in any output this module produces.
SESSION_MARKER = "SESSIONVALUEMUSTNEVERAPPEAR"

BRIEF = {
    "data": {
        "scope": [
            {
                "id": "aaaa1111-1111-4111-8111-111111111111",
                "name": "In scope",
                "inScope": True,
                "targets": [
                    {
                        "id": "bbbb1111-1111-4111-8111-111111111111",
                        "uri": None,
                        "name": "*.collector-test.example",
                        "category": "Website",
                        "ipAddress": None,
                        "description": "Wildcard.",
                        "engagementBriefTargetGroupTarget": {
                            "id": "cccc1111-1111-4111-8111-111111111111"
                        },
                        "sortOrder": 1,
                    }
                ],
            },
            {
                "id": "aaaa2222-2222-4222-8222-222222222222",
                "name": "Out of Scope",
                "inScope": False,
                "targets": [
                    {
                        "id": "bbbb2222-2222-4222-8222-222222222222",
                        "uri": None,
                        "name": "legacy.collector-test.example",
                        "category": "Website",
                        "ipAddress": None,
                        "description": "Excluded.",
                        "engagementBriefTargetGroupTarget": {
                            "id": "cccc2222-2222-4222-8222-222222222222"
                        },
                        "sortOrder": 1,
                    }
                ],
            },
        ]
    }
}

CURL_STUB = '''#!/usr/bin/env python3
"""Offline curl stand-in. The UUID in the URL selects the response."""

import json
import sys

RESPONSES = {
    "%(ok)s": (200, json.dumps(%(brief)s)),
    "%(unauthorized)s": (401, '{"error":"unauthorized"}'),
    "%(forbidden)s": (403, '{"error":"forbidden"}'),
    "%(missing)s": (404, '{"error":"not found"}'),
    "%(login)s": (302, "<!doctype html><html><body>Sign in</body></html>"),
    "%(huge)s": (200, "x" * (9 * 1024 * 1024)),
    "%(garbage)s": (200, "this is not json at all"),
    # Valid UTF-8, valid JSON grammar, not HTML, far under the size bound —
    # and deep enough that a recursive parser gives up on it.
    "%(deep)s": (200, "[" * 200000 + "]" * 200000),
}


def main():
    argv = sys.argv[1:]
    url = argv[-1]
    output = argv[argv.index("--output") + 1]
    uuid = url.rsplit("/", 1)[-1].removesuffix(".json")
    status, body = RESPONSES.get(uuid, (500, ""))
    encoded = body.encode("utf-8")

    if "--max-filesize" in argv:
        limit = int(argv[argv.index("--max-filesize") + 1])

        if len(encoded) > limit:
            # What curl does: refuse the transfer, exit 63.
            with open(output, "wb"):
                pass

            sys.stdout.write("%%03d" %% status)

            return 63

    with open(output, "wb") as handle:
        handle.write(encoded)

    sys.stdout.write("%%03d" %% status)

    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def write_curl_stub(directory):
    path = Path(directory) / "curl-stub.py"
    path.write_text(
        CURL_STUB
        % {
            "ok": OK_UUID,
            "unauthorized": UNAUTHORIZED_UUID,
            "forbidden": FORBIDDEN_UUID,
            "missing": MISSING_UUID,
            "login": LOGIN_UUID,
            "huge": HUGE_UUID,
            "garbage": GARBAGE_UUID,
            "deep": DEEP_UUID,
            "brief": repr(BRIEF),
        },
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def watch_entry(slug, uuid, *, alias="pilot", enabled=True):
    return {
        "account_alias": alias,
        "enabled": enabled,
        "slug": slug,
        "uuid": uuid,
    }


def write_config(directory, entries):
    path = Path(directory) / "bugcrowd-auth-watch.json"
    path.write_text(
        json.dumps({"schema_version": 1, "watch": entries}, indent=2),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


def write_profile(directory, *, alias="pilot", cookies=None):
    root = Path(directory) / ".auth"
    root.mkdir(mode=0o700, exist_ok=True)
    path = root / f"{alias}.json"
    path.write_text(
        json.dumps(
            {
                "cookies": cookies
                if cookies is not None
                else [
                    {
                        "name": "_crowdcontrol_session",
                        "value": SESSION_MARKER,
                        "domain": ".bugcrowd.com",
                        "path": "/",
                        "expires": -1,
                        "secure": True,
                    }
                ],
                "origins": [],
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    return root


class CollectorTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.temporary.name))
        self.addCleanup(self.temporary.cleanup)
        self.curl = write_curl_stub(self.root)
        self.auth_root = write_profile(self.root)
        self.store_root = self.root / "shadow-store"
        os.environ["BB_CURL_PATH"] = str(self.curl)
        self.addCleanup(os.environ.pop, "BB_CURL_PATH", None)

    def collect(self, entries, *, store_root=None):
        config = write_config(self.root, entries)
        return collector.collect(
            config_path=config,
            store_root=store_root or self.store_root,
            run_id=RUN_ID,
            toolkit_head=TOOLKIT_HEAD,
            toolkit_root=TOOLKIT_ROOT,
            auth_root=self.auth_root,
            fetched_at=FETCHED_AT,
        )

    def only(self, report):
        self.assertEqual(len(report["entries"]), 1)
        return report["entries"][0]


class ValidResponseTests(CollectorTestCase):
    def test_valid_response_produces_one_receipt_per_program(self):
        report = self.collect([watch_entry("nubank-pilot", OK_UUID)])
        row = self.only(report)

        self.assertEqual(row["status"], "OBSERVED")
        self.assertEqual(row["reason_code"], None)
        self.assertEqual(row["http_code"], 200)
        self.assertEqual(row["receipt"], "WRITTEN")
        self.assertRegex(row["receipt_id"], r"^[0-9a-f]{64}$")
        self.assertRegex(row["raw_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            row["source_id"], "bugcrowd:auth-scope:pilot:nubank-pilot"
        )
        self.assertEqual(report["observed_source_count"], 1)
        self.assertEqual(report["failed_source_count"], 0)

    def test_each_program_gets_its_own_store_lineage(self):
        report = self.collect(
            [
                watch_entry("first-pilot", OK_UUID),
                watch_entry("second-pilot", OK_UUID),
            ]
        )
        identifiers = {row["source_id"] for row in report["entries"]}

        self.assertEqual(len(identifiers), 2)

        sources = sorted(
            (self.store_root / "v1" / "sources").iterdir()
        )

        self.assertEqual(
            len(sources), 2, "two watched programs must not share a lineage"
        )

    def test_disabled_entry_is_not_collected(self):
        report = self.collect(
            [
                watch_entry("enabled-pilot", OK_UUID),
                watch_entry("paused-pilot", OK_UUID, enabled=False),
            ]
        )

        self.assertEqual(report["watched_enabled_count"], 1)
        self.assertEqual(
            [row["slug"] for row in report["entries"]], ["enabled-pilot"]
        )


class TransportFailureTests(CollectorTestCase):
    def assert_no_state_movement(self, row, *, reason_code, http_code=None):
        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["reason_code"], reason_code)
        self.assertEqual(row["receipt"], "NONE")
        self.assertIsNone(row["receipt_id"])
        self.assertEqual(row["accepted_state"], "UNCHANGED")

        if http_code is not None:
            self.assertEqual(row["http_code"], http_code)

        self.assertNotIn(
            "HELD",
            json.dumps(row),
            "the collector must not claim a decision acceptance never made",
        )

    def test_unauthorized_is_a_source_failure(self):
        report = self.collect([watch_entry("pilot-401", UNAUTHORIZED_UUID)])
        self.assert_no_state_movement(
            self.only(report), reason_code="auth_required", http_code=401
        )

    def test_forbidden_is_a_source_failure(self):
        report = self.collect([watch_entry("pilot-403", FORBIDDEN_UUID)])
        self.assert_no_state_movement(
            self.only(report), reason_code="forbidden", http_code=403
        )

    def test_missing_brief_is_a_source_failure(self):
        report = self.collect([watch_entry("pilot-404", MISSING_UUID)])
        self.assert_no_state_movement(
            self.only(report), reason_code="not_found", http_code=404
        )

    def test_login_redirect_is_never_followed_or_accepted(self):
        report = self.collect([watch_entry("pilot-login", LOGIN_UUID)])
        self.assert_no_state_movement(
            self.only(report),
            reason_code="redirect_not_followed",
            http_code=302,
        )

    def test_oversized_response_is_refused(self):
        report = self.collect([watch_entry("pilot-huge", HUGE_UUID)])
        self.assert_no_state_movement(
            self.only(report), reason_code="body_too_large"
        )

    def test_invalid_json_is_refused(self):
        report = self.collect([watch_entry("pilot-garbage", GARBAGE_UUID)])
        self.assert_no_state_movement(
            self.only(report), reason_code="invalid_json", http_code=200
        )

    def test_missing_auth_profile_is_a_source_failure(self):
        report = self.collect(
            [watch_entry("pilot-noauth", OK_UUID, alias="absent")]
        )
        self.assert_no_state_movement(
            self.only(report), reason_code="auth_profile_unavailable"
        )

    def test_no_failing_program_writes_anything_to_the_store(self):
        self.collect([watch_entry("pilot-401", UNAUTHORIZED_UUID)])
        sources = self.store_root / "v1" / "sources"

        self.assertEqual(
            [path for path in sources.iterdir()] if sources.is_dir() else [],
            [],
            "a failed source must leave no receipt behind",
        )


class IsolationTests(CollectorTestCase):
    def test_one_failing_program_does_not_stop_the_others(self):
        report = self.collect(
            [
                watch_entry("aaa-ok", OK_UUID),
                watch_entry("bbb-401", UNAUTHORIZED_UUID),
                watch_entry("ccc-ok", OK_UUID),
                watch_entry("ddd-login", LOGIN_UUID),
            ]
        )
        outcomes = {row["slug"]: row["status"] for row in report["entries"]}

        self.assertEqual(
            outcomes,
            {
                "aaa-ok": "OBSERVED",
                "bbb-401": "SOURCE_FAILED",
                "ccc-ok": "OBSERVED",
                "ddd-login": "SOURCE_FAILED",
            },
        )
        self.assertEqual(report["observed_source_count"], 2)
        self.assertEqual(report["failed_source_count"], 2)


class IsolationUnderUnmodelledFailureTests(CollectorTestCase):
    """One program's response must never end the run for the others.

    A deeply nested body is valid UTF-8, valid JSON grammar and well under
    the size bound, so every earlier gate passes it through — and a recursive
    parser then raises RecursionError, which is not a ValueError. Before this
    was handled the exception escaped the per-entry guard and aborted the
    whole run, so the programs after it were never fetched at all.
    """

    def test_deeply_nested_body_fails_only_its_own_program(self):
        report = self.collect(
            [
                watch_entry("aaa-valid", OK_UUID),
                watch_entry("bbb-deep", DEEP_UUID),
                watch_entry("ccc-valid", OK_UUID),
            ]
        )
        outcomes = {
            row["slug"]: (row["status"], row["reason_code"])
            for row in report["entries"]
        }

        self.assertEqual(
            outcomes,
            {
                "aaa-valid": ("OBSERVED", None),
                "bbb-deep": ("SOURCE_FAILED", "invalid_json"),
                "ccc-valid": ("OBSERVED", None),
            },
        )
        self.assertEqual(report["observed_source_count"], 2)
        self.assertEqual(report["failed_source_count"], 1)

        failed = report["entries"][1]
        self.assertEqual(failed["receipt"], "NONE")
        self.assertEqual(failed["accepted_state"], "UNCHANGED")

    def test_unmodelled_exception_becomes_a_bounded_source_failure(self):
        """An error the collector does not model still isolates, and says so.

        The reason code is deliberately not transport_error: calling a bug in
        our own code a network problem sends the reader to the wrong place.
        """

        original = collector.validate_body

        def exploding_validate_body(body_path):
            if b"collector-test" in body_path.read_bytes():
                raise ZeroDivisionError("must not reach the report")

            return original(body_path)

        collector.validate_body = exploding_validate_body
        self.addCleanup(setattr, collector, "validate_body", original)

        report = self.collect(
            [
                watch_entry("aaa-boom", OK_UUID),
                watch_entry("bbb-401", UNAUTHORIZED_UUID),
            ]
        )
        rendered = json.dumps(report)

        self.assertEqual(
            [(row["slug"], row["status"], row["reason_code"]) for row in report["entries"]],
            [
                ("aaa-boom", "SOURCE_FAILED", "collector_internal_error"),
                ("bbb-401", "SOURCE_FAILED", "auth_required"),
            ],
        )
        self.assertNotIn("ZeroDivisionError", rendered)
        self.assertNotIn("must not reach the report", rendered)
        self.assertNotIn("Traceback", rendered)


class SecretHygieneTests(CollectorTestCase):
    def test_no_session_material_reaches_the_report(self):
        report = self.collect(
            [
                watch_entry("aaa-ok", OK_UUID),
                watch_entry("bbb-401", UNAUTHORIZED_UUID),
            ]
        )
        rendered = json.dumps(report)

        self.assertNotIn(SESSION_MARKER, rendered)
        self.assertNotIn("_crowdcontrol_session", rendered)
        self.assertNotIn("cookie", rendered.lower())
        self.assertNotIn("authorization", rendered.lower())

    def test_cookie_jar_carries_only_bugcrowd_cookies(self):
        directory = Path(tempfile.mkdtemp(dir=self.root))
        auth_root = write_profile(
            directory,
            alias="mixed",
            cookies=[
                {
                    "name": "keep",
                    "value": "bugcrowd-value",
                    "domain": ".bugcrowd.com",
                    "path": "/",
                    "expires": -1,
                    "secure": True,
                },
                {
                    "name": "drop",
                    "value": "unrelated-value",
                    "domain": ".example.invalid",
                    "path": "/",
                    "expires": -1,
                    "secure": True,
                },
            ],
        )
        jar = directory / "jar.txt"
        kept = collector.cookie_jar_from_profile(
            auth_root / "mixed.json", jar_path=jar
        )
        contents = jar.read_text(encoding="utf-8")

        self.assertEqual(kept, 1)
        self.assertIn("bugcrowd-value", contents)
        self.assertNotIn("unrelated-value", contents)
        self.assertEqual(
            stat.S_IMODE(jar.stat().st_mode),
            0o600,
            "a cookie jar must never be group or world readable",
        )

    def test_cookie_jar_does_not_survive_the_run(self):
        report = self.collect([watch_entry("pilot-ok", OK_UUID)])

        self.assertEqual(self.only(report)["status"], "OBSERVED")
        self.assertEqual(
            list(self.root.rglob("cookies.txt")),
            [],
            "the jar must be unlinked with its spool",
        )

    def test_world_readable_profile_is_refused(self):
        profile = self.auth_root / "pilot.json"
        profile.chmod(0o644)
        report = self.collect([watch_entry("pilot-loose", OK_UUID)])

        self.assertEqual(
            self.only(report)["reason_code"], "auth_profile_unavailable"
        )


class WatchConfigTests(CollectorTestCase):
    def test_config_must_be_private(self):
        config = write_config(self.root, [watch_entry("pilot", OK_UUID)])
        config.chmod(0o644)

        with self.assertRaises(collector.CollectError):
            collector.load_watch_config(config)

    def test_unreviewed_config_field_is_refused(self):
        entry = watch_entry("pilot", OK_UUID)
        entry["cookie"] = "must-not-be-here"
        config = write_config(self.root, [entry])

        with self.assertRaises(collector.CollectError):
            collector.load_watch_config(config)

    def test_uuid_shape_is_enforced(self):
        for uuid in (
            "../../etc/passwd",
            "11111111-1111-4111-8111-11111111111",
            "not-a-uuid",
            "11111111-1111-4111-8111-111111111111/../evil",
        ):
            entry = watch_entry("pilot", OK_UUID)
            entry["uuid"] = uuid
            config = write_config(self.root, [entry])

            with self.assertRaises(collector.CollectError):
                collector.load_watch_config(config)

    def test_duplicate_watched_program_is_refused(self):
        config = write_config(
            self.root,
            [watch_entry("pilot", OK_UUID), watch_entry("pilot", MISSING_UUID)],
        )

        with self.assertRaises(collector.CollectError):
            collector.load_watch_config(config)

    def test_brief_url_is_the_only_url_shape(self):
        url = collector.brief_url_for(watch_entry("nubank", OK_UUID))

        self.assertEqual(
            url,
            f"https://bugcrowd.com/engagements/nubank/changelog/{OK_UUID}.json",
        )

    def test_no_watch_value_can_introduce_a_path_segment(self):
        """Both substituted values are re-checked where the URL is built."""

        for field, value in (
            ("slug", "nubank/../../admin"),
            ("slug", "nubank/changelog"),
            ("slug", "../nubank"),
            ("uuid", f"{OK_UUID}/../../secret"),
            ("uuid", "../../etc/passwd"),
        ):
            entry = watch_entry("nubank", OK_UUID)
            entry[field] = value

            with self.assertRaises(collector.CollectError):
                collector.brief_url_for(entry)


if __name__ == "__main__":
    unittest.main(verbosity=2)
