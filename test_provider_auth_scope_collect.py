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
import subprocess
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

# The record the changelog list points at. Everything real flows from here.
_ABSENT = object()
CURRENT_UUID = "11111111-1111-4111-8111-111111111111"
OLDER_UUID = "22222222-2222-4222-8222-222222222222"
# What a v1 watch entry still carries. It is deprecated, and no request this
# module makes may ever contain it.
STALE_CONFIG_UUID = "99999999-9999-4999-8999-999999999999"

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

CURL_STUB = """\
#!/usr/bin/env python3
# Offline curl stand-in for the two-request flow.
#
# The slug in the URL selects a scenario; scenarios live in a JSON file next
# to this stub, so nothing has to be escaped into a template. Every requested
# URL is appended to requests.log, which is how the tests prove which requests
# were made and, just as importantly, which were not.

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCENARIOS = json.loads((HERE / 'scenarios.json').read_text())

LIST_RE = re.compile(r'/engagements/([A-Za-z0-9._-]+)/changelog[.]json[?]')
BRIEF_RE = re.compile(
    r'/engagements/([A-Za-z0-9._-]+)/changelog/([0-9a-f-]{36})[.]json$'
)


def body_for(spec):
    if 'raw' in spec:
        return spec['raw']
    return json.dumps(spec['doc'])


def main():
    argv = sys.argv[1:]
    url = argv[-1]
    output = argv[argv.index('--output') + 1]

    with (HERE / 'requests.log').open('a') as log:
        log.write(url + chr(10))

    # The complete argv, so a test can compare the request curl was actually
    # given -- not just which URL it was pointed at.
    with (HERE / 'argv.log').open('a') as log:
        log.write(chr(9).join(argv) + chr(10))

    listed = LIST_RE.search(url)
    brief = BRIEF_RE.search(url)

    if listed:
        spec = SCENARIOS.get(listed.group(1), {}).get('list')
    elif brief:
        spec = SCENARIOS.get(brief.group(1), {}).get('brief')
    else:
        spec = None

    if spec is None:
        spec = {'status': 500, 'raw': ''}

    status = spec.get('status', 200)
    encoded = body_for(spec).encode('utf-8')

    def report():
        # Expand the format curl was actually given, so the collector can only
        # learn these values from this request. A scenario that says nothing
        # gets curl's own behaviour: an empty content type is what curl emits
        # when the response carried no Content-Type header.
        override = spec.get('write_out_override')

        if override is not None:
            # A transfer report the collector cannot parse. Used to separate
            # "no Content-Type header" from "no readable report at all".
            sys.stdout.write(override.replace(chr(92) + 'n', chr(10)))

            return

        fmt = argv[argv.index('--write-out') + 1]
        values = {
            'http_code': '%03d' % status,
            'content_type': spec.get('content_type', ''),
            'num_redirects': str(spec.get('num_redirects', 0)),
            'url_effective': spec.get('url_effective', url),
        }
        for name, value in values.items():
            fmt = fmt.replace('%{' + name + '}', value)
        sys.stdout.write(fmt.replace(chr(92) + 'n', chr(10)))

    if '--max-filesize' in argv:
        limit = int(argv[argv.index('--max-filesize') + 1])

        if len(encoded) > limit:
            # What curl does: refuse the transfer, exit 63.
            with open(output, 'wb'):
                pass

            report()

            return 63

    with open(output, 'wb') as handle:
        handle.write(encoded)

    report()

    return 0


if __name__ == '__main__':
    sys.exit(main())
"""


def listing(records, *, current_page=1):
    """One changelog-list page. `records` is a list of (uuid, publishedAt)."""

    return {
        "changelogs": [
            {"id": uuid, "publishedAt": moment, "tags": "brief"}
            for uuid, moment in records
        ],
        "paginationMeta": {
            "limit": 24,
            "totalCount": len(records),
            "totalPages": 1,
            "currentPage": current_page,
        },
    }


def ok_scenario(uuid=None, *, published="2026-06-26T16:31:32.866Z"):
    """A healthy program: a one-record list pointing at a good brief."""

    return {
        "list": {"status": 200, "doc": listing([(uuid or CURRENT_UUID, published)])},
        "brief": {"status": 200, "doc": BRIEF},
    }


def failing_list(status, raw='{"errors":["nope"]}'):
    """Discovery fails; the brief must never be requested."""

    return {"list": {"status": status, "raw": raw}, "brief": {"status": 200, "doc": BRIEF}}


def failing_brief(status, raw=None, *, uuid=None):
    """Discovery succeeds; the brief document itself fails."""

    spec = {"status": status} if raw is None else {"status": status, "raw": raw}
    if "raw" not in spec:
        spec["doc"] = BRIEF
    return {
        "list": {
            "status": 200,
            "doc": listing([(uuid or CURRENT_UUID, "2026-06-26T16:31:32.866Z")]),
        },
        "brief": spec,
    }


def bad_list(doc=None, *, raw=None):
    """A list that arrives but cannot yield a current record."""

    spec = {"status": 200, "raw": raw} if raw is not None else {"status": 200, "doc": doc}
    return {"spec_unused": None, "list": spec, "brief": {"status": 200, "doc": BRIEF}}


def write_curl_stub(directory, scenarios):
    path = Path(directory) / "curl-stub.py"
    path.write_text(CURL_STUB, encoding="utf-8")
    path.chmod(0o700)
    (Path(directory) / "scenarios.json").write_text(
        json.dumps(scenarios), encoding="utf-8"
    )
    return path


def requested_urls(directory):
    log = Path(directory) / "requests.log"
    if not log.is_file():
        return []
    return [line for line in log.read_text().splitlines() if line]


def requested_argvs(directory):
    """Every curl invocation, as the complete argument list it was given."""

    log = Path(directory) / "argv.log"
    if not log.is_file():
        return []
    return [line.split("\t") for line in log.read_text().splitlines() if line]


def watch_entry(slug, uuid=STALE_CONFIG_UUID, *, alias="pilot", enabled=True):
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
        self.scenarios = {}
        self.auth_root = write_profile(self.root)
        self.store_root = self.root / "shadow-store"
        self.addCleanup(os.environ.pop, "BB_CURL_PATH", None)

    def scenario(self, slug, spec):
        """Register one program's fake server behaviour."""

        self.scenarios[slug] = spec
        return slug

    def collect(self, entries, *, store_root=None, toolkit_root=None):
        for entry in entries:
            self.scenarios.setdefault(entry["slug"], ok_scenario())
        os.environ["BB_CURL_PATH"] = str(
            write_curl_stub(self.root, self.scenarios)
        )
        config = write_config(self.root, entries)
        return collector.collect(
            config_path=config,
            store_root=store_root or self.store_root,
            run_id=RUN_ID,
            toolkit_head=TOOLKIT_HEAD,
            toolkit_root=toolkit_root or TOOLKIT_ROOT,
            auth_root=self.auth_root,
            fetched_at=FETCHED_AT,
        )

    def only(self, report):
        self.assertEqual(len(report["entries"]), 1)
        return report["entries"][0]


class ValidResponseTests(CollectorTestCase):
    def test_valid_response_produces_one_receipt_per_program(self):
        report = self.collect([watch_entry("nubank-pilot")])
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
                watch_entry("first-pilot"),
                watch_entry("second-pilot"),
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
                watch_entry("enabled-pilot"),
                watch_entry("paused-pilot", enabled=False),
            ]
        )

        self.assertEqual(report["watched_enabled_count"], 1)
        self.assertEqual(
            [row["slug"] for row in report["entries"]], ["enabled-pilot"]
        )


class CurrentRecordDiscoveryTests(CollectorTestCase):
    """The configured uuid is dead weight; the list decides.

    A watch entry still carries `uuid` for schema-v1 compatibility, and the
    point of these tests is that it never reaches a URL. If discovery breaks,
    the answer is a failure, not a quietly stale revision.
    """

    def test_the_list_decides_and_the_configured_uuid_is_never_requested(self):
        self.scenario(
            "nubank",
            {
                "list": {
                    "status": 200,
                    "doc": listing(
                        [
                            (CURRENT_UUID, "2026-06-26T16:31:32.866Z"),
                            (OLDER_UUID, "2026-01-02T03:04:05.000Z"),
                        ]
                    ),
                },
                "brief": {"status": 200, "doc": BRIEF},
            },
        )
        report = self.collect([watch_entry("nubank", STALE_CONFIG_UUID)])
        urls = requested_urls(self.root)

        self.assertEqual(self.only(report)["status"], "OBSERVED")
        self.assertEqual(len(urls), 2)
        self.assertIn("/changelog.json?page=1", urls[0])
        self.assertTrue(urls[1].endswith(f"/changelog/{CURRENT_UUID}.json"))
        self.assertNotIn(STALE_CONFIG_UUID, " ".join(urls))

    def test_discovery_failure_never_falls_back_to_the_configured_uuid(self):
        self.scenario("nubank", failing_list(500, "nope"))
        report = self.collect([watch_entry("nubank", STALE_CONFIG_UUID)])
        urls = requested_urls(self.root)
        row = self.only(report)

        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["receipt"], "NONE")
        self.assertEqual(row["accepted_state"], "UNCHANGED")
        self.assertEqual(len(urls), 1, "the brief must not be requested")
        self.assertNotIn(STALE_CONFIG_UUID, " ".join(urls))

    def test_a_tie_for_newest_is_ambiguous_and_fetches_nothing(self):
        moment = "2026-06-26T16:31:32.866Z"
        self.scenario(
            "nubank",
            bad_list(listing([(CURRENT_UUID, moment), (OLDER_UUID, moment)])),
        )
        report = self.collect([watch_entry("nubank")])

        self.assertEqual(
            self.only(report)["reason_code"], "current_record_ambiguous"
        )
        self.assertEqual(len(requested_urls(self.root)), 1)

    def test_newest_record_not_first_is_ambiguous(self):
        self.scenario(
            "nubank",
            bad_list(
                listing(
                    [
                        (OLDER_UUID, "2026-01-02T03:04:05.000Z"),
                        (CURRENT_UUID, "2026-06-26T16:31:32.866Z"),
                    ]
                )
            ),
        )
        report = self.collect([watch_entry("nubank")])

        self.assertEqual(
            self.only(report)["reason_code"], "current_record_ambiguous"
        )
        self.assertEqual(len(requested_urls(self.root)), 1)

    def test_unusable_list_shapes_are_refused(self):
        moment = "2026-06-26T16:31:32.866Z"
        cases = {
            "empty": listing([]),
            "no-pagination": {"changelogs": [{"id": CURRENT_UUID, "publishedAt": moment}]},
            "wrong-page": listing([(CURRENT_UUID, moment)], current_page=2),
            "bad-uuid": {
                "changelogs": [{"id": "not-a-uuid", "publishedAt": moment}],
                "paginationMeta": {"limit": 24, "totalCount": 1, "totalPages": 1, "currentPage": 1},
            },
            "bad-timestamp": listing([(CURRENT_UUID, "26 Jun 2026")]),
            "naive-timestamp": listing([(CURRENT_UUID, "2026-06-26T16:31:32.866")]),
        }
        for name, doc in cases.items():
            with self.subTest(shape=name):
                case = CurrentRecordDiscoveryTests("test_unusable_list_shapes_are_refused")
                case.setUp()
                case.scenario("nubank", bad_list(doc))
                report = case.collect([watch_entry("nubank")])

                self.assertEqual(
                    report["entries"][0]["reason_code"], "changelog_list_invalid"
                )
                self.assertEqual(len(requested_urls(case.root)), 1)

    def test_a_non_json_list_is_refused(self):
        self.scenario("nubank", bad_list(raw="<!doctype html><html>login</html>"))
        report = self.collect([watch_entry("nubank")])

        self.assertEqual(
            self.only(report)["reason_code"], "changelog_list_invalid"
        )
        self.assertEqual(len(requested_urls(self.root)), 1)

    def test_one_discovery_failure_does_not_stop_the_others(self):
        self.scenario("bbb-broken", bad_list(listing([])))
        report = self.collect(
            [
                watch_entry("aaa-ok"),
                watch_entry("bbb-broken"),
                watch_entry("ccc-ok"),
            ]
        )
        outcomes = {
            row["slug"]: (row["status"], row["reason_code"])
            for row in report["entries"]
        }

        self.assertEqual(
            outcomes,
            {
                "aaa-ok": ("OBSERVED", None),
                "bbb-broken": ("SOURCE_FAILED", "changelog_list_invalid"),
                "ccc-ok": ("OBSERVED", None),
            },
        )


class RawSlugCaseTests(CollectorTestCase):
    """Provider routing keeps the raw spelling; identity is case-folded.

    Real catalog entries carry uppercase slugs. Addressing the provider with
    a lowercased slug would ask for a URL the provider never published, and
    letting the raw spelling into source_id would put one program in two
    Observation Store lineages the day the provider respells it.
    """

    def test_uppercase_slug_routes_raw_and_identifies_lowercase(self):
        raw = "Example-IJ-Program"
        self.scenario(raw, ok_scenario())
        report = self.collect([watch_entry(raw)])
        row = self.only(report)
        urls = requested_urls(self.root)

        self.assertEqual(row["status"], "OBSERVED")
        self.assertEqual(row["receipt"], "WRITTEN")

        self.assertEqual(len(urls), 2)
        for url in urls:
            self.assertIn(f"/engagements/{raw}/", url)
            self.assertNotIn("/engagements/example-ij-program/", url)

        self.assertEqual(
            row["source_id"], "bugcrowd:auth-scope:pilot:example-ij-program"
        )

    def test_lowercase_source_id_is_unchanged(self):
        report = self.collect([watch_entry("nubank-pilot")])

        self.assertEqual(
            self.only(report)["source_id"],
            "bugcrowd:auth-scope:pilot:nubank-pilot",
            "an existing lineage must not move",
        )

    def test_two_spellings_of_one_slug_are_refused_before_any_request(self):
        """Both would write into a single lineage and overwrite each other."""

        config = write_config(
            self.root,
            [watch_entry("Example-IJ"), watch_entry("example-ij")],
        )

        with self.assertRaises(collector.CollectError):
            collector.load_watch_config(config)

        self.assertEqual(
            requested_urls(self.root), [], "config is refused before the network"
        )

    def test_canonical_helper_validates_before_folding(self):
        self.assertEqual(
            collector.canonical_slug_for_identity("Example-IJ"), "example-ij"
        )
        for bad in ("has/slash", "has space", "has%25", "\u00e9xample", "", "-leading"):
            with self.subTest(slug=bad):
                with self.assertRaises(collector.CollectError):
                    collector.canonical_slug_for_identity(bad)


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
        self.scenario("pilot-401", failing_list(401))
        report = self.collect([watch_entry("pilot-401")])
        self.assert_no_state_movement(
            self.only(report), reason_code="auth_required", http_code=401
        )

    def test_forbidden_is_a_source_failure(self):
        self.scenario("pilot-403", failing_list(403))
        report = self.collect([watch_entry("pilot-403")])
        self.assert_no_state_movement(
            self.only(report), reason_code="forbidden", http_code=403
        )

    def test_missing_brief_is_a_source_failure(self):
        self.scenario("pilot-404", failing_brief(404, raw='{"e":1}'))
        report = self.collect([watch_entry("pilot-404")])
        self.assert_no_state_movement(
            self.only(report), reason_code="not_found", http_code=404
        )

    def test_login_redirect_is_never_followed_or_accepted(self):
        self.scenario(
            "pilot-login",
            failing_list(302, "<!doctype html><html><body>Sign in</body></html>"),
        )
        report = self.collect([watch_entry("pilot-login")])
        self.assert_no_state_movement(
            self.only(report),
            reason_code="redirect_not_followed",
            http_code=302,
        )

    def test_oversized_response_is_refused(self):
        self.scenario("pilot-huge", failing_brief(200, "x" * (9 * 1024 * 1024)))
        report = self.collect([watch_entry("pilot-huge")])
        self.assert_no_state_movement(
            self.only(report), reason_code="body_too_large"
        )

    def test_invalid_json_is_refused(self):
        self.scenario("pilot-garbage", failing_brief(200, "this is not json at all"))
        report = self.collect([watch_entry("pilot-garbage")])
        self.assert_no_state_movement(
            self.only(report), reason_code="invalid_json", http_code=200
        )

    def test_missing_auth_profile_is_a_source_failure(self):
        report = self.collect(
            [watch_entry("pilot-noauth", alias="absent")]
        )
        self.assert_no_state_movement(
            self.only(report), reason_code="auth_profile_unavailable"
        )

    def test_no_failing_program_writes_anything_to_the_store(self):
        self.scenario("pilot-401", failing_list(401))
        self.collect([watch_entry("pilot-401")])
        sources = self.store_root / "v1" / "sources"

        self.assertEqual(
            [path for path in sources.iterdir()] if sources.is_dir() else [],
            [],
            "a failed source must leave no receipt behind",
        )


class IsolationTests(CollectorTestCase):
    def test_one_failing_program_does_not_stop_the_others(self):
        self.scenario("bbb-401", failing_list(401))
        self.scenario(
            "ddd-login",
            failing_list(302, "<!doctype html><html><body>Sign in</body></html>"),
        )
        report = self.collect(
            [
                watch_entry("aaa-ok"),
                watch_entry("bbb-401"),
                watch_entry("ccc-ok"),
                watch_entry("ddd-login"),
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
        self.scenario(
            "bbb-deep",
            failing_brief(200, "[" * 200000 + "]" * 200000),
        )
        report = self.collect(
            [
                watch_entry("aaa-valid"),
                watch_entry("bbb-deep"),
                watch_entry("ccc-valid"),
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

        self.scenario("bbb-401", failing_list(401))
        report = self.collect(
            [
                watch_entry("aaa-boom"),
                watch_entry("bbb-401"),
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
        self.scenario("bbb-401", failing_list(401))
        report = self.collect(
            [
                watch_entry("aaa-ok"),
                watch_entry("bbb-401"),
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
        report = self.collect([watch_entry("pilot-ok")])

        self.assertEqual(self.only(report)["status"], "OBSERVED")
        self.assertEqual(
            list(self.root.rglob("cookies.txt")),
            [],
            "the jar must be unlinked with its spool",
        )

    def test_world_readable_profile_is_refused(self):
        profile = self.auth_root / "pilot.json"
        profile.chmod(0o644)
        report = self.collect([watch_entry("pilot-loose")])

        self.assertEqual(
            self.only(report)["reason_code"], "auth_profile_unavailable"
        )


class EntryAuthOracleTests(CollectorTestCase):
    """The one signal that distinguishes a live session from a dead one."""

    def probe(self, spec, *, slug="oracle-target", auth_root=None):
        self.scenarios[slug] = spec
        os.environ["BB_CURL_PATH"] = str(
            write_curl_stub(self.root, self.scenarios)
        )
        return collector.probe_entry_auth(
            {"account_alias": "pilot", "slug": slug},
            auth_root=auth_root or self.auth_root,
            spool_root=self.root,
        )

    def brief_with(self, value):
        """A well-formed brief whose envelope carries `value`."""

        document = dict(BRIEF)
        if value is not _ABSENT:
            document["isLoggedIn"] = value
        else:
            document.pop("isLoggedIn", None)
        return {
            "list": {
                "status": 200,
                "doc": listing([(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]),
            },
            "brief": {"status": 200, "doc": document},
        }

    def test_an_explicit_true_is_the_only_proof_of_a_session(self):
        self.assertEqual(self.probe(self.brief_with(True)), collector.AUTH_OK)

    def test_an_explicit_false_says_nobody_is_logged_in(self):
        self.assertEqual(
            self.probe(self.brief_with(False)), collector.AUTH_REQUIRED
        )

    def test_a_missing_or_non_boolean_field_proves_nothing(self):
        for value in (_ABSENT, "true", 1, None, {}):
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    self.probe(self.brief_with(value)),
                    collector.AUTH_CANDIDATE_UNAVAILABLE,
                )

    def test_an_unreachable_engagement_is_unavailable_not_unauthenticated(self):
        """One broken program must never be read as a dead session."""

        for spec in (failing_list(500), failing_list(404),
                     failing_brief(500), bad_list({"changelogs": []})):
            with self.subTest(spec=sorted(spec)):
                self.assertEqual(
                    self.probe(spec), collector.AUTH_CANDIDATE_UNAVAILABLE
                )

    def test_a_login_page_body_is_unavailable(self):
        self.assertEqual(
            self.probe(failing_brief(200, raw="<!doctype html><html>hi</html>")),
            collector.AUTH_CANDIDATE_UNAVAILABLE,
        )

    def test_an_unusable_profile_is_unavailable_and_sends_nothing(self):
        empty = self.root / "empty-auth"
        empty.mkdir(mode=0o700)

        verdict = self.probe(self.brief_with(True), auth_root=empty)

        self.assertEqual(verdict, collector.AUTH_CANDIDATE_UNAVAILABLE)
        self.assertEqual(requested_urls(self.root), [])

    def test_the_oracle_writes_no_store_and_leaves_no_spool(self):
        # The stub and its scenario file belong to this harness, not to the
        # probe; the request log is written by the stub itself.
        harness = {"curl-stub.py", "scenarios.json", "requests.log",
                   "argv.log", ".auth"}

        self.assertEqual(self.probe(self.brief_with(True)), collector.AUTH_OK)

        self.assertFalse(self.store_root.exists(), "no Observation Store")
        leftovers = sorted(
            entry.name for entry in self.root.iterdir()
            if entry.name not in harness
        )
        self.assertEqual(leftovers, [], "no spool or jar survives the probe")

    def test_the_oracle_targets_only_bugcrowd(self):
        self.probe(self.brief_with(True))

        urls = requested_urls(self.root)
        self.assertEqual(len(urls), 2, "discovery plus brief")
        for url in urls:
            self.assertTrue(url.startswith("https://bugcrowd.com/"))


class WatchConfigTests(CollectorTestCase):
    def test_config_must_be_private(self):
        config = write_config(self.root, [watch_entry("pilot")])
        config.chmod(0o644)

        with self.assertRaises(collector.CollectError):
            collector.load_watch_config(config)

    def test_unreviewed_config_field_is_refused(self):
        entry = watch_entry("pilot")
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
            entry = watch_entry("pilot")
            entry["uuid"] = uuid
            config = write_config(self.root, [entry])

            with self.assertRaises(collector.CollectError):
                collector.load_watch_config(config)

    def test_duplicate_watched_program_is_refused(self):
        config = write_config(
            self.root,
            [watch_entry("pilot"), watch_entry("pilot")],
        )

        with self.assertRaises(collector.CollectError):
            collector.load_watch_config(config)

    def test_the_two_url_shapes_are_the_only_ones_built(self):
        entry = watch_entry("nubank")

        self.assertEqual(
            collector.changelog_list_url_for(entry),
            "https://bugcrowd.com/engagements/nubank/changelog.json"
            "?page=1&starts_at=&ends_at=&publishers=&publisher_types=&tags=",
        )
        self.assertEqual(
            collector.brief_url_for(entry, CURRENT_UUID),
            f"https://bugcrowd.com/engagements/nubank/changelog/{CURRENT_UUID}.json",
        )

    def test_no_slug_can_introduce_a_path_or_query_segment(self):
        """The slug is re-checked in both builders, not only at config load."""

        for value in (
            "nubank/../../admin",
            "nubank/changelog",
            "../nubank",
            "nubank?page=2",
            "nubank&tags=x",
        ):
            entry = watch_entry("nubank")
            entry["slug"] = value

            with self.assertRaises(collector.CollectError):
                collector.changelog_list_url_for(entry)

            with self.assertRaises(collector.CollectError):
                collector.brief_url_for(entry, CURRENT_UUID)

    def test_a_discovered_record_id_is_re_validated(self):
        """A provider response cannot introduce a path segment either."""

        entry = watch_entry("nubank")

        for value in (
            f"{CURRENT_UUID}/../../secret",
            "../../etc/passwd",
            "not-a-uuid",
            "",
        ):
            with self.assertRaises(collector.CollectError):
                collector.brief_url_for(entry, value)


# The document shapes below drive the *real* toolkit normalizer, so what they
# assert is the reject protocol as it actually renders, not as this file
# believes it renders.
def brief_with(*, in_scope_name, out_scope_name, description="Excluded."):
    document = json.loads(json.dumps(BRIEF))
    document["data"]["scope"][0]["targets"][0]["name"] = in_scope_name
    document["data"]["scope"][0]["targets"][0]["description"] = description
    document["data"]["scope"][1]["targets"][0]["name"] = out_scope_name
    return document


NORMALIZER_STUB = """\
#!/usr/bin/env python3
# Stand-in normalizer: writes a fixed stderr payload and refuses. Only the
# refusal *evidence* varies, which is the one thing the parser reads.
import sys
from pathlib import Path

sys.stderr.write(Path(__file__).with_name('evidence.txt').read_text())
raise SystemExit(3)
"""


def write_normalizer_stub(directory, evidence):
    """A toolkit root whose normalizer emits exactly `evidence` and exits 3.

    Only `normalize_brief` reads this root, and it reads exactly one path
    inside it, so nothing else has to exist. The store tooling in the same
    run is driven from the pinned toolkit as usual.
    """

    root = Path(directory) / "stub-toolkit"
    binary = root / collector.NORMALIZER_RELATIVE
    binary.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    binary.write_text(NORMALIZER_STUB, encoding="utf-8")
    binary.chmod(0o700)
    binary.with_name("evidence.txt").write_text(evidence, encoding="utf-8")
    return root


class NormalizerRejectionEvidenceTests(CollectorTestCase):
    """What the collector may report about a refusal, and what it may not."""

    def rejected(self, evidence):
        """Run the real `normalize_brief` against a normalizer that refuses.

        The refusal reaches the collector as a returncode and a stderr file,
        which is exactly what this exercises. The pinned toolkit cannot be
        stood in for wholesale -- the store tooling verifies its own pin --
        so the substitution is kept to the one binary under test.
        """

        spool = Path(tempfile.mkdtemp(dir=self.root))
        body = spool / "brief.json"
        body.write_text(json.dumps(BRIEF), encoding="utf-8")

        reason, normalizer_reason, subreason = collector.normalize_brief(
            watch_entry("stubbed"),
            body_path=body,
            output_path=spool / "observation.json",
            fetched_at=FETCHED_AT,
            spool=spool,
            toolkit_root=write_normalizer_stub(spool, evidence),
        )
        return {
            "reason_code": reason,
            "normalizer_reason_code": normalizer_reason,
            "normalizer_subreason_code": subreason,
        }

    def test_the_mirrored_reject_table_matches_the_toolkit(self):
        """The copy in the collector is checked against the pinned original.

        The collector cannot import toolkit code -- the normalizer is a
        subprocess under its own pinned root, and importing it here would
        leave bytecode in a worktree whose cleanliness the pin check reads.
        So the table is duplicated, and this is the guard that the duplicate
        stays true: the original is read out by a subprocess that writes none.
        """

        program = (
            "import json, sys;"
            "sys.path.insert(0, sys.argv[1]);"
            "from bbprogram import provider_reject as r;"
            "print(json.dumps({"
            "'table': {k: sorted(v)"
            " for k, v in r.CLOSED_REASON_SUBREASONS.items()},"
            "'drift': r.FORMAT_DRIFT_LINE}))"
        )
        completed = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                program,
                str(TOOLKIT_ROOT / "program-intelligence"),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        original = json.loads(completed.stdout)

        mirrored = {
            reason: sorted(subreasons)
            for reason, subreasons in
            collector.NORMALIZER_REJECTION_SUBREASONS.items()
        }
        # Drift is the collector's own name for the protocol's other closed
        # line, which carries no reason code of its own.
        self.assertEqual(mirrored.pop(collector.NORMALIZER_FORMAT_DRIFT), [])
        self.assertEqual(mirrored, original["table"])
        self.assertEqual(
            collector.NORMALIZER_DRIFT_LINE, original["drift"]
        )

    # A. A real reason with a real subreason, from the real normalizer.
    def test_a_reviewed_reason_and_subreason_are_reported(self):
        control = "Excluded.\x07"
        report = self.collect(
            [
                self.scenario(
                    "controlchar",
                    {
                        "list": {
                            "status": 200,
                            "doc": listing(
                                [(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]
                            ),
                        },
                        "brief": {
                            "status": 200,
                            "doc": brief_with(
                                in_scope_name="*.a.example",
                                out_scope_name="b.a.example",
                                description=control,
                            ),
                        },
                    },
                )
                and watch_entry("controlchar")
            ]
        )
        row = self.only(report)

        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["reason_code"], "normalizer_rejected")
        self.assertEqual(
            row["normalizer_reason_code"], "provider_metadata_rejected"
        )
        self.assertEqual(
            row["normalizer_subreason_code"], "metadata_control_rejected"
        )

    # B. A second reviewed pairing: the protocol's other closed line.
    def test_format_drift_is_reported_as_its_own_reviewed_reason(self):
        document = json.loads(json.dumps(BRIEF))
        document["data"]["scope"] = "not-a-list"
        report = self.collect(
            [
                self.scenario(
                    "drifted",
                    {
                        "list": {
                            "status": 200,
                            "doc": listing(
                                [(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]
                            ),
                        },
                        "brief": {"status": 200, "doc": document},
                    },
                )
                and watch_entry("drifted")
            ]
        )
        row = self.only(report)

        self.assertEqual(row["reason_code"], "normalizer_rejected")
        self.assertEqual(row["normalizer_reason_code"], "format_drift")
        self.assertIsNone(row["normalizer_subreason_code"])

    # B2. The two halves of the duplicate-membership class, end to end,
    # from the real normalizer under the pinned toolkit.
    def test_one_identity_repeated_in_one_membership_is_observed(self):
        """A brief that lists a target twice is now an observation.

        This is the shape that cost 13 of 250 programs their whole scope.
        The reviewed coalescer merges what is already identical after
        canonicalization, so the program is collected instead of refused.
        """

        document = brief_with(
            in_scope_name="*.a.example", out_scope_name="b.a.example"
        )
        group = document["data"]["scope"][0]
        group["targets"].append(json.loads(json.dumps(group["targets"][0])))

        report = self.collect(
            [
                self.scenario(
                    "repeated",
                    {
                        "list": {
                            "status": 200,
                            "doc": listing(
                                [(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]
                            ),
                        },
                        "brief": {"status": 200, "doc": document},
                    },
                )
                and watch_entry("repeated")
            ]
        )
        row = self.only(report)

        self.assertEqual(row["status"], "OBSERVED")
        self.assertIsNone(row["reason_code"])
        self.assertIsNone(row["normalizer_reason_code"])
        self.assertIsNone(row["normalizer_subreason_code"])

    def test_a_target_with_a_control_character_no_longer_fails_the_brief(self):
        """The last whole-document loss in the historical failure set.

        The target is still refused -- it cannot be represented anywhere
        without inventing an asset the provider never published -- but it
        is refused alone, and the rest of the brief is collected.
        """

        report = self.collect(
            [
                self.scenario(
                    "controlvalue",
                    {
                        "list": {
                            "status": 200,
                            "doc": listing(
                                [(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]
                            ),
                        },
                        "brief": {
                            "status": 200,
                            "doc": brief_with(
                                in_scope_name="bad\tvalue.example",
                                out_scope_name="b.a.example",
                            ),
                        },
                    },
                )
                and watch_entry("controlvalue")
            ]
        )
        row = self.only(report)

        self.assertEqual(row["status"], "OBSERVED")
        self.assertIsNone(row["reason_code"])
        self.assertIsNone(row["normalizer_reason_code"])
        self.assertIsNone(row["normalizer_subreason_code"])

    def test_one_identity_claimed_both_ways_stays_a_reviewed_conflict(self):
        """Merging agreement is not the same as resolving a contradiction.

        In scope and out of scope at once is refused, with the reason the
        protocol has always had for it. Coalescing does not soften this.
        """

        report = self.collect(
            [
                self.scenario(
                    "contradicted",
                    {
                        "list": {
                            "status": 200,
                            "doc": listing(
                                [(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]
                            ),
                        },
                        "brief": {
                            "status": 200,
                            "doc": brief_with(
                                in_scope_name="twice.example",
                                out_scope_name="twice.example",
                            ),
                        },
                    },
                )
                and watch_entry("contradicted")
            ]
        )
        row = self.only(report)

        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["reason_code"], "normalizer_rejected")
        self.assertEqual(
            row["normalizer_reason_code"],
            "provider_scope_membership_conflict",
        )
        self.assertEqual(row["normalizer_subreason_code"], "in_out_conflict")

    def test_every_stage_reason_is_reported_bare(self):
        """Three of the four stages never carry a subreason at all."""

        for reason in (
            "provider_adapter_binding_rejected",
            "provider_document_contract_rejected",
            "provider_record_contract_rejected",
            "provider_snapshot_contract_rejected",
        ):
            with self.subTest(reason=reason):
                row = self.rejected(f"BLOCKED_CODE: {reason}\n")

                self.assertEqual(row["reason_code"], "normalizer_rejected")
                self.assertEqual(row["normalizer_reason_code"], reason)
                self.assertIsNone(row["normalizer_subreason_code"])

    def test_a_stage_subreason_on_the_wrong_stage_fails_closed(self):
        """The one stage subreason belongs to exactly one stage."""

        for reason in (
            "provider_adapter_binding_rejected",
            "provider_document_contract_rejected",
            "provider_record_contract_rejected",
            "provider_contract_rejected",
        ):
            with self.subTest(reason=reason):
                row = self.rejected(
                    f"BLOCKED_CODE: {reason};duplicate_scope_membership\n"
                )

                self.assertEqual(
                    row["reason_code"], "normalizer_reject_evidence_invalid"
                )
                self.assertIsNone(row["normalizer_reason_code"])

    def test_a_reason_rendered_without_a_subreason_is_accepted(self):
        """The renderer drops a subreason it cannot vouch for; that is valid."""

        row = self.rejected("BLOCKED_CODE: provider_contract_rejected\n")

        self.assertEqual(row["reason_code"], "normalizer_rejected")
        self.assertEqual(
            row["normalizer_reason_code"], "provider_contract_rejected"
        )
        self.assertIsNone(row["normalizer_subreason_code"])

    # C. Malformed.
    def test_a_malformed_blocked_code_fails_closed(self):
        for evidence in (
            "BLOCKED_CODE: provider_metadata_rejected;\n",
            "BLOCKED_CODE: provider_metadata_rejected;a;b\n",
            "BLOCKED_CODE: \n",
            "BLOCKED_CODE:provider_contract_rejected\n",
            "BLOCKED: something else entirely\n",
            "",
        ):
            with self.subTest(evidence=evidence):
                row = self.rejected(evidence)

                self.assertEqual(
                    row["reason_code"], "normalizer_reject_evidence_invalid"
                )
                self.assertIsNone(row["normalizer_reason_code"])
                self.assertIsNone(row["normalizer_subreason_code"])

    # D. Unknown reason.
    def test_an_unknown_reason_fails_closed(self):
        row = self.rejected("BLOCKED_CODE: provider_brand_new_reason\n")

        self.assertEqual(
            row["reason_code"], "normalizer_reject_evidence_invalid"
        )
        self.assertIsNone(row["normalizer_reason_code"])

    # E. Unknown subreason.
    def test_an_unknown_subreason_fails_closed(self):
        row = self.rejected(
            "BLOCKED_CODE: provider_metadata_rejected;metadata_smells_wrong\n"
        )

        self.assertEqual(
            row["reason_code"], "normalizer_reject_evidence_invalid"
        )
        self.assertIsNone(row["normalizer_reason_code"])

    def test_a_subreason_from_the_wrong_reason_fails_closed(self):
        """Both codes are reviewed; the pairing is not."""

        row = self.rejected(
            "BLOCKED_CODE: provider_metadata_rejected;in_out_conflict\n"
        )

        self.assertEqual(
            row["reason_code"], "normalizer_reject_evidence_invalid"
        )

    # F. Conflicting duplicates.
    def test_conflicting_blocked_codes_fail_closed(self):
        row = self.rejected(
            "BLOCKED_CODE: provider_contract_rejected\n"
            "BLOCKED_CODE: provider_scope_membership_conflict;in_out_conflict\n"
        )

        self.assertEqual(
            row["reason_code"], "normalizer_reject_evidence_invalid"
        )
        self.assertIsNone(row["normalizer_reason_code"])

    def test_a_repeated_identical_blocked_code_is_not_a_conflict(self):
        """Two copies of one refusal still name exactly one reason."""

        row = self.rejected(
            "BLOCKED_CODE: provider_scope_membership_conflict;in_out_conflict\n"
            "BLOCKED_CODE: provider_scope_membership_conflict;in_out_conflict\n"
        )

        self.assertEqual(row["reason_code"], "normalizer_rejected")
        self.assertEqual(
            row["normalizer_reason_code"],
            "provider_scope_membership_conflict",
        )
        self.assertEqual(row["normalizer_subreason_code"], "in_out_conflict")

    def test_drift_and_a_blocked_code_together_fail_closed(self):
        row = self.rejected(
            f"{collector.NORMALIZER_DRIFT_LINE}\n"
            "BLOCKED_CODE: provider_contract_rejected\n"
        )

        self.assertEqual(
            row["reason_code"], "normalizer_reject_evidence_invalid"
        )

    def test_unrelated_stderr_lines_are_ignored(self):
        """Only the two reserved prefixes are read; the rest is noise."""

        row = self.rejected(
            "warning: locale not set\n"
            "BLOCKED_CODE: provider_contract_rejected\n"
            "note: done\n"
        )

        self.assertEqual(
            row["normalizer_reason_code"], "provider_contract_rejected"
        )

    # G. Success.
    def test_a_successful_normalization_reports_no_rejection_codes(self):
        row = self.only(self.collect([watch_entry("healthy")]))

        self.assertEqual(row["status"], "OBSERVED")
        self.assertIsNone(row["normalizer_reason_code"])
        self.assertIsNone(row["normalizer_subreason_code"])

    # H. A failure that never reached the normalizer.
    def test_an_ordinary_source_failure_reports_no_rejection_codes(self):
        report = self.collect(
            [
                self.scenario("gone", failing_brief(500))
                and watch_entry("gone")
            ]
        )
        row = self.only(report)

        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["reason_code"], "http_non_2xx")
        self.assertIsNone(row["normalizer_reason_code"])
        self.assertIsNone(row["normalizer_subreason_code"])

    def test_no_rejection_text_reaches_the_report(self):
        """The evidence file is read; none of it is repeated back."""

        row = self.rejected(
            "BLOCKED_CODE: provider_contract_rejected\n"
            "detail: target 'private.internal.example' was refused\n"
        )
        rendered = json.dumps(row)

        self.assertNotIn("private.internal.example", rendered)
        self.assertNotIn("detail", rendered)
        self.assertNotIn("BLOCKED", rendered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
