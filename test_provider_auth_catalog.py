#!/usr/bin/env python3

"""Offline tests for the authenticated Bugcrowd catalog snapshot (AUTH-1B).

No test here reaches the network. `BB_CURL_PATH` points at a stub that
serves pages from a JSON scenario file and logs every URL it is given, so a
test can assert not only what was fetched but how far pagination went.

The pagination contract these tests pin is deliberately narrower than the
one the design sketched: this endpoint returns `limit` and `totalCount` and
nothing else, so `currentPage`/`totalPages` are neither present in fixtures
nor checked in code.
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_auth_catalog as catalog  # noqa: E402


OBSERVED_AT = "2026-08-12T09:00:00.000Z"

# A synthetic private program. Its name and slug must never leave the
# private artifact.
PRIVATE_SLUG = "confidential-invite-only-target"
PRIVATE_NAME = "Confidential Invite Programme"

CURL_STUB = """\
#!/usr/bin/env python3
# Offline curl stand-in for catalog pagination.
#
# Pages come from scenarios.json next to this stub, keyed by page number as a
# string. Every requested URL is appended to requests.log.

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCENARIOS = json.loads((HERE / 'scenarios.json').read_text())

PAGE_RE = re.compile(r'[?&]page=([0-9]+)')


def main():
    argv = sys.argv[1:]
    url = argv[-1]
    output = argv[argv.index('--output') + 1]

    with (HERE / 'requests.log').open('a') as log:
        log.write(url + chr(10))

    matched = PAGE_RE.search(url)
    key = matched.group(1) if matched else '0'
    spec = SCENARIOS.get(key)

    if spec is None:
        spec = {'status': 404, 'raw': '{}'}

    status = spec.get('status', 200)
    body = spec['raw'] if 'raw' in spec else json.dumps(spec['doc'])
    encoded = body.encode('utf-8')

    if '--max-filesize' in argv:
        limit = int(argv[argv.index('--max-filesize') + 1])

        if len(encoded) > limit:
            with open(output, 'wb'):
                pass

            sys.stdout.write('%03d' % status)

            return 63

    with open(output, 'wb') as handle:
        handle.write(encoded)

    sys.stdout.write('%03d' % status)

    return 0


if __name__ == '__main__':
    sys.exit(main())
"""


def engagement(slug, *, name=None, private=False):
    return {
        "briefUrl": f"https://bugcrowd.com/engagements/{slug}",
        "name": name or f"Programme {slug}",
        "isPrivate": private,
        "accessStatus": "open",
        "endsAt": None,
        "serviceLevel": "standard",
        "productEngagementType": {"label": "Bug Bounty"},
        # Presentation-only fields the inventory must not mirror.
        "backgroundColor": "#ffffff",
        "logoUrl": "https://logos.example.invalid/x.png",
        "scopeRank": 3,
    }


FOREIGN_HOST_URL = "https://partner.invalid/engagements/foreign-programme"
FOREIGN_NAME = "Foreign Hosted Programme"


def foreign_entry(url=FOREIGN_HOST_URL, *, name=FOREIGN_NAME, private=False,
                  external=None):
    entry = {
        "briefUrl": url,
        "name": name,
        "isPrivate": private,
        "accessStatus": "open",
        "endsAt": None,
        "serviceLevel": "standard",
        "backgroundColor": "#000000",
    }
    if external is not None:
        entry["isExternalListing"] = external
    return entry


def page(entries, *, limit=24, total):
    """One catalog page. Only the two verified pagination fields exist."""

    return {
        "engagements": entries,
        "paginationMeta": {"limit": limit, "totalCount": total},
    }


def paged_scenarios(slugs, *, limit=24, total=None, extra=None):
    """Split `slugs` into pages of `limit`, as the real endpoint would."""

    total = len(slugs) if total is None else total
    scenarios = {}
    for index in range(0, max(len(slugs), 1), limit):
        chunk = slugs[index : index + limit]
        number = index // limit + 1
        scenarios[str(number)] = {
            "status": 200,
            "doc": page([engagement(s) for s in chunk], limit=limit, total=total),
        }
    if extra:
        scenarios.update(extra)
    return scenarios


def write_stub(directory, scenarios):
    path = Path(directory) / "curl-stub.py"
    path.write_text(CURL_STUB, encoding="utf-8")
    path.chmod(0o700)
    (Path(directory) / "scenarios.json").write_text(
        json.dumps(scenarios), encoding="utf-8"
    )
    return path


def write_profile(directory, *, alias="pilot"):
    root = Path(directory) / ".auth"
    root.mkdir(mode=0o700, exist_ok=True)
    path = root / f"{alias}.json"
    path.write_text(
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "_crowdcontrol_session",
                        "value": "SESSIONVALUEMUSTNEVERAPPEAR",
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


def requested_pages(directory):
    log = Path(directory) / "requests.log"
    if not log.is_file():
        return []
    return [line for line in log.read_text().splitlines() if line]


class CatalogTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.temporary.name))
        self.addCleanup(self.temporary.cleanup)
        self.auth_root = write_profile(self.root)
        self.out = self.root / "catalog.json"
        self.addCleanup(os.environ.pop, "BB_CURL_PATH", None)

    def run_snapshot(self, scenarios):
        os.environ["BB_CURL_PATH"] = str(write_stub(self.root, scenarios))
        return catalog.snapshot(
            account_alias="pilot",
            auth_root=self.auth_root,
            observed_at=OBSERVED_AT,
            _spool_root=self.root,
        )

    def isolated_snapshot(self, scenarios, *, previous=None):
        """One snapshot in its own directory, for subTest loops.

        Each sub-case needs a fresh request log and stub; sharing one would
        make later assertions depend on earlier iterations.
        """

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(os.path.realpath(temporary.name))
        auth_root = write_profile(root)
        out = root / "catalog.json"
        if previous is not None:
            out.write_text(previous, encoding="utf-8")
            out.chmod(0o600)
        os.environ["BB_CURL_PATH"] = str(write_stub(root, scenarios))
        report, document = catalog.snapshot(
            account_alias="pilot",
            auth_root=auth_root,
            observed_at=OBSERVED_AT,
            _spool_root=root,
        )
        return report, document, out


class HappyPathTests(CatalogTestCase):
    def test_multi_page_snapshot_is_complete(self):
        slugs = [f"program-{index:03d}" for index in range(50)]
        report, document = self.run_snapshot(paged_scenarios(slugs))

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["raw_total_count"], 50)
        self.assertEqual(report["unique_slug_count"], 50)
        self.assertEqual(report["page_count"], 3)
        self.assertEqual(len(requested_pages(self.root)), 3)

        self.assertEqual(len(document["programs"]), 50)
        self.assertEqual(
            [row["slug"] for row in document["programs"]], sorted(slugs)
        )
        self.assertEqual(report["slug_digest"], catalog.slug_digest(slugs))

    def test_inventory_keeps_reviewed_fields_and_drops_presentation(self):
        report, document = self.run_snapshot(paged_scenarios(["alpha"]))
        row = document["programs"][0]

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(
            sorted(row),
            [
                "accessStatus",
                "briefUrl",
                "endsAt",
                "isPrivate",
                "name",
                "productEngagementType",
                "serviceLevel",
                "slug",
            ],
        )
        for noise in ("backgroundColor", "logoUrl", "scopeRank"):
            self.assertNotIn(noise, row)

    def test_private_artifact_is_written_atomically_and_owner_only(self):
        report, document = self.run_snapshot(paged_scenarios(["alpha", "beta"]))
        catalog.write_private_snapshot(document, self.out)
        reloaded = json.loads(self.out.read_text())

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
        self.assertEqual(reloaded, document)
        self.assertEqual(
            list(self.root.glob(".catalog-*")), [], "no temporary left behind"
        )

    def test_empty_catalog_is_complete_and_fetches_one_page(self):
        report, document = self.run_snapshot(
            {"1": {"status": 200, "doc": page([], total=0)}}
        )

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["raw_total_count"], 0)
        self.assertEqual(report["page_count"], 1)
        self.assertEqual(document["programs"], [])


class CompletenessTests(CatalogTestCase):
    def assert_incomplete(self, report, document, reason):
        self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
        self.assertEqual(report["reason_code"], reason)
        self.assertIsNone(document)
        self.assertIsNone(
            report["programs_removed"], "an incomplete catalog removes nothing"
        )

    def test_duplicate_slug_across_pages_is_incomplete(self):
        """The arithmetic can come out even when a program was missed.

        The two rows differ in another field, so this is a slug collision
        rather than the provider handing back the identical object — that
        case has its own guard and its own reason code.
        """

        first = [f"program-{index:03d}" for index in range(24)]
        scenarios = {
            "1": {"status": 200, "doc": page([engagement(s) for s in first], total=25)},
            "2": {
                "status": 200,
                "doc": page(
                    [engagement(first[0], name="Same slug, other row")],
                    total=25,
                ),
            },
        }
        report, document = self.run_snapshot(scenarios)

        self.assert_incomplete(report, document, "slug_duplicated")

    def test_total_count_drift_between_pages_is_incomplete(self):
        first = [f"program-{index:03d}" for index in range(24)]
        scenarios = {
            "1": {"status": 200, "doc": page([engagement(s) for s in first], total=25)},
            "2": {
                "status": 200,
                "doc": page([engagement("late-arrival")], total=26),
            },
        }
        report, document = self.run_snapshot(scenarios)

        self.assert_incomplete(report, document, "pagination_drift")

    def test_a_short_page_before_the_last_is_incomplete(self):
        """Page fullness is what stands in for the absent currentPage."""

        scenarios = {
            "1": {
                "status": 200,
                "doc": page([engagement("only-one")], total=25),
            },
            "2": {"status": 200, "doc": page([engagement("second")], total=25)},
        }
        report, document = self.run_snapshot(scenarios)

        self.assert_incomplete(report, document, "pagination_drift")

    def test_missing_pagination_metadata_is_incomplete(self):
        for meta in ({}, {"limit": 24}, {"totalCount": 5}, {"limit": 0, "totalCount": 5}):
            with self.subTest(meta=sorted(meta)):
                report, document, _ = self.isolated_snapshot(
                    {
                        "1": {
                            "status": 200,
                            "doc": {"engagements": [], "paginationMeta": meta},
                        }
                    }
                )
                self.assert_incomplete(
                    report, document, "pagination_metadata_invalid"
                )

    def test_bad_brief_urls_are_refused(self):
        cases = {
            "http": "http://bugcrowd.com/engagements/alpha",
            "query": "https://bugcrowd.com/engagements/alpha?x=1",
            "fragment": "https://bugcrowd.com/engagements/alpha#f",
            "deep-path": "https://bugcrowd.com/engagements/alpha/changelog",
            "wrong-path": "https://bugcrowd.com/programs/alpha",
            "bad-slug": "https://bugcrowd.com/engagements/Alpha%20Beta",
            "missing": None,
        }
        for name, url in cases.items():
            with self.subTest(brief_url=name):
                entry = engagement("alpha")
                if url is None:
                    del entry["briefUrl"]
                else:
                    entry["briefUrl"] = url
                report, document, _ = self.isolated_snapshot(
                    {"1": {"status": 200, "doc": page([entry], total=1)}}
                )
                self.assert_incomplete(report, document, "slug_contract_violated")

    def test_non_json_page_is_incomplete(self):
        report, document = self.run_snapshot(
            {"1": {"status": 200, "raw": "<!doctype html><html>login</html>"}}
        )

        self.assert_incomplete(report, document, "page_invalid")


class RawSlugCaseTests(CatalogTestCase):
    """Uppercase is a legitimate provider spelling, collisions are not."""

    def test_uppercase_slug_is_accepted_and_kept_raw(self):
        report, document = self.run_snapshot(
            paged_scenarios(["Example-IJ-Program", "plain-one"])
        )

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["unique_slug_count"], 2)
        self.assertEqual(
            [row["slug"] for row in document["programs"]],
            ["Example-IJ-Program", "plain-one"],
            "the provider's own spelling is what addresses the provider",
        )

    def test_the_digest_is_case_sensitive(self):
        """A respelling is a catalog change even when identity is not."""

        first, _ = self.run_snapshot(paged_scenarios(["Example-IJ"]))
        second, _, _ = self.isolated_snapshot(paged_scenarios(["example-ij"]))

        self.assertEqual(first["status"], "COMPLETE")
        self.assertEqual(second["status"], "COMPLETE")
        self.assertNotEqual(first["slug_digest"], second["slug_digest"])

    def test_two_spellings_of_one_identity_are_fail_closed(self):
        report, document, out = self.isolated_snapshot(
            paged_scenarios(["Example-IJ", "example-ij"]),
            previous='{"previous": "complete"}',
        )

        self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
        self.assertEqual(report["reason_code"], "slug_identity_collision")
        self.assertIsNone(document)
        self.assertEqual(
            json.loads(out.read_text()),
            {"previous": "complete"},
            "the previous complete snapshot stays authoritative",
        )

    def test_a_repeated_slug_is_not_reported_as_an_identity_collision(self):
        """Three failures, three meanings, and they must stay apart.

        Same raw slug on two otherwise different rows is `slug_duplicated`,
        not `slug_identity_collision` — nothing was case-folded to get here.
        """

        scenarios = {
            "1": {
                "status": 200,
                "doc": page(
                    [
                        engagement("Example-IJ"),
                        engagement("Example-IJ", name="Other row"),
                    ],
                    total=2,
                ),
            }
        }
        report, document = self.run_snapshot(scenarios)

        self.assertEqual(report["reason_code"], "slug_duplicated")
        self.assertIsNone(document)

    def test_shapes_that_must_still_be_refused(self):
        cases = {
            "slash": "https://bugcrowd.com/engagements/has/slash",
            "whitespace": "https://bugcrowd.com/engagements/has%20space",
            "unicode": "https://bugcrowd.com/engagements/\u00e9xample",
            "percent": "https://bugcrowd.com/engagements/has%2Fslash",
            "query": "https://bugcrowd.com/engagements/Example-IJ?page=2",
            "fragment": "https://bugcrowd.com/engagements/Example-IJ#x",
            "http": "http://bugcrowd.com/engagements/Example-IJ",
        }
        for name, url in cases.items():
            with self.subTest(shape=name):
                entry = engagement("placeholder")
                entry["briefUrl"] = url
                report, document, _ = self.isolated_snapshot(
                    {"1": {"status": 200, "doc": page([entry], total=1)}}
                )

                self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
                self.assertEqual(report["reason_code"], "slug_contract_violated")
                self.assertIsNone(document)


class NativeClassificationTests(CatalogTestCase):
    """The host decides, and a foreign host is evidence, never a target."""

    def mixed(self, *, external=None):
        entries = [engagement("alpha"), engagement("Beta-IJ"),
                   foreign_entry(external=external)]
        return {"1": {"status": 200, "doc": page(entries, total=3)}}

    def test_native_and_non_native_are_counted_and_kept_apart(self):
        report, document = self.run_snapshot(self.mixed())

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["raw_total_count"], 3)
        self.assertEqual(report["native_program_count"], 2)
        self.assertEqual(report["non_native_count"], 1)
        self.assertEqual(report["unique_slug_count"], 2)

        self.assertEqual(
            [row["slug"] for row in document["programs"]], ["Beta-IJ", "alpha"]
        )
        self.assertEqual(len(document["non_native_entries"]), 1)

    def test_a_foreign_row_is_given_no_native_identity(self):
        _, document = self.run_snapshot(self.mixed())
        foreign = document["non_native_entries"][0]

        self.assertNotIn("slug", foreign)
        self.assertEqual(foreign["briefUrl"], FOREIGN_HOST_URL)
        for row in document["programs"]:
            self.assertNotIn("partner.invalid", json.dumps(row))

        self.assertNotIn(
            FOREIGN_HOST_URL,
            catalog.slug_digest([row["slug"] for row in document["programs"]]),
        )
        self.assertEqual(
            report_digest := document["slug_digest"],
            catalog.slug_digest(["alpha", "Beta-IJ"]),
            "the digest covers native slugs only",
        )
        self.assertTrue(report_digest)

    def test_the_external_flag_is_recorded_but_never_consulted(self):
        """Classification is by host; one rejected correlation was enough."""

        _, with_false = self.run_snapshot(self.mixed(external=False))
        _, with_true, _ = self.isolated_snapshot(self.mixed(external=True))

        for document in (with_false, with_true):
            self.assertEqual(document["non_native_count"], 1)
            self.assertEqual(document["native_program_count"], 2)

        self.assertIs(
            with_false["non_native_entries"][0]["isExternalListing"], False
        )
        self.assertIs(
            with_true["non_native_entries"][0]["isExternalListing"], True
        )

    def test_a_malformed_bugcrowd_row_is_never_demoted_to_non_native(self):
        for url in (
            "https://bugcrowd.com/engagements/al!pha",
            "https://bugcrowd.com/programs/alpha",
            "https://bugcrowd.com/engagements/alpha?x=1",
        ):
            with self.subTest(url_shape=url.split("/")[-1]):
                entry = engagement("placeholder")
                entry["briefUrl"] = url
                report, document, _ = self.isolated_snapshot(
                    {"1": {"status": 200, "doc": page([entry], total=1)}}
                )

                self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
                self.assertEqual(
                    report["reason_code"], "slug_contract_violated"
                )
                self.assertIsNone(document)

    def test_a_credential_bearing_url_is_refused_on_any_host(self):
        for url in (
            "https://user:pw@partner.invalid/engagements/x",
            "http://partner.invalid/engagements/x",
        ):
            with self.subTest(url_shape=url.split(":")[0]):
                report, document, _ = self.isolated_snapshot(
                    {
                        "1": {
                            "status": 200,
                            "doc": page([foreign_entry(url)], total=1),
                        }
                    }
                )

                self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
                self.assertIsNone(document)

    def test_collision_checks_ignore_non_native_rows(self):
        entries = [engagement("Example-IJ"), engagement("example-ij"),
                   foreign_entry()]
        report, document, out = self.isolated_snapshot(
            {"1": {"status": 200, "doc": page(entries, total=3)}},
            previous='{"previous": "complete"}',
        )

        self.assertEqual(report["reason_code"], "slug_identity_collision")
        self.assertIsNone(document)
        self.assertEqual(json.loads(out.read_text()), {"previous": "complete"})

    def test_foreign_names_and_urls_stay_in_the_private_artifact(self):
        report, document = self.run_snapshot(
            {
                "1": {
                    "status": 200,
                    "doc": page(
                        [
                            engagement(PRIVATE_SLUG, name=PRIVATE_NAME, private=True),
                            foreign_entry(private=True),
                        ],
                        total=2,
                    ),
                }
            }
        )
        catalog.write_private_snapshot(document, self.out)
        rendered_summary = json.dumps(report)
        artifact = self.out.read_text()

        self.assertEqual(report["status"], "COMPLETE")
        for secret in (PRIVATE_SLUG, PRIVATE_NAME, FOREIGN_NAME, "partner.invalid"):
            self.assertIn(secret, artifact)
            self.assertNotIn(secret, rendered_summary)


class OriginRelativeBriefUrlTests(CatalogTestCase):
    """The catalog may name its own engagements without repeating its origin.

    Accepting that is safe only because the response came from the fixed
    bugcrowd.com endpoint this module builds itself, and because a briefUrl
    is parsed for a slug and never dereferenced. Anything that lets the
    payload name a host is still refused.
    """

    def relative(self, slug, **kwargs):
        entry = engagement(slug, **kwargs)
        entry["briefUrl"] = f"/engagements/{slug}"
        return entry

    def test_an_origin_relative_native_row_is_accepted_and_kept_verbatim(self):
        entries = [self.relative("Example-IJ"), engagement("plain-one")]
        report, document = self.run_snapshot(
            {"1": {"status": 200, "doc": page(entries, total=2)}}
        )

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["native_program_count"], 2)
        self.assertEqual(report["non_native_count"], 0)
        self.assertEqual(
            [row["slug"] for row in document["programs"]],
            ["Example-IJ", "plain-one"],
        )
        relative_row = document["programs"][0]
        # Inventory evidence is what upstream said, not a tidied version.
        self.assertEqual(relative_row["briefUrl"], "/engagements/Example-IJ")
        self.assertEqual(
            report["slug_digest"],
            catalog.slug_digest(["Example-IJ", "plain-one"]),
        )

    def test_a_payload_supplied_host_is_refused_in_either_spelling(self):
        for url in ("//evil.invalid/engagements/foreign-one",
                    "//bugcrowd.com/engagements/looks-native"):
            entry = engagement("ignored")
            entry["briefUrl"] = url
            report, document, _ = self.isolated_snapshot(
                {"1": {"status": 200, "doc": page([entry], total=1)}}
            )

            with self.subTest(url=url):
                self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
                self.assertEqual(report["reason_code"],
                                 "slug_contract_violated")
                self.assertIsNone(document)

    def test_relative_shapes_that_are_not_the_exact_path_are_refused(self):
        for path in ("engagements/bare-one", "./engagements/dot-one",
                     "../engagements/parent-one", "/other/wrong-one",
                     "/engagements/deep-one/extra", "/engagements/",
                     "/engagements/trailing-one/", "/engagements/query-one?x=1",
                     "/engagements/fragment-one#x",
                     "/engagements/encoded%2Fone"):
            entry = engagement("ignored")
            entry["briefUrl"] = path
            report, document, _ = self.isolated_snapshot(
                {"1": {"status": 200, "doc": page([entry], total=1)}}
            )

            with self.subTest(path=path):
                self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
                self.assertEqual(report["reason_code"],
                                 "slug_contract_violated")
                self.assertIsNone(document)

    def test_a_malformed_relative_row_is_never_demoted_to_non_native(self):
        entry = engagement("ignored")
        entry["briefUrl"] = "/engagements/deep-one/extra"
        report, document, _ = self.isolated_snapshot(
            {"1": {"status": 200, "doc": page([entry, engagement("alpha")],
                                              total=2)}}
        )

        self.assertEqual(report["reason_code"], "slug_contract_violated")
        self.assertIsNone(document)
        # The closed-enum diagnostic still describes the shape and no value.
        diagnostic = report["brief_url_diagnostic"]
        self.assertEqual(diagnostic["scheme_class"], "missing")
        self.assertEqual(diagnostic["host_class"], "missing")
        self.assertNotIn("deep-one", json.dumps(report))

    def test_a_foreign_absolute_host_is_still_non_native(self):
        """Origin-relative handling must not disturb the foreign-host path."""

        entries = [self.relative("relative-one"), foreign_entry()]
        report, document = self.run_snapshot(
            {"1": {"status": 200, "doc": page(entries, total=2)}}
        )

        self.assertEqual(report["status"], "COMPLETE")
        self.assertEqual(report["native_program_count"], 1)
        self.assertEqual(report["non_native_count"], 1)
        self.assertNotIn("slug", document["non_native_entries"][0])


class RawRowDuplicateTests(CatalogTestCase):
    """The gap native slug uniqueness cannot see.

    A repeated non-native row carries no slug, so neither the raw nor the
    canonical slug check notices it, and the totals still add up — while a
    different row quietly went missing from the page it should have been on.
    """

    def test_an_exact_repeated_row_across_pages_is_incomplete(self):
        first = [engagement(f"program-{index:03d}") for index in range(23)]
        repeated = foreign_entry()
        scenarios = {
            "1": {"status": 200, "doc": page(first + [repeated], total=25)},
            "2": {"status": 200, "doc": page([repeated], total=25)},
        }
        report, document, out = self.isolated_snapshot(
            scenarios, previous='{"previous": "complete"}'
        )

        self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
        self.assertEqual(report["reason_code"], "raw_row_duplicated")
        self.assertEqual(report["page"], 2)
        self.assertIsNone(document)
        self.assertEqual(
            json.loads(out.read_text()),
            {"previous": "complete"},
            "the previous complete snapshot stays authoritative",
        )

    def test_the_fingerprint_never_reaches_any_output(self):
        report, document = self.run_snapshot(
            {
                "1": {
                    "status": 200,
                    "doc": page(
                        [engagement("alpha"), foreign_entry()], total=2
                    ),
                }
            }
        )
        catalog.write_private_snapshot(document, self.out)
        blob = json.dumps(report) + self.out.read_text()

        self.assertEqual(report["status"], "COMPLETE")
        self.assertNotIn("fingerprint", blob)
        for row in document["programs"] + document["non_native_entries"]:
            self.assertNotIn("fingerprint", json.dumps(row))


class FailureDiagnosticTests(CatalogTestCase):
    """A blocked catalog must say what shape blocked it, and nothing more.

    Without this a violation costs a second diagnostic request against the
    same page, and that request is the only way anyone learns what happened.
    Every field here is a closed enum or a boolean, so the report stays safe
    to paste anywhere the inventory itself must never go.
    """

    def diagnose(self, brief_url):
        entry = engagement("placeholder")
        if brief_url is None:
            del entry["briefUrl"]
        else:
            entry["briefUrl"] = brief_url
        report, document, _ = self.isolated_snapshot(
            {"1": {"status": 200, "doc": page([entry], total=1)}}
        )
        self.assertEqual(report["reason_code"], "slug_contract_violated")
        self.assertIsNone(document)
        return report

    def test_a_valid_uppercase_slug_produces_no_diagnostic(self):
        report, document = self.run_snapshot(paged_scenarios(["Example-IJ"]))

        self.assertEqual(report["status"], "COMPLETE")
        self.assertNotIn("brief_url_diagnostic", report)

    def test_a_foreign_host_is_classified_without_naming_it(self):
        """The classifier no longer rejects it, but the vocabulary still holds.

        A foreign https host is now inventory, not a violation, so this
        exercises the diagnostic directly rather than through a snapshot.
        """

        diagnostic = catalog.brief_url_diagnostic(
            "https://evil.invalid/engagements/secret-name"
        )

        self.assertEqual(diagnostic["host_class"], "other")
        self.assertEqual(diagnostic["scheme_class"], "https")
        rendered = json.dumps(diagnostic)
        self.assertNotIn("evil.invalid", rendered)
        self.assertNotIn("secret-name", rendered)

    def test_query_and_fragment_are_reported_as_booleans(self):
        query = self.diagnose("https://bugcrowd.com/engagements/alpha?page=2")
        fragment = self.diagnose("https://bugcrowd.com/engagements/alpha#top")

        self.assertTrue(query["brief_url_diagnostic"]["query_present"])
        self.assertFalse(query["brief_url_diagnostic"]["fragment_present"])
        self.assertTrue(fragment["brief_url_diagnostic"]["fragment_present"])
        for report in (query, fragment):
            self.assertNotIn("alpha", json.dumps(report))

    def test_slug_violation_classes(self):
        cases = {
            "https://bugcrowd.com/engagements/al!pha": "invalid_ascii_char",
            "https://bugcrowd.com/engagements/\u00e9xample": "non_ascii",
            "https://bugcrowd.com/engagements/a%2Fb": "percent_present",
            "https://bugcrowd.com/engagements/-leading": "invalid_leading_char",
        }
        for url, expected in cases.items():
            with self.subTest(violation=expected):
                report = self.diagnose(url)
                self.assertEqual(
                    report["brief_url_diagnostic"]["slug_violation"], expected
                )

    def test_a_shape_with_no_slug_to_judge_reports_none(self):
        report = self.diagnose("https://bugcrowd.com/programs/alpha/deep")
        diagnostic = report["brief_url_diagnostic"]

        self.assertEqual(diagnostic["path_class"], "other")
        self.assertEqual(
            diagnostic["slug_violation"],
            "none",
            "a path that is not /engagements/<slug> has no slug to complain about",
        )

    def test_the_diagnostic_carries_only_closed_classes(self):
        report = self.diagnose("http://evil.invalid:8443/engagements/x?a=1#b")
        diagnostic = report["brief_url_diagnostic"]

        self.assertEqual(
            sorted(diagnostic),
            [
                "fragment_present",
                "host_class",
                "path_class",
                "port_present",
                "query_present",
                "scheme_class",
                "slug_violation",
                "userinfo_present",
            ],
        )
        self.assertIn(diagnostic["scheme_class"], catalog.SCHEME_CLASSES)
        self.assertIn(diagnostic["host_class"], catalog.HOST_CLASSES)
        self.assertIn(diagnostic["path_class"], catalog.PATH_CLASSES)
        self.assertIn(diagnostic["slug_violation"], catalog.SLUG_VIOLATIONS)
        self.assertTrue(diagnostic["port_present"])

    def test_other_failures_carry_no_diagnostic(self):
        report, document, _ = self.isolated_snapshot(
            {"1": {"status": 401, "raw": "{}"}}
        )

        self.assertEqual(report["reason_code"], "auth_required")
        self.assertNotIn("brief_url_diagnostic", report)


class TransportFailureTests(CatalogTestCase):
    def test_failure_mid_pagination_leaves_the_previous_snapshot_alone(self):
        self.out.write_text('{"previous": "complete"}', encoding="utf-8")
        self.out.chmod(0o600)

        first = [f"program-{index:03d}" for index in range(24)]
        for status, reason in (
            (401, "auth_required"),
            (403, "forbidden"),
            (500, "http_non_2xx"),
            (302, "redirect_not_followed"),
        ):
            with self.subTest(status=status):
                report, document, out = self.isolated_snapshot(
                    {
                        "1": {
                            "status": 200,
                            "doc": page(
                                [engagement(s) for s in first], total=25
                            ),
                        },
                        "2": {"status": status, "raw": "{}"},
                    },
                    previous='{"previous": "complete"}',
                )

                self.assertEqual(report["status"], "CATALOG_INCOMPLETE")
                self.assertEqual(report["reason_code"], reason)
                self.assertEqual(report["page"], 2)
                self.assertIsNone(document)
                self.assertEqual(
                    json.loads(out.read_text()),
                    {"previous": "complete"},
                    "the previous complete snapshot stays authoritative",
                )

    def test_missing_auth_profile_is_a_bounded_failure(self):
        os.environ["BB_CURL_PATH"] = str(write_stub(self.root, {}))
        report, document = catalog.snapshot(
            account_alias="absent",
            auth_root=self.auth_root,
            observed_at=OBSERVED_AT,
            _spool_root=self.root,
        )

        self.assertEqual(report["reason_code"], "auth_profile_unavailable")
        self.assertIsNone(document)
        self.assertEqual(requested_pages(self.root), [])


class PrivateDataBoundaryTests(CatalogTestCase):
    def test_private_programs_reach_the_artifact_and_not_the_summary(self):
        scenarios = {
            "1": {
                "status": 200,
                "doc": page(
                    [
                        engagement("public-one"),
                        engagement(PRIVATE_SLUG, name=PRIVATE_NAME, private=True),
                    ],
                    total=2,
                ),
            }
        }
        report, document = self.run_snapshot(scenarios)
        catalog.write_private_snapshot(document, self.out)

        rendered_summary = json.dumps(report)
        rendered_artifact = self.out.read_text()

        self.assertEqual(report["status"], "COMPLETE")
        self.assertIn(PRIVATE_SLUG, rendered_artifact)
        self.assertIn(PRIVATE_NAME, rendered_artifact)

        for secret in (PRIVATE_SLUG, PRIVATE_NAME, "public-one", "briefUrl"):
            self.assertNotIn(secret, rendered_summary)

        self.assertEqual(
            sorted(report),
            [
                "catalog_schema_version",
                "category",
                "native_program_count",
                "non_native_count",
                "observed_at",
                "page_count",
                "raw_total_count",
                "slug_digest",
                "status",
                "unique_slug_count",
            ],
        )

    def test_no_session_material_reaches_summary_or_artifact(self):
        report, document = self.run_snapshot(paged_scenarios(["alpha"]))
        catalog.write_private_snapshot(document, self.out)
        blob = json.dumps(report) + self.out.read_text()

        for marker in ("SESSIONVALUE", "_crowdcontrol", "cookie", "Cookie"):
            self.assertNotIn(marker, blob)


class DeterminismTests(CatalogTestCase):
    def test_the_digest_ignores_page_ordering(self):
        slugs = [f"program-{index:03d}" for index in range(30)]
        first_report, _ = self.run_snapshot(paged_scenarios(slugs))

        second_report, _, _ = self.isolated_snapshot(
            paged_scenarios(list(reversed(slugs)))
        )

        self.assertEqual(first_report["slug_digest"], second_report["slug_digest"])
        self.assertEqual(
            first_report["unique_slug_count"], second_report["unique_slug_count"]
        )


class UrlContractTests(unittest.TestCase):
    def test_only_the_page_number_varies(self):
        self.assertEqual(
            catalog.catalog_url_for(7),
            "https://bugcrowd.com/engagements.json"
            "?category=bug_bounty&page=7&sort_by=promoted&sort_direction=desc",
        )

    def test_a_page_number_cannot_be_anything_else(self):
        for value in (0, -1, "1", "1&x=2", None, True, 10**9):
            with self.subTest(page=value):
                with self.assertRaises(catalog.CatalogError):
                    catalog.catalog_url_for(value)

    def test_expected_page_count(self):
        self.assertEqual(catalog.expected_page_count(0, 24), 0)
        self.assertEqual(catalog.expected_page_count(1, 24), 1)
        self.assertEqual(catalog.expected_page_count(24, 24), 1)
        self.assertEqual(catalog.expected_page_count(25, 24), 2)
        self.assertEqual(catalog.expected_page_count(241, 24), 11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
