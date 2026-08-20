#!/usr/bin/env python3

"""Surface extraction from retained evidence.  No network exists here at all.

The corpus is three RSS/XML changelog feeds and one HTML product-update page,
so those are the two shapes the tests exercise.  The important negatives: a
document nobody could decode does not become an empty document, and nothing
here calls a string an exposure.
"""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_source_delta as delta  # noqa: E402
import provider_surface_extract as surface  # noqa: E402


FEED_A = (b'<?xml version="1.0"?><rss><channel>'
          b'<item><link>https://docs.example/api/v1/users</link></item>'
          b'<item><link>https://docs.example/changelog</link></item>'
          b'</channel></rss>')
FEED_B = (b'<?xml version="1.0"?><rss><channel>'
          b'<item><link>https://docs.example/api/v1/users</link></item>'
          b'<item><link>https://docs.example/api/v2/tokens</link></item>'
          b'</channel></rss>')
PAGE_A = (b'<html><body><a href="https://app.example/dashboard">x</a>'
          b'<a href="https://cdn.example/assets/app.js">y</a></body></html>')

KEY = "a" * 64


def digest(body):
    return hashlib.sha256(body).hexdigest()


class SurfaceFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-surface.")
        self.root = Path(self._temporary.name)
        os.chmod(self.root, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def run_once(self, body, content_type="application/rss+xml",
                 source_key=KEY, sink=None):
        return surface.reconcile(self.root, source_key=source_key,
                                 content_sha256=digest(body), body=body,
                                 content_type=content_type, sink=sink)

    def values(self, rows, kind=None):
        return sorted(row["value"] for row in rows
                      if kind is None or row["surface_type"] == kind)

    def stored(self, source_key=KEY):
        return surface.read_state(self.root, source_key)


class ExtractionTests(SurfaceFixture):
    def test_the_xml_corpus_shape_is_supported(self):
        result = self.run_once(FEED_A)
        self.assertEqual(result["outcome"], "BASELINE")
        surfaces = result["state"]["surfaces"]
        self.assertIn("https://docs.example/api/v1/users",
                      self.values(surfaces, surface.SURFACE_URL))
        self.assertEqual(self.values(surfaces, surface.SURFACE_HOSTNAME),
                         ["docs.example"])
        self.assertIn("/api/v1/users",
                      self.values(surfaces, surface.SURFACE_PATH))
        self.assertEqual(self.values(surfaces, surface.SURFACE_VERSION_REF),
                         ["v1"])

    def test_the_html_corpus_shape_is_supported(self):
        result = self.run_once(PAGE_A, content_type="text/html; charset=utf-8")
        surfaces = result["state"]["surfaces"]
        self.assertEqual(self.values(surfaces, surface.SURFACE_HOSTNAME),
                         ["app.example", "cdn.example"])
        self.assertIn("https://cdn.example/assets/app.js",
                      self.values(surfaces, surface.SURFACE_URL))

    def test_no_document_is_ever_parsed_structurally(self):
        """Untrusted markup never becomes a document object."""

        source = Path(surface.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ("ElementTree", "xml.etree", "html.parser",
                          "HTMLParser", "minidom", "lxml", "BeautifulSoup"):
            self.assertNotIn(forbidden, body)

    def test_a_relative_reference_is_not_invented_into_an_address(self):
        result = self.run_once(b'<html><a href="/relative/only">x</a></html>',
                               content_type="text/html")
        self.assertEqual(result["state"]["surfaces"], [])

    def test_a_hostless_or_bare_scheme_string_is_ignored(self):
        result = self.run_once(b"<html>https://localhost/x https://x</html>",
                               content_type="text/html")
        self.assertEqual(self.values(result["state"]["surfaces"],
                                     surface.SURFACE_HOSTNAME), [])

    def test_trailing_punctuation_is_trimmed_from_a_url(self):
        result = self.run_once(
            b"<html>see https://docs.example/a/b.</html>",
            content_type="text/html")
        self.assertIn("https://docs.example/a/b",
                      self.values(result["state"]["surfaces"],
                                  surface.SURFACE_URL))

    def test_every_surface_type_is_reviewed_vocabulary(self):
        result = self.run_once(FEED_B)
        for row in result["state"]["surfaces"]:
            self.assertIn(row["surface_type"], surface.SURFACE_TYPES)

    def test_no_surface_word_claims_a_security_consequence(self):
        for name in surface.SURFACE_TYPES + surface.SURFACE_DELTA_TYPES:
            lowered = name.lower()
            for forbidden in ("attack", "exposure", "exposed", "vuln",
                              "security", "risk", "finding"):
                self.assertNotIn(forbidden, lowered)


class BaselineAndDeltaTests(SurfaceFixture):
    def test_a_first_extraction_is_a_baseline_and_announces_nothing(self):
        emitted = []
        result = self.run_once(FEED_A, sink=emitted.append)
        self.assertEqual(result["outcome"], "BASELINE")
        self.assertEqual(result["deltas"], [])
        self.assertEqual(emitted, [])
        self.assertIsNotNone(self.stored())

    def test_identical_content_is_not_extracted_twice(self):
        self.run_once(FEED_A)
        result = self.run_once(FEED_A)
        self.assertEqual(result["outcome"], "ALREADY_EXTRACTED")
        self.assertEqual(result["deltas"], [])
        self.assertIsNone(result["state"])

    def test_a_new_url_is_one_surface_added(self):
        self.run_once(FEED_A)
        result = self.run_once(FEED_B)
        self.assertEqual(result["outcome"], "EXTRACTED")
        added = [row for row in result["deltas"]
                 if row["delta_type"] == surface.DELTA_ADDED
                 and row["surface_type"] == surface.SURFACE_URL]
        self.assertEqual([row["value"] for row in added],
                         ["https://docs.example/api/v2/tokens"])

    def test_a_vanished_url_is_one_surface_removed(self):
        self.run_once(FEED_B)
        result = self.run_once(FEED_A)
        removed = [row for row in result["deltas"]
                   if row["delta_type"] == surface.DELTA_REMOVED
                   and row["surface_type"] == surface.SURFACE_URL]
        self.assertEqual([row["value"] for row in removed],
                         ["https://docs.example/api/v2/tokens"])

    def test_a_new_version_segment_is_reported_as_its_own_surface(self):
        self.run_once(FEED_A)
        result = self.run_once(FEED_B)
        added = self.values([row for row in result["deltas"]
                             if row["delta_type"] == surface.DELTA_ADDED],
                            surface.SURFACE_VERSION_REF)
        self.assertEqual(added, ["v2"])

    def test_a_to_b_to_a_reverses_its_own_changes(self):
        self.run_once(FEED_A)
        forward = self.run_once(FEED_B)["deltas"]
        backward = self.run_once(FEED_A)["deltas"]
        added = {(r["surface_type"], r["value"]) for r in forward
                 if r["delta_type"] == surface.DELTA_ADDED}
        removed = {(r["surface_type"], r["value"]) for r in backward
                   if r["delta_type"] == surface.DELTA_REMOVED}
        self.assertTrue(added)
        self.assertEqual(added, removed)

    def test_a_repeated_mention_is_not_a_surface_change(self):
        once = b"<html>https://docs.example/a</html>"
        twice = b"<html>https://docs.example/a https://docs.example/a</html>"
        self.run_once(once, content_type="text/html")
        result = self.run_once(twice, content_type="text/html")
        self.assertEqual(result["outcome"], "EXTRACTED")
        self.assertEqual(result["deltas"], [])
        self.assertEqual(
            [row["occurrences"] for row in result["state"]["surfaces"]
             if row["surface_type"] == surface.SURFACE_URL], [2])

    def test_every_delta_type_is_reviewed_vocabulary(self):
        self.run_once(FEED_A)
        for row in self.run_once(FEED_B)["deltas"]:
            self.assertIn(row["delta_type"], surface.SURFACE_DELTA_TYPES)
            self.assertEqual(set(row), set(surface.DELTA_FIELDS))


class FailureTests(SurfaceFixture):
    def test_an_unsupported_content_type_is_explicit_and_advances_nothing(self):
        result = self.run_once(FEED_A, content_type="application/pdf")
        self.assertEqual(result["outcome"], "SKIPPED")
        self.assertEqual(result["reason"], surface.SKIP_UNSUPPORTED_TYPE)
        self.assertIsNone(self.stored())

    def test_undecodable_content_is_refused_and_leaves_the_baseline(self):
        self.run_once(FEED_A)
        before = self.stored()
        broken = b"<html>\xff\xfe not utf-8</html>"
        result = self.run_once(broken, content_type="text/html")
        self.assertEqual(result["outcome"], "SKIPPED")
        self.assertEqual(result["reason"], surface.SKIP_NOT_UTF8)
        self.assertIsNone(result["state"])
        self.assertEqual(self.stored(), before)

    def test_missing_content_evidence_is_named_not_guessed(self):
        result = surface.reconcile(self.root, source_key=KEY,
                                   content_sha256=digest(FEED_A), body=None,
                                   content_type="application/rss+xml")
        self.assertEqual(result["reason"], surface.SKIP_CONTENT_MISSING)
        self.assertIsNone(self.stored())

    def test_a_body_that_does_not_match_its_address_fails_closed(self):
        with self.assertRaises(surface.SurfaceExtractError):
            surface.reconcile(self.root, source_key=KEY,
                              content_sha256=digest(FEED_A), body=FEED_B,
                              content_type="application/rss+xml")

    def test_a_failing_sink_leaves_the_baseline_untouched(self):
        self.run_once(FEED_A)
        before = self.stored()

        def refuse(_row):
            raise RuntimeError("consumer is down")

        with self.assertRaises(RuntimeError):
            self.run_once(FEED_B, sink=refuse)
        self.assertEqual(self.stored(), before)
        self.assertTrue(self.run_once(FEED_B)["deltas"])

    def test_a_corrupt_state_fails_closed(self):
        self.run_once(FEED_A)
        path = surface.state_path(self.root, KEY)
        stored = json.loads(path.read_text())
        for payload in (b"{not json",
                        json.dumps(dict(stored, source_key="b" * 64)).encode(),
                        json.dumps(dict(stored,
                                        surface_state_schema_version=9)).encode(),
                        json.dumps(dict(stored, surfaces=[{
                            "occurrences": 1, "surface_type": "SECRET",
                            "value": "x"}])).encode()):
            path.write_bytes(payload)
            with self.assertRaises(surface.SurfaceExtractError):
                surface.read_state(self.root, KEY)

    def test_state_is_owner_only(self):
        self.run_once(FEED_A)
        for path in (self.root / surface.STATE_DIRECTORY).rglob("*"):
            self.assertEqual(path.lstat().st_mode & 0o077, 0, str(path))


class ProvenanceTests(SurfaceFixture):
    def test_every_delta_points_at_the_exact_retained_content(self):
        self.run_once(FEED_A)
        result = self.run_once(FEED_B)
        for row in result["deltas"]:
            self.assertEqual(row["content_sha256"], digest(FEED_B))
            self.assertEqual(row["previous_content_sha256"], digest(FEED_A))
            self.assertEqual(row["source_key"], KEY)

    def test_two_sources_keep_separate_inventories(self):
        other = "b" * 64
        self.run_once(FEED_A)
        result = self.run_once(FEED_B, source_key=other)
        self.assertEqual(result["outcome"], "BASELINE")
        self.assertNotEqual(self.stored()["content_sha256"],
                            self.stored(other)["content_sha256"])

    def test_the_extractor_has_no_network_client_at_all(self):
        source = Path(surface.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ("urlopen", "import requests", "http.client",
                          "socket", "urllib.request", "Request(", "fetch("):
            self.assertNotIn(forbidden, body)

    def test_nothing_is_ever_discovered(self):
        source = Path(surface.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ("sitemap", "robots.txt", "crawl", "urljoin"):
            self.assertNotIn(forbidden.lower(), body.lower())


class EndToEndTests(SurfaceFixture):
    """Technical Delta hands over the blob; extraction never asks the network."""

    def test_extraction_reads_the_blob_technical_delta_retained(self):
        body = FEED_B
        stored = delta.write_content(self.root, body)
        self.assertEqual(stored, digest(body))
        retained = delta.read_content(self.root, stored)
        result = surface.reconcile(self.root, source_key=KEY,
                                   content_sha256=stored, body=retained,
                                   content_type="application/rss+xml")
        self.assertEqual(result["outcome"], "BASELINE")
        self.assertIn("https://docs.example/api/v2/tokens",
                      self.values(result["state"]["surfaces"],
                                  surface.SURFACE_URL))

    def test_extraction_uses_b_after_the_source_already_moved_to_c(self):
        first = delta.write_content(self.root, FEED_A)
        second = delta.write_content(self.root, FEED_B)
        delta.write_content(self.root, b"<rss>version c</rss>")

        surface.reconcile(self.root, source_key=KEY, content_sha256=first,
                          body=delta.read_content(self.root, first),
                          content_type="application/rss+xml")
        result = surface.reconcile(self.root, source_key=KEY,
                                   content_sha256=second,
                                   body=delta.read_content(self.root, second),
                                   content_type="application/rss+xml")
        added = self.values([row for row in result["deltas"]
                             if row["delta_type"] == surface.DELTA_ADDED],
                            surface.SURFACE_URL)
        self.assertEqual(added, ["https://docs.example/api/v2/tokens"])


if __name__ == "__main__":
    unittest.main()
