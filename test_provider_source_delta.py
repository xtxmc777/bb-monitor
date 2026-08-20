#!/usr/bin/env python3

"""Technical source delta.  Every fetcher here is injected; zero real network.

The cases that matter are the negative ones: a source we could not reach has
told us nothing, bytes moving is not a finding, and one page named by three
programmes is still one page.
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


def manifest(program="bugcrowd:acme", platform="bugcrowd", url=None,
             source_id="src-0001", kind="changelog", fetch_mode="feed",
             enabled=True, monitoring=True, public_only=True, version=1):
    return {
        "manifest_version": version,
        "monitoring_allowed": monitoring,
        "platform": platform,
        "program": program,
        "public_sources_only": public_only,
        "sources": [{
            "enabled": enabled,
            "fetch_mode": fetch_mode,
            "hostname": "docs.example",
            "id": source_id,
            "type": kind,
            "url": url or "https://docs.example/changelog",
        }],
    }


class Fetcher:
    """A scripted source: bodies in order, or an exception when told to fail."""

    def __init__(self, body=b"one", status=200, final=None,
                 content_type="text/html; charset=utf-8", fail=False):
        self.body = body
        self.status = status
        self.final = final
        self.content_type = content_type
        self.fail = fail
        self.calls = []

    def __call__(self, url, *, timeout=None):
        self.calls.append(url)
        if self.fail:
            raise OSError("source unreachable")
        return (self.status, self.final or url, self.content_type, self.body)


class DeltaFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-srcdelta.")
        self.root = Path(self._temporary.name)
        os.chmod(self.root, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def cycle(self, fetcher, manifests=None):
        return delta.reconcile(self.root, manifests or [manifest()],
                               fetcher=fetcher)

    def snapshots(self):
        directory = self.root / delta.STATE_DIRECTORY
        return sorted(directory.glob("*.json")) if directory.is_dir() else []


class InventoryTests(DeltaFixture):
    """What the real corpus actually contains, asserted as a contract."""

    def test_the_supported_shapes_match_the_real_manifest_corpus(self):
        # Eleven production manifests: fetch_mode feed x9 and page x2, every
        # source https and enabled, every manifest monitoring_allowed and
        # public_sources_only.
        self.assertEqual(sorted(delta.SUPPORTED_FETCH_MODES),
                         ["feed", "page"])
        self.assertEqual(delta.SUPPORTED_SCHEMES, ("https",))

    def test_a_disabled_source_is_skipped_by_name(self):
        _, summary = self.cycle(Fetcher(), [manifest(enabled=False)])
        self.assertEqual(summary[delta.OUTCOME_SKIPPED], 1)
        self.assertEqual(summary["skipped_by_reason"],
                         {delta.SKIP_DISABLED: 1})
        self.assertEqual(summary["sources_fetched"], 0)
        self.assertEqual(self.snapshots(), [])

    def test_an_unsupported_fetch_mode_is_skipped_not_attempted(self):
        fetcher = Fetcher()
        _, summary = self.cycle(fetcher, [manifest(fetch_mode="api")])
        self.assertEqual(summary["skipped_by_reason"],
                         {delta.SKIP_FETCH_MODE: 1})
        self.assertEqual(fetcher.calls, [])

    def test_an_unsupported_scheme_is_skipped_not_attempted(self):
        fetcher = Fetcher()
        _, summary = self.cycle(fetcher,
                                [manifest(url="http://docs.example/x")])
        self.assertEqual(summary["skipped_by_reason"], {delta.SKIP_SCHEME: 1})
        self.assertEqual(fetcher.calls, [])

    def test_a_manifest_without_permission_is_refused(self):
        for bad in (manifest(monitoring=False), manifest(public_only=False),
                    manifest(version=2)):
            with self.assertRaises(delta.SourceDeltaError):
                self.cycle(Fetcher(), [bad])

    def test_a_permission_flag_must_be_exactly_true(self):
        for value in (1, "true", "yes"):
            with self.assertRaises(delta.SourceDeltaError):
                self.cycle(Fetcher(), [manifest(monitoring=value)])


class BaselineTests(DeltaFixture):
    def test_a_first_observation_is_a_baseline_and_not_a_change(self):
        deltas, summary = self.cycle(Fetcher(body=b"one"))
        self.assertEqual(deltas, [])
        self.assertEqual(summary["baselines"], 1)
        self.assertEqual(summary["deltas"], 0)
        self.assertEqual(summary["snapshots_written"], 1)
        self.assertEqual(len(self.snapshots()), 1)

    def test_an_identical_replay_changes_nothing(self):
        self.cycle(Fetcher(body=b"one"))
        before = {p: p.read_bytes() for p in self.snapshots()}
        deltas, summary = self.cycle(Fetcher(body=b"one"))
        self.assertEqual(deltas, [])
        self.assertEqual(summary["deltas"], 0)
        self.assertEqual(summary["snapshots_written"], 0)
        self.assertEqual({p: p.read_bytes() for p in self.snapshots()}, before)

    def test_presentation_noise_alone_is_not_a_delta(self):
        """Trailing whitespace and line endings move the raw hash only."""

        self.cycle(Fetcher(body=b"one\ntwo"))
        deltas, summary = self.cycle(Fetcher(body=b"one  \r\ntwo\r\n\r\n"))
        self.assertEqual(deltas, [])
        self.assertEqual(summary["presentation_only"], 1)

    def test_a_real_change_is_exactly_one_delta(self):
        self.cycle(Fetcher(body=b"one"))
        deltas, summary = self.cycle(Fetcher(body=b"two"))
        self.assertEqual(len(deltas), 1)
        self.assertEqual(deltas[0]["change_classes"], [delta.CHANGE_CONTENT])
        self.assertEqual(summary["deltas"], 1)

    def test_the_same_changed_observation_next_cycle_is_silent(self):
        self.cycle(Fetcher(body=b"one"))
        self.cycle(Fetcher(body=b"two"))
        deltas, _ = self.cycle(Fetcher(body=b"two"))
        self.assertEqual(deltas, [])

    def test_a_to_b_to_a_is_two_genuine_deltas(self):
        self.cycle(Fetcher(body=b"one"))
        first, _ = self.cycle(Fetcher(body=b"two"))
        second, _ = self.cycle(Fetcher(body=b"one"))
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertEqual(first[0]["current"]["normalized_sha256"],
                         second[0]["previous"]["normalized_sha256"])


class ObservationClassTests(DeltaFixture):
    def test_a_status_move_is_reported_as_a_status_change(self):
        self.cycle(Fetcher(body=b"one", status=200))
        deltas, _ = self.cycle(Fetcher(body=b"one", status=404))
        self.assertEqual(len(deltas), 1)
        self.assertIn(delta.CHANGE_STATUS, deltas[0]["change_classes"])
        self.assertEqual(deltas[0]["previous"]["status"], 200)
        self.assertEqual(deltas[0]["current"]["status"], 404)

    def test_a_redirect_move_is_reported_as_a_redirect_change(self):
        self.cycle(Fetcher(body=b"one",
                           final="https://docs.example/changelog"))
        deltas, _ = self.cycle(Fetcher(body=b"one",
                                       final="https://docs.example/news"))
        self.assertEqual(len(deltas), 1)
        self.assertIn(delta.CHANGE_REDIRECT, deltas[0]["change_classes"])

    def test_a_title_move_is_reported_as_a_title_change(self):
        self.cycle(Fetcher(body=b"<html><title>Changelog</title>x</html>"))
        deltas, _ = self.cycle(
            Fetcher(body=b"<html><title>Release notes</title>x</html>"))
        self.assertEqual(len(deltas), 1)
        self.assertIn(delta.CHANGE_TITLE, deltas[0]["change_classes"])
        self.assertEqual(deltas[0]["previous"]["title"], "Changelog")
        self.assertEqual(deltas[0]["current"]["title"], "Release notes")

    def test_a_title_is_only_read_from_html(self):
        fetcher = Fetcher(body=b"<title>Not html</title>",
                          content_type="application/json")
        self.cycle(fetcher)
        snapshot = json.loads(self.snapshots()[0].read_text())
        self.assertIsNone(snapshot["title"])

    def test_several_classes_travel_together(self):
        self.cycle(Fetcher(body=b"<html><title>A</title>one</html>",
                           status=200))
        deltas, _ = self.cycle(
            Fetcher(body=b"<html><title>B</title>two</html>", status=301,
                    final="https://docs.example/moved"))
        self.assertEqual(sorted(deltas[0]["change_classes"]),
                         sorted([delta.CHANGE_CONTENT, delta.CHANGE_REDIRECT,
                                 delta.CHANGE_STATUS, delta.CHANGE_TITLE]))

    def test_every_class_is_reviewed_vocabulary(self):
        self.cycle(Fetcher(body=b"one"))
        deltas, _ = self.cycle(Fetcher(body=b"two", status=500))
        for name in deltas[0]["change_classes"]:
            self.assertIn(name, delta.CHANGE_CLASSES)

    def test_no_class_claims_a_security_consequence(self):
        for name in delta.CHANGE_CLASSES:
            lowered = name.lower()
            for forbidden in ("vuln", "security", "exposed", "leak", "risk",
                              "critical"):
                self.assertNotIn(forbidden, lowered)


class FailureTests(DeltaFixture):
    def test_a_fetch_failure_preserves_the_last_accepted_snapshot(self):
        self.cycle(Fetcher(body=b"one"))
        before = {p: p.read_bytes() for p in self.snapshots()}
        deltas, summary = self.cycle(Fetcher(fail=True))
        self.assertEqual(deltas, [])
        self.assertEqual(summary[delta.OUTCOME_FETCH_FAILED], 1)
        self.assertEqual(summary["fetch_failures"], 1)
        self.assertEqual({p: p.read_bytes() for p in self.snapshots()}, before)

    def test_a_failure_never_manufactures_a_removal(self):
        self.cycle(Fetcher(body=b"one"))
        deltas, _ = self.cycle(Fetcher(fail=True))
        self.assertEqual(deltas, [])
        self.assertEqual(len(self.snapshots()), 1)

    def test_a_failure_before_any_baseline_creates_nothing(self):
        deltas, summary = self.cycle(Fetcher(fail=True))
        self.assertEqual(deltas, [])
        self.assertEqual(summary["baselines"], 0)
        self.assertEqual(self.snapshots(), [])

    def test_recovery_with_the_same_content_is_silent(self):
        self.cycle(Fetcher(body=b"one"))
        self.cycle(Fetcher(fail=True))
        deltas, _ = self.cycle(Fetcher(body=b"one"))
        self.assertEqual(deltas, [])

    def test_recovery_with_changed_content_is_one_delta(self):
        self.cycle(Fetcher(body=b"one"))
        self.cycle(Fetcher(fail=True))
        deltas, _ = self.cycle(Fetcher(body=b"two"))
        self.assertEqual(len(deltas), 1)
        self.assertEqual(deltas[0]["change_classes"], [delta.CHANGE_CONTENT])


class IdentityTests(DeltaFixture):
    """One page is one page, however many programmes name it."""

    ALIASES = (
        "https://docs.example/changelog",
        "https://DOCS.EXAMPLE/changelog",
        "https://docs.example:443/changelog",
        "https://docs.example/changelog#latest",
    )

    def test_url_aliases_resolve_to_one_source_key(self):
        keys = {delta.source_key(url) for url in self.ALIASES}
        self.assertEqual(len(keys), 1)

    def test_case_below_the_host_is_not_folded(self):
        self.assertNotEqual(
            delta.source_key("https://docs.example/Changelog"),
            delta.source_key("https://docs.example/changelog"))

    def test_a_query_is_part_of_the_identity(self):
        self.assertNotEqual(
            delta.source_key("https://docs.example/c?page=1"),
            delta.source_key("https://docs.example/c?page=2"))

    def test_aliases_never_create_a_second_snapshot(self):
        manifests = [manifest(program=f"bugcrowd:p{index}", url=url,
                              source_id=f"src-{index}")
                     for index, url in enumerate(self.ALIASES)]
        fetcher = Fetcher(body=b"one")
        _, summary = self.cycle(fetcher, manifests)
        self.assertEqual(len(self.snapshots()), 1)
        self.assertEqual(summary["sources_fetched"], 1)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual(summary["baselines"], 4)

    def test_one_shared_source_gives_every_programme_its_own_delta(self):
        """Eleven real manifests name only four distinct sources."""

        manifests = [manifest(program=f"bugcrowd:p{index}",
                              source_id=f"src-{index}")
                     for index in range(3)]
        self.cycle(Fetcher(body=b"one"), manifests)
        fetcher = Fetcher(body=b"two")
        deltas, summary = self.cycle(fetcher, manifests)
        self.assertEqual(len(deltas), 3)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual({d["program"] for d in deltas},
                         {"bugcrowd:p0", "bugcrowd:p1", "bugcrowd:p2"})
        self.assertEqual(len({d["source_key"] for d in deltas}), 1)

    def test_credentials_in_a_url_are_refused(self):
        with self.assertRaises(delta.SourceDeltaError):
            delta.canonical_url("https://user:pass@docs.example/c")


class ProvenanceTests(DeltaFixture):
    def test_manifest_provenance_survives_into_the_delta(self):
        self.cycle(Fetcher(body=b"one"),
                   [manifest(source_id="src-abc", kind="product_updates",
                             fetch_mode="page", platform="intigriti",
                             program="intigriti:acme")])
        deltas, _ = self.cycle(
            Fetcher(body=b"two"),
            [manifest(source_id="src-abc", kind="product_updates",
                      fetch_mode="page", platform="intigriti",
                      program="intigriti:acme")])
        self.assertEqual(len(deltas), 1)
        row = deltas[0]
        self.assertEqual(row["source_id"], "src-abc")
        self.assertEqual(row["source_type"], "product_updates")
        self.assertEqual(row["fetch_mode"], "page")
        self.assertEqual(row["platform"], "intigriti")
        self.assertEqual(row["program"], "intigriti:acme")
        self.assertEqual(set(row), set(delta.DELTA_FIELDS))

    def test_no_source_is_ever_discovered(self):
        """Behavioural first: every fetched url came from a manifest.

        A word blacklist would fail on ``TITLE_RE.search`` and on a docstring
        that says we do not guess, so the structural half checks the markers a
        crawler actually needs -- link extraction and url construction.
        """

        urls = ["https://docs.example/a", "https://docs.example/b"]
        manifests = [manifest(program=f"bugcrowd:p{index}", url=url,
                              source_id=f"src-{index}")
                     for index, url in enumerate(urls)]
        fetcher = Fetcher(body=b"<html><a href='/secret'>x</a></html>")
        self.cycle(fetcher, manifests)
        self.assertEqual(sorted(fetcher.calls), sorted(urls))

        body = Path(delta.__file__).read_text(
            encoding="utf-8").split('"""', 2)[2].lower()
        for forbidden in ("href", "urljoin", "sitemap", "robots.txt",
                          "findall", "iter_links"):
            self.assertNotIn(forbidden, body)

    def test_no_provider_or_account_module_is_reachable(self):
        source = Path(delta.__file__).read_text(encoding="utf-8")
        for forbidden in ("provider_auth", "provider_intigriti",
                          "provider_bugcrowd", "bbprogram", "toolkit",
                          "telegram"):
            self.assertNotIn(forbidden, source)


class ContentEvidenceTests(DeltaFixture):
    """The bytes that produced the hashes, kept so a later phase reads them.

    Refetching later would read a different document: between noticing a change
    and reading it, the source is free to move again.
    """

    def blobs(self):
        directory = self.root / delta.CONTENT_DIRECTORY
        return sorted(directory.glob("*.blob")) if directory.is_dir() else []

    def snapshot(self):
        return json.loads(self.snapshots()[0].read_text())

    def test_an_accepted_fetch_retains_the_exact_body(self):
        body = b"<html><title>A</title>one</html>"
        self.cycle(Fetcher(body=body))
        self.assertEqual(len(self.blobs()), 1)
        self.assertEqual(self.blobs()[0].read_bytes(), body)

    def test_the_blob_hashes_to_the_snapshot_raw_hash(self):
        self.cycle(Fetcher(body=b"one"))
        stored = self.snapshot()
        payload = delta.read_content(self.root, stored["raw_sha256"])
        self.assertEqual(
            hashlib.sha256(payload).hexdigest(), stored["raw_sha256"])
        self.assertEqual(stored["content_ref"],
                         f"{delta.CONTENT_DIRECTORY}/{stored['raw_sha256']}.blob")

    def test_identical_content_is_stored_once(self):
        manifests = [manifest(program=f"bugcrowd:p{index}",
                              url=f"https://docs.example/c{index}",
                              source_id=f"src-{index}")
                     for index in range(3)]
        self.cycle(Fetcher(body=b"same"), manifests)
        self.assertEqual(len(self.blobs()), 1)
        self.assertEqual(len(self.snapshots()), 3)

    def test_a_fetch_failure_creates_no_blob_and_moves_no_snapshot(self):
        self.cycle(Fetcher(body=b"one"))
        before_blobs = {p: p.read_bytes() for p in self.blobs()}
        before_snaps = {p: p.read_bytes() for p in self.snapshots()}
        self.cycle(Fetcher(fail=True))
        self.assertEqual({p: p.read_bytes() for p in self.blobs()},
                         before_blobs)
        self.assertEqual({p: p.read_bytes() for p in self.snapshots()},
                         before_snaps)

    def test_a_corrupt_blob_fails_closed(self):
        self.cycle(Fetcher(body=b"one"))
        stored = self.snapshot()
        self.blobs()[0].write_bytes(b"tampered")
        with self.assertRaises(delta.SourceDeltaError):
            delta.read_content(self.root, stored["raw_sha256"])

    def test_a_missing_blob_reads_as_absent_not_as_wrong(self):
        self.cycle(Fetcher(body=b"one"))
        stored = self.snapshot()
        self.blobs()[0].unlink()
        self.assertIsNone(delta.read_content(self.root, stored["raw_sha256"]))

    def test_a_to_b_to_a_keeps_exact_evidence_for_every_version(self):
        seen = []
        for body in (b"version-a", b"version-b", b"version-a"):
            self.cycle(Fetcher(body=body))
            seen.append(self.snapshot()["raw_sha256"])
        # Two distinct documents, three observations, and both are readable.
        self.assertEqual(len(set(seen)), 2)
        self.assertEqual(len(self.blobs()), 2)
        for digest, expected in ((seen[0], b"version-a"), (seen[1], b"version-b")):
            self.assertEqual(delta.read_content(self.root, digest), expected)

    def test_a_later_phase_reads_b_after_the_source_moved_to_c(self):
        """The whole point of K.1, asserted end to end and without a network.

        The delta says B is what changed; by the time anybody looks, the source
        already serves C.  Reading the retained blob still yields B.
        """

        self.cycle(Fetcher(body=b"version-a"))
        deltas, _ = self.cycle(Fetcher(body=b"version-b"))
        self.assertEqual(len(deltas), 1)
        changed = deltas[0]["current"]["raw_sha256"]

        # The source moves on before anybody reads the evidence.
        self.cycle(Fetcher(body=b"version-c"))

        self.assertEqual(delta.read_content(self.root, changed), b"version-b")

    def test_an_oversized_body_is_refused_rather_than_truncated(self):
        with self.assertRaises(delta.SourceDeltaError):
            delta.write_content(self.root,
                                b"x" * (delta.MAX_RESPONSE_BYTES + 1))

    def test_a_malformed_content_address_is_refused(self):
        for bad in ("", "zz", "g" * 64, "A" * 64):
            with self.assertRaises(delta.SourceDeltaError):
                delta.content_path(self.root, bad)


class DurabilityTests(DeltaFixture):
    def test_a_corrupt_snapshot_fails_closed(self):
        self.cycle(Fetcher(body=b"one"))
        path = self.snapshots()[0]
        stored = json.loads(path.read_text())
        for payload in (b"{not json",
                        json.dumps(dict(stored, source_key="0" * 64)).encode(),
                        json.dumps(dict(stored,
                                        snapshot_schema_version=9)).encode(),
                        json.dumps(dict(stored,
                                        canonical_url="https://evil.example/x")
                                   ).encode()):
            path.write_bytes(payload)
            with self.assertRaises(delta.SourceDeltaError):
                delta.read_snapshot(self.root, stored["source_key"])

    def test_a_missing_field_fails_closed(self):
        self.cycle(Fetcher(body=b"one"))
        path = self.snapshots()[0]
        stored = json.loads(path.read_text())
        stored.pop("title")
        path.write_bytes(json.dumps(stored).encode())
        with self.assertRaises(delta.SourceDeltaError):
            delta.read_snapshot(self.root, json.loads(
                self.snapshots()[0].read_text())["source_key"])

    def test_a_failing_sink_leaves_the_memory_untouched(self):
        self.cycle(Fetcher(body=b"one"))
        before = {p: p.read_bytes() for p in self.snapshots()}

        def refuse(_delta):
            raise RuntimeError("consumer is down")

        with self.assertRaises(RuntimeError):
            delta.reconcile(self.root, [manifest()],
                            fetcher=Fetcher(body=b"two"), sink=refuse)
        self.assertEqual({p: p.read_bytes() for p in self.snapshots()}, before)
        deltas, _ = self.cycle(Fetcher(body=b"two"))
        self.assertEqual(len(deltas), 1)

    def test_state_is_owner_only(self):
        self.cycle(Fetcher(body=b"one"))
        for path in (self.root / delta.STATE_DIRECTORY).rglob("*"):
            self.assertEqual(path.lstat().st_mode & 0o077, 0, str(path))

    def test_a_relative_root_is_refused(self):
        with self.assertRaises(delta.SourceDeltaError):
            delta.reconcile("relative/root", [manifest()],
                            fetcher=Fetcher(body=b"one"))

    def test_an_oversized_body_is_bounded_by_the_reader(self):
        self.assertEqual(delta.MAX_RESPONSE_BYTES, 2 * 1024 * 1024)
        self.assertEqual(delta.USER_AGENT, "bb-monitor-source-delta/1")


if __name__ == "__main__":
    unittest.main()
