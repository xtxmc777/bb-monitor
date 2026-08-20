#!/usr/bin/env python3

"""What the technical radar must never do, stated as tests."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import provider_source_delta as technical
import provider_surface_extract as surface
import provider_technical_radar as radar


PAGE_A = (b"<html><head><title>Programme</title></head><body>"
          b"<a href='https://alpha.example.com/api/v1/status'>one</a>"
          b"</body></html>")
PAGE_B = (b"<html><head><title>Programme</title></head><body>"
          b"<a href='https://alpha.example.com/api/v1/status'>one</a>"
          b"<a href='https://beta.example.com/api/v2/orders'>two</a>"
          b"</body></html>")

URL = "https://sources.example.com/programme"


def manifest(program, *urls, allowed=True):
    return {
        "manifest_version": 1,
        "monitoring_allowed": allowed,
        "public_sources_only": True,
        "platform": "unknown",
        "program": program,
        "sources": [
            {"enabled": True, "fetch_mode": "page", "hostname": "sources.example.com",
             "id": f"source-{index}", "type": "changelog", "url": url}
            for index, url in enumerate(urls)
        ],
    }


class Fetcher:
    """A source under our control, so the network is never asked anything."""

    def __init__(self, body=PAGE_A, status=200, final_url=None,
                 content_type="text/html; charset=utf-8"):
        self.body = body
        self.status = status
        self.final_url = final_url
        self.content_type = content_type
        self.calls = []
        self.explode = False

    def __call__(self, url, *, timeout=None):
        self.calls.append(url)
        if self.explode:
            raise OSError("source unreachable")
        return (self.status, self.final_url or url, self.content_type, self.body)


class RadarTest(unittest.TestCase):

    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.root = self.temporary.name
        self.addCleanup(self.temporary.cleanup)

    def cycle(self, fetcher, manifests=None):
        return radar.run_cycle(
            manifests=manifests or [manifest("programme-one", URL)],
            state_root=self.root, fetcher=fetcher)

    # 2 -- first observation of both layers announces nothing.
    def test_first_cycle_is_a_baseline_and_says_nothing(self):
        fetcher = Fetcher()
        events, summary = self.cycle(fetcher)
        self.assertEqual(events, [])
        self.assertEqual(summary["technical"]["baselines"], 1)
        self.assertEqual(summary["surface"]["baselines"], 1)
        self.assertEqual(len(fetcher.calls), 1)

    # 3 -- an identical second cycle is silent and does not re-extract.
    def test_identical_second_cycle_changes_nothing(self):
        self.cycle(Fetcher())
        events, summary = self.cycle(Fetcher())
        self.assertEqual(events, [])
        self.assertEqual(summary["technical"]["deltas"], 0)
        self.assertEqual(summary["surface"]["already_extracted"], 1)
        self.assertEqual(summary["surface"]["extracted"], 0)

    # 4 + 5 -- one changed source is one event carrying its own surfaces.
    def test_content_change_is_exactly_one_bounded_event(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["event_type"], radar.EVENT_SOURCE_CHANGED)
        self.assertEqual(event["change_classes"], [technical.CHANGE_CONTENT])
        self.assertEqual(set(event), set(radar.EVENT_FIELDS))
        added = {row["value"] for row in event["surfaces_added"]}
        self.assertIn("beta.example.com", added)
        self.assertIn("https://beta.example.com/api/v2/orders", added)
        self.assertIn("v2", added)
        self.assertEqual(event["surfaces_removed"], [])
        # The surfaces ride the one event; they are never separate messages.
        self.assertEqual(event["surfaces_added_count"],
                         len(event["surfaces_added"]))

    # 6 -- going back is a real change, not an absence of one.
    def test_reverse_change_is_reported_as_a_removal(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        events, _ = self.cycle(Fetcher(PAGE_A))
        self.assertEqual(len(events), 1)
        removed = {row["value"] for row in events[0]["surfaces_removed"]}
        self.assertIn("beta.example.com", removed)
        self.assertEqual(events[0]["surfaces_added"], [])

    # 7 -- a source we could not reach has told us nothing.
    def test_fetch_failure_leaves_both_baselines_untouched(self):
        self.cycle(Fetcher(PAGE_A))
        before = technical.read_snapshot(self.root, technical.source_key(URL))
        surface_before = surface.read_state(self.root, technical.source_key(URL))

        broken = Fetcher(PAGE_B)
        broken.explode = True
        events, summary = self.cycle(broken)

        self.assertEqual(events, [])
        self.assertEqual(summary["technical"]["fetch_failures"], 1)
        self.assertEqual(
            before, technical.read_snapshot(self.root, technical.source_key(URL)))
        self.assertEqual(
            surface_before, surface.read_state(self.root, technical.source_key(URL)))

    # 8 -- a document we could not read stays retryable, byte for byte.
    def test_parser_failure_keeps_the_evidence_and_the_baseline(self):
        self.cycle(Fetcher(PAGE_A))
        undecodable = b"\xff\xfe<html><title>Programme</title></html>"
        events, summary = self.cycle(Fetcher(undecodable))

        key = technical.source_key(URL)
        state = surface.read_state(self.root, key)
        # K accepted the change; L refused to guess at it.
        self.assertEqual(summary["surface"]["skipped_by_reason"],
                         {surface.SKIP_NOT_UTF8: 1})
        self.assertEqual(state["content_sha256"],
                         technical.build_snapshot(
                             URL, status=200, final_url=URL,
                             content_type="text/html; charset=utf-8",
                             body=PAGE_A)["raw_sha256"])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["surfaces_added"], [])
        # The exact bytes are still on disk, addressed by the new snapshot.
        snapshot = technical.read_snapshot(self.root, key)
        self.assertEqual(technical.read_content(self.root, snapshot["raw_sha256"]),
                         undecodable)

    # 9 -- a status move is representable with no content evidence change.
    def test_status_change_without_content_change(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_A, status=503))
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["change_classes"], [technical.CHANGE_STATUS])
        self.assertEqual(event["previous_content_sha256"],
                         event["current_content_sha256"])
        self.assertEqual(event["surfaces_added"], [])
        self.assertIn("status", radar.render_event(event).lower())

    # 1 + 10 -- the same page named many times is one fetch and one event.
    def test_repeated_manifest_references_are_one_fetch_and_one_event(self):
        manifests = [manifest("programme-one", URL),
                     manifest("programme-one", URL, URL),
                     manifest("programme-one", URL)]
        first = Fetcher(PAGE_A)
        radar.run_cycle(manifests=manifests, state_root=self.root, fetcher=first)
        self.assertEqual(len(first.calls), 1)

        second = Fetcher(PAGE_B)
        events, summary = radar.run_cycle(manifests=manifests,
                                          state_root=self.root, fetcher=second)
        self.assertEqual(len(second.calls), 1)
        self.assertEqual(summary["manifest_rows"], 4)
        self.assertEqual(len(events), 1)

    def test_distinct_programmes_naming_one_source_each_hear_about_it(self):
        manifests = [manifest("programme-one", URL), manifest("programme-two", URL)]
        radar.run_cycle(manifests=manifests, state_root=self.root,
                        fetcher=Fetcher(PAGE_A))
        fetcher = Fetcher(PAGE_B)
        events, _ = radar.run_cycle(manifests=manifests, state_root=self.root,
                                    fetcher=fetcher)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual(len(events), 2)
        self.assertEqual({event["source_intelligence_label"] for event in events},
                         {"programme-one", "programme-two"})
        # Same source, different label: two events, two identities.
        self.assertEqual(len({event["event_id"] for event in events}), 2)

    # 11 -- identity is a function of what happened, not of when we looked.
    def test_event_identity_is_deterministic_across_recomputation(self):
        self.cycle(Fetcher(PAGE_A))
        snapshot = dict(self.__dict__)  # nothing to carry; kept explicit
        del snapshot
        events, _ = self.cycle(Fetcher(PAGE_B))
        first = events[0]
        rebuilt = dict(first)
        rebuilt["event_id"] = None
        self.assertEqual(radar.event_id_for(rebuilt), first["event_id"])

        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        radar.run_cycle(manifests=[manifest("programme-one", URL)],
                        state_root=other.name, fetcher=Fetcher(PAGE_A))
        again, _ = radar.run_cycle(manifests=[manifest("programme-one", URL)],
                                   state_root=other.name, fetcher=Fetcher(PAGE_B))
        # The same change observed on a different machine is the same event.
        self.assertEqual(again[0]["event_id"], first["event_id"])

    # 12 -- what this lane does not know, it says.
    def test_no_provider_is_claimed_in_the_record_or_the_message(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        event = events[0]
        self.assertEqual(event["provider_binding"], radar.BINDING_UNKNOWN)
        self.assertNotIn("provider_program_key", event)
        message = radar.render_event(event)
        # The fixed sentence refuses these claims by name, so the words it
        # contains are checked apart from the part that reports the change.
        self.assertTrue(message.endswith(radar.DISCLAIMER))
        observed = message[: -len(radar.DISCLAIMER)]
        for claim in ("bugcrowd", "intigriti", "in scope", "vulnerab",
                      "exploit", "security", "because", "target"):
            self.assertNotIn(claim, observed.lower(), claim)
        self.assertIn("no provider programme is claimed", radar.DISCLAIMER.lower())

    def test_message_is_bounded_and_surfaces_are_capped(self):
        wide = b"<html><title>t</title>" + b"".join(
            f"<a href='https://h{index}.example.com/p{index}/v3/x'>l</a>".encode()
            for index in range(60)) + b"</html>"
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(wide))
        event = events[0]
        self.assertLessEqual(len(event["surfaces_added"]), radar.MAX_SURFACES_SHOWN)
        self.assertTrue(event["surfaces_truncated"])
        self.assertGreater(event["surfaces_added_count"], 0)
        self.assertLessEqual(len(radar.render_event(event)),
                             radar.MAX_MESSAGE_CHARS)

    def test_counts_describe_the_change_not_the_message_bound(self):
        wide = b"<html><title>t</title>" + b"".join(
            f"<a href='https://h{index}.example.com/p{index}/v3/x'>l</a>".encode()
            for index in range(40)) + b"</html>"
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(wide))
        event = events[0]
        self.assertEqual(len(event["surfaces_added"]), radar.MAX_SURFACES_SHOWN)
        self.assertGreater(event["surfaces_added_count"], radar.MAX_SURFACES_SHOWN)
        self.assertTrue(event["surfaces_truncated"])

    def test_identity_does_not_move_when_the_display_bound_moves(self):
        wide = b"<html><title>t</title>" + b"".join(
            f"<a href='https://h{index}.example.com/p{index}/v3/x'>l</a>".encode()
            for index in range(40)) + b"</html>"
        self.cycle(Fetcher(PAGE_A))
        first = self.cycle(Fetcher(wide))[0][0]["event_id"]

        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        original = radar.MAX_SURFACES_SHOWN
        radar.MAX_SURFACES_SHOWN = 3
        try:
            radar.run_cycle(manifests=[manifest("programme-one", URL)],
                            state_root=other.name, fetcher=Fetcher(PAGE_A))
            events, _ = radar.run_cycle(
                manifests=[manifest("programme-one", URL)],
                state_root=other.name, fetcher=Fetcher(wide))
        finally:
            radar.MAX_SURFACES_SHOWN = original
        self.assertEqual(len(events[0]["surfaces_added"]), 3)
        self.assertEqual(events[0]["event_id"], first)

    def test_a_crash_before_the_snapshot_lands_keeps_the_change_derivable(self):
        self.cycle(Fetcher(PAGE_A))
        key = technical.source_key(URL)
        before = technical.read_snapshot(self.root, key)["raw_sha256"]

        original = technical.commit

        def refuse(root, observations):
            raise OSError("disk went away")

        technical.commit = refuse
        try:
            with self.assertRaises(OSError):
                radar.run_cycle(manifests=[manifest("programme-one", URL)],
                                state_root=self.root, fetcher=Fetcher(PAGE_B))
        finally:
            technical.commit = original

        # K never advanced, so the next cycle finds the same change again.
        self.assertEqual(technical.read_snapshot(self.root, key)["raw_sha256"],
                         before)
        events, _ = self.cycle(Fetcher(PAGE_B))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["previous_content_sha256"], before)

    def test_permission_gate_refuses_a_manifest_without_consent(self):
        with self.assertRaises(technical.SourceDeltaError):
            radar.permitted([manifest("programme-one", URL, allowed=False)])
        denied = manifest("programme-one", URL)
        denied["public_sources_only"] = "yes"
        with self.assertRaises(technical.SourceDeltaError):
            radar.permitted([denied])

    def test_a_forbidden_manifest_never_reaches_the_network(self):
        fetcher = Fetcher()
        with self.assertRaises(technical.SourceDeltaError):
            radar.run_cycle(manifests=[manifest("p", URL, allowed=False)],
                            state_root=self.root, fetcher=fetcher)
        self.assertEqual(fetcher.calls, [])

    # 13 + 14 -- the dormant libraries stay dormant, and no provider is asked.
    def test_correlation_scoring_and_provider_clients_are_not_reachable(self):
        source = Path("provider_technical_radar.py").read_text(encoding="utf-8")
        for forbidden in ("provider_signal_correlate", "provider_opportunity_score",
                          "provider_account_visibility", "provider_delivery_gate",
                          "provider_intigriti", "provider_bugcrowd",
                          "urllib.request", "http.client", "socket"):
            self.assertNotIn(forbidden, source, forbidden)
        self.assertEqual(
            sorted(name for name in dir(radar)
                   if name.startswith("provider_")), [])

    def test_the_runtime_never_reaches_the_network_by_itself(self):
        # Every request this lane makes goes through K's injected fetcher, and
        # K is the only layer that owns a default one.
        fetcher = Fetcher()
        self.cycle(fetcher)
        self.assertEqual(fetcher.calls, [URL])

    def test_event_schema_is_closed(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        broken = dict(events[0])
        broken["provider_program_key"] = "anything"
        with self.assertRaises(radar.TechnicalRadarError):
            radar.render_event(broken)

    def test_state_is_remembered_only_after_events_are_handed_over(self):
        self.cycle(Fetcher(PAGE_A))
        seen = []

        def sink(event):
            # At hand-over time the stored snapshot must still be the old one,
            # or a crash here would lose the change for good.
            stored = technical.read_snapshot(self.root, technical.source_key(URL))
            seen.append(stored["raw_sha256"] == event["previous_content_sha256"])

        radar.run_cycle(manifests=[manifest("programme-one", URL)],
                        state_root=self.root, fetcher=Fetcher(PAGE_B), sink=sink)
        self.assertEqual(seen, [True])

    def test_manifests_are_read_but_never_discovered(self):
        directory = Path(self.root) / "manifests"
        directory.mkdir()
        (directory / "one.json").write_text(
            json.dumps(manifest("programme-one", URL)), encoding="utf-8")
        loaded = radar.read_manifests(directory)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(len(radar.permitted(loaded)), 1)


if __name__ == "__main__":
    unittest.main()
