#!/usr/bin/env python3

"""Cross-signal correlation.  Pure function, zero network, zero state.

The tests that carry weight are the refusals: two providers with the same slug
are two programmes, a held source is not a discovery, and a source nobody can
attribute to a programme is not attributed to one anyway.
"""

from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_account_visibility as visibility  # noqa: E402
import provider_signal_correlate as correlate  # noqa: E402


CYCLE = "run-0001"
SOURCE_KEY = "a" * 64
OTHER_SOURCE = "b" * 64


def scope_event(program="acme", platform="bugcrowd", added=("https://a.example",)):
    return {
        "assets_added": list(added),
        "assets_added_count": len(added),
        "assets_removed": [],
        "assets_removed_count": 0,
        "event_schema_version": 1,
        "event_type": "PROGRAM_CHANGED",
        "platform": platform,
        "program_name": "Acme",
        "program_slug": program,
        "program_url": f"https://{platform}.example/{program}",
        "provider_program_key": program,
        "source_key": "github:arkadiyt/bounty-targets-data",
    }


def visibility_event(program="acme", provider="bugcrowd",
                     new_observation=visibility.OBSERVED_BOTH,
                     previous=visibility.OBSERVED_ACCOUNT_ONLY,
                     reason=None):
    return {
        "access_evidence_field": "isPrivate",
        "canonical_program_key": program,
        "event_schema_version": 1,
        "event_type": "PROGRAM_VISIBILITY_CHANGED",
        "new_access_claim": visibility.ACCESS_UNDETERMINED,
        "new_access_evidence": None,
        "new_observation": new_observation,
        "new_unresolved_reason": reason,
        "previous_access_claim": visibility.ACCESS_UNDETERMINED,
        "previous_access_evidence": None,
        "previous_observation": previous,
        "previous_unresolved_reason": None,
        "provider": provider,
        "subject_key": f"{provider}:{program}",
    }


def source_delta(program="acme", platform="bugcrowd", source_key=SOURCE_KEY,
                 current="hash-b"):
    return {
        "canonical_url": "https://docs.example/changelog",
        "change_classes": ["CONTENT_CHANGED"],
        "current": {"raw_sha256": current},
        "delta_schema_version": 1,
        "fetch_mode": "feed",
        "platform": platform,
        "previous": {"raw_sha256": "hash-a"},
        "program": program,
        "source_id": "src-0001",
        "source_key": source_key,
        "source_type": "changelog",
    }


def surface_delta(source_key=SOURCE_KEY, value="https://docs.example/api/v2"):
    return {
        "content_sha256": "c" * 64,
        "delta_type": "SURFACE_ADDED",
        "occurrences": 1,
        "previous_content_sha256": "d" * 64,
        "source_key": source_key,
        "surface_delta_schema_version": 1,
        "surface_type": "URL",
        "value": value,
    }


class CorrelationFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def run_cycle(self, signals, cycle=CYCLE, fanout=None):
        return correlate.correlate(signals, cycle=cycle, fanout=fanout)

    def scope(self, **kwargs):
        return correlate.from_observation_event(scope_event(**kwargs))

    def visible(self, **kwargs):
        return correlate.from_visibility_event(visibility_event(**kwargs))

    def source(self, key=None, **kwargs):
        return correlate.from_source_delta(source_delta(**kwargs),
                                           canonical_program_key=key)

    def surface(self, key=None, **kwargs):
        return correlate.from_surface_delta(surface_delta(**kwargs),
                                            canonical_program_key=key)


class PairTests(CorrelationFixture):
    def test_scope_and_surface_for_one_programme_is_one_correlation(self):
        records, summary = self.run_cycle(
            [self.scope(), self.surface(key="bugcrowd:acme")])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["correlation_class"],
                         correlate.CLASS_SCOPE_SURFACE)
        self.assertEqual(records[0]["canonical_program_key"], "bugcrowd:acme")
        self.assertEqual(summary["correlations"], 1)

    def test_source_and_surface_for_one_programme_is_one_correlation(self):
        records, _ = self.run_cycle(
            [self.source(key="bugcrowd:acme"), self.surface()])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["correlation_class"],
                         correlate.CLASS_SOURCE_SURFACE)

    def test_a_surface_inherits_its_programme_only_through_the_source_key(self):
        """A 64-hex content address, never a resemblance."""

        records, summary = self.run_cycle(
            [self.source(key="bugcrowd:acme"),
             self.surface(source_key=OTHER_SOURCE)])
        self.assertEqual(records, [])
        self.assertEqual(summary["excluded_by_reason"],
                         {correlate.EXCLUDED_NO_PROGRAM: 1})

    def test_visibility_and_source_is_a_valid_correlation(self):
        records, _ = self.run_cycle(
            [self.visible(), self.source(key="bugcrowd:acme")])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["correlation_class"],
                         correlate.CLASS_VISIBILITY_SOURCE)

    def test_three_families_are_one_multi_signal_correlation(self):
        records, _ = self.run_cycle(
            [self.scope(), self.visible(), self.source(key="bugcrowd:acme")])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["correlation_class"], correlate.CLASS_MULTI)
        self.assertEqual(len(records[0]["families"]), 3)

    def test_a_lone_signal_correlates_with_nothing(self):
        records, summary = self.run_cycle([self.scope()])
        self.assertEqual(records, [])
        self.assertEqual(summary["signals_usable"], 1)

    def test_every_class_is_reviewed_vocabulary(self):
        records, _ = self.run_cycle(
            [self.scope(), self.visible(), self.source(key="bugcrowd:acme"),
             self.surface()])
        for record in records:
            self.assertIn(record["correlation_class"],
                          correlate.CORRELATION_CLASSES)


class IdentityGuardTests(CorrelationFixture):
    def test_two_programmes_never_correlate_with_each_other(self):
        records, _ = self.run_cycle(
            [self.scope(program="acme"),
             self.surface(key="bugcrowd:other")])
        self.assertEqual(records, [])

    def test_the_same_slug_on_two_providers_is_two_programmes(self):
        records, _ = self.run_cycle(
            [self.scope(program="acme", platform="bugcrowd"),
             self.visible(program="acme", provider="intigriti")])
        self.assertEqual(records, [])

    def test_a_display_name_never_joins_anything(self):
        left = scope_event(program="acme-one")
        right = scope_event(program="acme-two")
        right["program_name"] = left["program_name"]
        right["program_url"] = left["program_url"]
        records, _ = self.run_cycle([
            correlate.from_observation_event(left),
            correlate.from_visibility_event(
                visibility_event(program="acme-two")),
            correlate.from_observation_event(right)])
        # Only the two signals that really share a canonical key correlate.
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["canonical_program_key"],
                         "bugcrowd:acme-two")

    def test_an_unreviewed_platform_yields_no_programme_identity(self):
        """The live manifests carry platform ``auto-onboarding``."""

        envelope = correlate.from_source_delta(
            source_delta(platform="auto-onboarding", program="a1b2c3d4e5f6g"))
        self.assertIsNone(envelope["canonical_program_key"])
        records, summary = self.run_cycle([envelope, self.scope()])
        self.assertEqual(records, [])
        self.assertEqual(summary["excluded_by_reason"],
                         {correlate.EXCLUDED_NO_PROGRAM: 1})

    def test_a_supplied_mapping_resolves_what_the_manifest_cannot(self):
        envelope = correlate.from_source_delta(
            source_delta(platform="auto-onboarding"),
            canonical_program_key="bugcrowd:acme")
        records, _ = self.run_cycle([envelope, self.scope()])
        self.assertEqual(len(records), 1)

    def test_the_observation_source_key_is_never_joined_on(self):
        """Two different things are called ``source_key`` in this project."""

        envelope = self.scope()
        self.assertIsNone(envelope["source_key"])
        self.assertEqual(
            scope_event()["source_key"], "github:arkadiyt/bounty-targets-data")


class VisibilityGuardTests(CorrelationFixture):
    def test_an_unresolved_visibility_change_creates_no_correlation(self):
        for reason in (visibility.UNRESOLVED_PUBLIC_LOCAL_HOLD,
                       visibility.UNRESOLVED_PUBLIC_UNHEALTHY,
                       visibility.UNRESOLVED_JOIN_FAILED):
            records, summary = self.run_cycle([
                self.visible(new_observation=visibility.OBSERVED_UNRESOLVED,
                             reason=reason),
                self.source(key="bugcrowd:acme")])
            self.assertEqual(records, [])
            self.assertEqual(
                summary["excluded_by_reason"],
                {correlate.EXCLUDED_UNRESOLVED_VISIBILITY: 1})

    def test_a_resolved_visibility_increase_does_correlate(self):
        records, _ = self.run_cycle([
            self.visible(previous=visibility.OBSERVED_ACCOUNT_ONLY,
                         new_observation=visibility.OBSERVED_BOTH),
            self.source(key="bugcrowd:acme")])
        self.assertEqual(len(records), 1)

    def test_an_access_claim_is_never_rewritten_by_correlation(self):
        event = visibility_event()
        event["new_access_claim"] = visibility.ACCESS_INVITE_ONLY
        records, _ = self.run_cycle([
            correlate.from_visibility_event(event),
            self.source(key="bugcrowd:acme")])
        carried = [s for s in records[0]["signals"]
                   if s.get("event_type") == "PROGRAM_VISIBILITY_CHANGED"][0]
        self.assertEqual(carried["new_access_claim"],
                         visibility.ACCESS_INVITE_ONLY)


class FanoutTests(CorrelationFixture):
    def test_a_programme_specific_source_is_marked_as_one(self):
        records, _ = self.run_cycle(
            [self.source(key="bugcrowd:acme"), self.surface()],
            fanout={SOURCE_KEY: 1})
        self.assertEqual(records[0]["source_scope"],
                         correlate.SOURCE_PROGRAM_SPECIFIC)
        self.assertEqual(records[0]["source_fanout"], 1)

    def test_a_shared_source_is_marked_as_shared_and_retains_its_count(self):
        records, _ = self.run_cycle(
            [self.source(key="bugcrowd:acme"), self.surface()],
            fanout={SOURCE_KEY: 7})
        self.assertEqual(records[0]["source_scope"], correlate.SOURCE_SHARED)
        self.assertEqual(records[0]["source_fanout"], 7)

    def test_a_shared_source_does_not_multiply_or_strengthen_a_programme(self):
        """One page moving is one page moving, for each programme separately."""

        signals = []
        for name in ("one", "two", "three"):
            signals.append(self.source(key=f"bugcrowd:{name}"))
            signals.append(self.surface())
        records, _ = self.run_cycle(signals, fanout={SOURCE_KEY: 3})
        self.assertEqual(len(records), 3)
        for record in records:
            self.assertEqual(record["source_scope"], correlate.SOURCE_SHARED)
            self.assertEqual(record["source_fanout"], 3)
            self.assertEqual(record["correlation_class"],
                             correlate.CLASS_SOURCE_SURFACE)
            # Each programme's record cites its own signals and no more.
            self.assertEqual(len(record["signal_ids"]),
                             len(set(record["signal_ids"])))

    def test_an_unstated_fanout_is_unknown_rather_than_assumed(self):
        records, _ = self.run_cycle(
            [self.source(key="bugcrowd:acme"), self.surface()])
        self.assertEqual(records[0]["source_scope"],
                         correlate.SOURCE_FANOUT_UNKNOWN)
        self.assertIsNone(records[0]["source_fanout"])

    def test_a_malformed_fanout_count_is_refused(self):
        with self.assertRaises(correlate.CorrelationError):
            self.run_cycle([self.source(key="bugcrowd:acme"), self.surface()],
                           fanout={SOURCE_KEY: True})


class WindowTests(CorrelationFixture):
    def test_no_family_carries_a_timestamp_so_none_is_invented(self):
        records, _ = self.run_cycle(
            [self.scope(), self.surface(key="bugcrowd:acme")])
        self.assertEqual(records[0]["temporal_relationship"],
                         correlate.TIME_UNAVAILABLE)
        for signal in records[0]["signals"]:
            for field in signal:
                self.assertNotIn("time", field)
                self.assertNotIn("_at", field)

    def test_signals_from_another_cycle_are_simply_not_present(self):
        first, _ = self.run_cycle([self.scope()], cycle="run-0001")
        second, _ = self.run_cycle([self.surface(key="bugcrowd:acme")],
                                   cycle="run-0002")
        self.assertEqual(first, [])
        self.assertEqual(second, [])

    def test_the_cycle_is_part_of_the_correlation_identity(self):
        signals = [self.scope(), self.surface(key="bugcrowd:acme")]
        first, _ = self.run_cycle(signals, cycle="run-0001")
        second, _ = self.run_cycle(signals, cycle="run-0002")
        self.assertNotEqual(first[0]["correlation_id"],
                            second[0]["correlation_id"])

    def test_a_missing_cycle_is_refused(self):
        for bad in ("", None, 7):
            with self.assertRaises(correlate.CorrelationError):
                self.run_cycle([self.scope()], cycle=bad)


class IdempotencyTests(CorrelationFixture):
    def test_an_identical_replay_produces_an_identical_record(self):
        signals = [self.scope(), self.surface(key="bugcrowd:acme")]
        first, _ = self.run_cycle(signals)
        second, _ = self.run_cycle(signals)
        self.assertEqual(first, second)
        self.assertEqual(first[0]["correlation_id"],
                         second[0]["correlation_id"])

    def test_signal_order_does_not_move_the_identity(self):
        signals = [self.scope(), self.surface(key="bugcrowd:acme")]
        first, _ = self.run_cycle(signals)
        second, _ = self.run_cycle(list(reversed(signals)))
        self.assertEqual(first[0]["correlation_id"],
                         second[0]["correlation_id"])

    def test_an_upstream_recurrence_is_a_distinct_correlation(self):
        """A -> B -> A upstream: the third observation is not the first."""

        first = [self.scope(), self.source(key="bugcrowd:acme",
                                           current="hash-b")]
        later = [self.scope(), self.source(key="bugcrowd:acme",
                                           current="hash-a")]
        one, _ = self.run_cycle(first, cycle="run-0001")
        two, _ = self.run_cycle(later, cycle="run-0002")
        self.assertNotEqual(one[0]["correlation_id"], two[0]["correlation_id"])
        self.assertNotEqual(one[0]["signal_ids"], two[0]["signal_ids"])

    def test_a_new_independent_signal_makes_a_new_correlation(self):
        """The contract: identity covers the exact set of signals cited."""

        pair = [self.scope(), self.source(key="bugcrowd:acme")]
        trio = pair + [self.surface()]
        one, _ = self.run_cycle(pair)
        two, _ = self.run_cycle(trio)
        self.assertNotEqual(one[0]["correlation_id"], two[0]["correlation_id"])
        self.assertEqual(one[0]["correlation_class"],
                         correlate.CLASS_SCOPE_SOURCE)
        self.assertEqual(two[0]["correlation_class"], correlate.CLASS_MULTI)


class ProvenanceTests(CorrelationFixture):
    def test_every_correlation_cites_its_exact_upstream_signals(self):
        signals = [self.scope(), self.source(key="bugcrowd:acme"),
                   self.surface()]
        records, _ = self.run_cycle(signals)
        cited = set(records[0]["signal_ids"])
        self.assertEqual(cited, {item["signal_id"] for item in signals})
        self.assertEqual(len(records[0]["signals"]), 3)
        self.assertEqual(set(records[0]), set(correlate.CORRELATION_FIELDS))

    def test_a_signal_id_is_derived_from_what_the_signal_says(self):
        one = correlate.signal_id(correlate.FAMILY_SOURCE, source_delta())
        same = correlate.signal_id(correlate.FAMILY_SOURCE, source_delta())
        other = correlate.signal_id(correlate.FAMILY_SOURCE,
                                    source_delta(current="hash-z"))
        self.assertEqual(one, same)
        self.assertNotEqual(one, other)

    def test_an_unreviewed_family_is_refused(self):
        with self.assertRaises(correlate.CorrelationError):
            correlate.signal_id("guesswork", {})

    def test_no_class_or_field_claims_a_finding(self):
        vocabulary = (correlate.CORRELATION_CLASSES + correlate.FAMILIES
                      + correlate.CORRELATION_FIELDS + correlate.SOURCE_SCOPES)
        for name in vocabulary:
            lowered = name.lower()
            for forbidden in ("vuln", "security", "exploit", "exposed",
                              "exposure", "attack", "finding", "risk",
                              "caused", "introduc"):
                self.assertNotIn(forbidden, lowered)

    def test_the_module_reads_and_writes_nothing(self):
        source = Path(correlate.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ("open(", "Path(", "urlopen", "requests", "socket",
                          "os.", "write_text", "telegram"):
            self.assertNotIn(forbidden, body)


if __name__ == "__main__":
    unittest.main()
