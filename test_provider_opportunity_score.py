#!/usr/bin/env python3

"""Opportunity scoring.  Pure, explainable, and deliberately unexciting.

The tests worth having are the ones that stop the score from inflating itself:
two views of one observation are not two witnesses, and a page thirty
programmes share does not get stronger for being shared.
"""

from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_account_visibility as visibility  # noqa: E402
import provider_opportunity_score as scoring  # noqa: E402
import provider_signal_correlate as correlate  # noqa: E402

from test_provider_signal_correlate import (  # noqa: E402
    CYCLE, SOURCE_KEY, scope_event, source_delta, surface_delta,
    visibility_event,
)


class ScoreFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def correlation(self, envelopes, fanout=None, cycle=CYCLE):
        records, _ = correlate.correlate(envelopes, cycle=cycle, fanout=fanout)
        self.assertEqual(len(records), 1, "fixture must build one correlation")
        return records[0]

    def scope(self, **kwargs):
        return correlate.from_observation_event(scope_event(**kwargs))

    def visible(self, **kwargs):
        return correlate.from_visibility_event(visibility_event(**kwargs))

    def source(self, key="bugcrowd:acme", **kwargs):
        return correlate.from_source_delta(source_delta(**kwargs),
                                           canonical_program_key=key)

    def surface(self, key=None, **kwargs):
        return correlate.from_surface_delta(surface_delta(**kwargs),
                                            canonical_program_key=key)

    def points(self, document, code):
        for row in document["score_components"]:
            if row["code"] == code:
                return row["points"]
        return None

    def codes(self, document):
        return [row["code"] for row in document["score_components"]]


class DeterminismTests(ScoreFixture):
    def test_the_same_correlation_scores_identically_every_time(self):
        record = self.correlation([self.scope(), self.source()],
                                  fanout={SOURCE_KEY: 1})
        first = scoring.score(record)
        second = scoring.score(record)
        self.assertEqual(first, second)
        self.assertEqual(first["score_id"], second["score_id"])

    def test_signal_order_does_not_move_the_score(self):
        signals = [self.scope(), self.source(), self.surface()]
        one = scoring.score(self.correlation(signals, fanout={SOURCE_KEY: 1}))
        two = scoring.score(self.correlation(list(reversed(signals)),
                                             fanout={SOURCE_KEY: 1}))
        self.assertEqual(one["priority_score"], two["priority_score"])
        self.assertEqual(one["score_id"], two["score_id"])

    def test_a_duplicate_signal_cannot_inflate_the_score(self):
        once = self.correlation([self.scope(), self.source()],
                                fanout={SOURCE_KEY: 1})
        twice = self.correlation(
            [self.scope(), self.scope(), self.source(), self.source()],
            fanout={SOURCE_KEY: 1})
        self.assertEqual(scoring.score(once)["priority_score"],
                         scoring.score(twice)["priority_score"])

    def test_a_recurrence_is_scored_independently_but_deterministically(self):
        first = self.correlation([self.scope(), self.source(current="hash-b")],
                                 fanout={SOURCE_KEY: 1}, cycle="run-0001")
        later = self.correlation([self.scope(), self.source(current="hash-a")],
                                 fanout={SOURCE_KEY: 1}, cycle="run-0002")
        one, two = scoring.score(first), scoring.score(later)
        self.assertNotEqual(one["correlation_id"], two["correlation_id"])
        self.assertNotEqual(one["score_id"], two["score_id"])
        self.assertEqual(one["priority_score"], two["priority_score"])

    def test_no_component_reads_a_clock_or_a_cycle(self):
        source = Path(scoring.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ('record["cycle"]', "recency", "freshness",
                          "timestamp", "time.time", "datetime"):
            self.assertNotIn(forbidden, body)
        # Whole words: "age" lives inside "lineage", which is not a clock.
        for code in scoring.COMPONENT_CODES:
            words = code.lower().split("_")
            for forbidden in ("recent", "recency", "fresh", "freshness",
                              "age", "time", "timestamp"):
                self.assertNotIn(forbidden, words)


class LineageTests(ScoreFixture):
    def test_two_lineages_outrank_equivalent_single_lineage_evidence(self):
        converged = scoring.score(self.correlation(
            [self.scope(), self.source()], fanout={SOURCE_KEY: 1}))
        single = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 1}))
        self.assertEqual(converged["evidence_lineages"],
                         [scoring.LINEAGE_PROVIDER,
                          scoring.LINEAGE_PUBLIC_SOURCE])
        self.assertEqual(single["evidence_lineages"],
                         [scoring.LINEAGE_PUBLIC_SOURCE])
        self.assertGreater(converged["priority_score"],
                           single["priority_score"])

    def test_source_and_surface_are_one_witness_told_in_more_detail(self):
        """The specificity bonus exists; the convergence bonus does not."""

        source_only = scoring.score(self.correlation(
            [self.source(), self.visible()], fanout={SOURCE_KEY: 1}))
        with_surface = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 1}))
        self.assertNotIn(scoring.COMPONENT_CONVERGENCE,
                         self.codes(with_surface))
        self.assertIn(scoring.COMPONENT_SURFACE_SPECIFICITY,
                      self.codes(with_surface))
        self.assertIn(scoring.COMPONENT_CONVERGENCE, self.codes(source_only))

    def test_a_surface_never_creates_a_second_public_source_lineage(self):
        document = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 1}))
        self.assertEqual(len(document["evidence_lineages"]), 1)


class SourceScopeTests(ScoreFixture):
    def test_a_programme_specific_source_outranks_an_identical_shared_one(self):
        specific = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 1}))
        shared = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 4}))
        self.assertGreater(specific["priority_score"], shared["priority_score"])
        self.assertIn(scoring.COMPONENT_PROGRAM_SPECIFIC, self.codes(specific))
        self.assertIn(scoring.COMPONENT_SHARED_SOURCE, self.codes(shared))

    def test_a_wider_fanout_never_becomes_a_stronger_signal(self):
        three = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 3}))
        thirty = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 30}))
        self.assertEqual(three["priority_score"], thirty["priority_score"])
        self.assertEqual(three["score_components"], thirty["score_components"])

    def test_a_shared_source_weighs_its_movement_down(self):
        specific = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 1}))
        shared = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 9}))
        self.assertEqual(
            self.points(specific, scoring.COMPONENT_SOURCE_MOVEMENT),
            scoring.POINTS_SOURCE_MOVEMENT)
        self.assertEqual(
            self.points(shared, scoring.COMPONENT_SOURCE_MOVEMENT),
            scoring.POINTS_SOURCE_MOVEMENT_SHARED)

    def test_an_unknown_fanout_earns_no_programme_specific_bonus(self):
        document = scoring.score(self.correlation(
            [self.source(), self.surface()]))
        self.assertNotIn(scoring.COMPONENT_PROGRAM_SPECIFIC,
                         self.codes(document))
        self.assertIn(scoring.COMPONENT_FANOUT_UNKNOWN, self.codes(document))
        self.assertEqual(self.points(document, scoring.COMPONENT_FANOUT_UNKNOWN),
                         0)


class ProviderEvidenceTests(ScoreFixture):
    def test_an_unresolved_visibility_contributes_nothing_positive(self):
        record = self.correlation([self.scope(), self.source()],
                                  fanout={SOURCE_KEY: 1})
        held = dict(record, signals=record["signals"] + [
            visibility_event(new_observation=visibility.OBSERVED_UNRESOLVED,
                             reason=visibility.UNRESOLVED_PUBLIC_LOCAL_HOLD)])
        document = scoring.score(held)
        self.assertEqual(
            self.points(document, scoring.COMPONENT_VISIBILITY_UNRESOLVED), 0)
        self.assertNotIn(scoring.COMPONENT_VISIBILITY_INCREASE,
                         self.codes(document))

    def test_an_access_claim_alone_gives_no_opportunity_boost(self):
        plain = visibility_event(previous=visibility.OBSERVED_BOTH,
                                 new_observation=visibility.OBSERVED_BOTH)
        claimed = dict(plain, new_access_claim=visibility.ACCESS_INVITE_ONLY)
        base = self.correlation([correlate.from_visibility_event(plain),
                                 self.source()], fanout={SOURCE_KEY: 1})
        with_claim = self.correlation(
            [correlate.from_visibility_event(claimed), self.source()],
            fanout={SOURCE_KEY: 1})
        self.assertEqual(scoring.score(base)["priority_score"],
                         scoring.score(with_claim)["priority_score"])
        self.assertEqual(
            self.points(scoring.score(with_claim),
                        scoring.COMPONENT_ACCESS_CLAIM_CONTEXT), 0)

    def test_a_coverage_increase_is_worth_points(self):
        increased = scoring.score(self.correlation(
            [self.visible(previous=visibility.OBSERVED_ACCOUNT_ONLY,
                          new_observation=visibility.OBSERVED_BOTH),
             self.source()], fanout={SOURCE_KEY: 1}))
        self.assertIn(scoring.COMPONENT_VISIBILITY_INCREASE,
                      self.codes(increased))

    def test_a_coverage_decrease_is_not_an_increase(self):
        decreased = scoring.score(self.correlation(
            [self.visible(previous=visibility.OBSERVED_BOTH,
                          new_observation=visibility.OBSERVED_ACCOUNT_ONLY),
             self.source()], fanout={SOURCE_KEY: 1}))
        self.assertNotIn(scoring.COMPONENT_VISIBILITY_INCREASE,
                         self.codes(decreased))


class ControlTests(ScoreFixture):
    def test_scope_movement_with_a_new_surface_ranks_high(self):
        document = scoring.score(self.correlation(
            [self.scope(), self.source(), self.surface()],
            fanout={SOURCE_KEY: 1}))
        self.assertEqual(document["priority_band"], scoring.BAND_HIGH)
        self.assertGreaterEqual(document["priority_score"], 8)

    def test_a_title_only_change_ranks_below_concrete_surface_movement(self):
        title = source_delta()
        title["change_classes"] = ["TITLE_CHANGED"]
        weak = scoring.score(self.correlation(
            [correlate.from_source_delta(title,
                                         canonical_program_key="bugcrowd:acme"),
             self.surface(key="bugcrowd:acme")], fanout={SOURCE_KEY: 1}))
        strong = scoring.score(self.correlation(
            [self.source(), self.surface()], fanout={SOURCE_KEY: 1}))
        self.assertIn(scoring.COMPONENT_SOURCE_TITLE_ONLY, self.codes(weak))
        self.assertLess(weak["priority_score"], strong["priority_score"])

    def test_a_removed_surface_is_context_and_never_an_opportunity(self):
        removed = surface_delta()
        removed["delta_type"] = "SURFACE_REMOVED"
        document = scoring.score(self.correlation(
            [self.source(),
             correlate.from_surface_delta(
                 removed, canonical_program_key="bugcrowd:acme")],
            fanout={SOURCE_KEY: 1}))
        self.assertEqual(
            self.points(document, scoring.COMPONENT_SURFACE_REMOVED_CONTEXT), 0)
        self.assertNotIn(scoring.COMPONENT_SURFACE_SPECIFICITY,
                         self.codes(document))

    def test_the_band_follows_the_declared_thresholds(self):
        self.assertEqual(scoring.band_for(0), scoring.BAND_LOW)
        self.assertEqual(scoring.band_for(3), scoring.BAND_LOW)
        self.assertEqual(scoring.band_for(4), scoring.BAND_MEDIUM)
        self.assertEqual(scoring.band_for(7), scoring.BAND_MEDIUM)
        self.assertEqual(scoring.band_for(8), scoring.BAND_HIGH)

    def test_ranking_puts_the_strongest_evidence_first(self):
        strong = self.correlation([self.scope(), self.source(),
                                   self.surface()], fanout={SOURCE_KEY: 1})
        weak = self.correlation([self.source(), self.surface()],
                                fanout={SOURCE_KEY: 9})
        ordered = scoring.score_all([weak, strong])
        self.assertGreater(ordered[0]["priority_score"],
                           ordered[1]["priority_score"])


class ExplanationTests(ScoreFixture):
    def test_the_components_reconstruct_the_exact_total(self):
        for fanout in ({SOURCE_KEY: 1}, {SOURCE_KEY: 12}, None):
            document = scoring.score(self.correlation(
                [self.scope(), self.visible(), self.source(), self.surface()],
                fanout=fanout))
            self.assertEqual(scoring.explain(document)["total"],
                             document["priority_score"])
            self.assertEqual(
                sum(row["points"] for row in document["score_components"]),
                document["priority_score"])

    def test_an_explanation_that_does_not_add_up_is_refused(self):
        document = scoring.score(self.correlation(
            [self.scope(), self.source()], fanout={SOURCE_KEY: 1}))
        with self.assertRaises(scoring.OpportunityScoreError):
            scoring.explain(dict(document, priority_score=99))

    def test_every_component_code_is_reviewed_vocabulary(self):
        document = scoring.score(self.correlation(
            [self.scope(), self.visible(), self.source(), self.surface()],
            fanout={SOURCE_KEY: 1}))
        for row in document["score_components"]:
            self.assertIn(row["code"], scoring.COMPONENT_CODES)
            self.assertEqual(set(row), set(scoring.COMPONENT_FIELDS))

    def test_nothing_in_the_vocabulary_claims_a_finding(self):
        document = scoring.score(self.correlation(
            [self.scope(), self.visible(), self.source(), self.surface()],
            fanout={SOURCE_KEY: 1}))
        text = " ".join(
            list(scoring.COMPONENT_CODES) + list(scoring.PRIORITY_BANDS)
            + list(scoring.SCORE_FIELDS) + list(scoring.LINEAGES)
            + [row["detail"] for row in document["score_components"]]).lower()
        for forbidden in ("vulnerab", "exploit", "severity", "bounty",
                          "confirmed", "critical", "cvss", "attack",
                          "exposed", "caused", "proves"):
            self.assertNotIn(forbidden, text)

    def test_a_malformed_correlation_is_refused(self):
        with self.assertRaises(scoring.OpportunityScoreError):
            scoring.score({"correlation_id": "x"})

    def test_the_module_reads_and_writes_nothing(self):
        source = Path(scoring.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ("open(", "urlopen", "requests", "socket", "os.",
                          "Path(", "telegram"):
            self.assertNotIn(forbidden, body)


if __name__ == "__main__":
    unittest.main()
