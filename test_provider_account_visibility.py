#!/usr/bin/env python3

"""Cross-provider account visibility.  Pure derivation, zero network.

The tests that matter are the negative ones: what the evidence does *not*
entitle anybody to say.  ACCOUNT_ONLY is the interesting case, because it is
the one a monitor is most tempted to promote into an intelligence claim it
never earned.
"""

from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_account_visibility as visibility  # noqa: E402
import provider_bugcrowd_reconcile as reconcile  # noqa: E402


HEALTHY = visibility.HEALTH_OK
UNUSABLE = visibility.HEALTH_UNUSABLE


class ObservationTests(unittest.TestCase):
    """Which streams contained the programme, and nothing beyond that."""

    def rows(self, **kwargs):
        options = {
            "public_keys": set(), "account_keys": set(),
            "public_health": HEALTHY, "account_health": HEALTHY,
        }
        options.update(kwargs)
        artifact = visibility.visibility(visibility.PROVIDER_BUGCROWD, **options)
        return {row["canonical_program_key"]: row for row in artifact["programs"]}

    def test_both_views_saw_it(self):
        row = self.rows(public_keys={"acme"}, account_keys={"acme"})["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_BOTH)
        self.assertIsNone(row["unresolved_reason"])
        self.assertTrue(row["public_present"] and row["account_present"])

    def test_only_the_public_view_saw_it(self):
        row = self.rows(public_keys={"acme"}, account_keys=set())["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_PUBLIC_ONLY)

    def test_a_healthy_public_view_that_genuinely_lacks_it_is_account_only(self):
        row = self.rows(public_keys={"other"}, account_keys={"acme"})["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_ACCOUNT_ONLY)
        self.assertIsNone(row["unresolved_reason"])

    def test_account_only_is_not_a_claim_about_access(self):
        """The whole point of the module, asserted directly."""

        row = self.rows(public_keys={"other"}, account_keys={"acme"})["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_ACCOUNT_ONLY)
        self.assertEqual(row["access_claim"], visibility.ACCESS_UNDETERMINED)
        self.assertIsNone(row["access_evidence"])

    def test_a_local_hold_is_unresolved_and_never_a_discovery(self):
        row = self.rows(account_keys={"acme"},
                        public_held_keys={"acme"})["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(row["unresolved_reason"],
                         visibility.UNRESOLVED_PUBLIC_LOCAL_HOLD)
        self.assertTrue(row["public_held"])

    def test_an_unhealthy_public_source_cannot_prove_account_only(self):
        row = self.rows(account_keys={"acme"}, public_health=UNUSABLE)["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(row["unresolved_reason"],
                         visibility.UNRESOLVED_PUBLIC_UNHEALTHY)

    def test_an_unhealthy_account_source_cannot_prove_public_only(self):
        row = self.rows(public_keys={"acme"}, account_health=UNUSABLE)["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(row["unresolved_reason"],
                         visibility.UNRESOLVED_ACCOUNT_UNHEALTHY)

    def test_a_failed_canonical_join_is_unresolved(self):
        row = self.rows(account_keys={"acme"},
                        join_failed_keys={"acme"})["acme"]
        self.assertEqual(row["observation"], visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(row["unresolved_reason"],
                         visibility.UNRESOLVED_JOIN_FAILED)

    def test_a_join_failure_outranks_a_healthy_comparison(self):
        """A comparison that could not be made did not come out empty."""

        rows = self.rows(public_keys={"acme"}, account_keys={"acme"},
                         join_failed_keys={"acme"})
        self.assertEqual(rows["acme"]["observation"],
                         visibility.OBSERVED_UNRESOLVED)

    def test_accepted_and_held_at_once_is_refused(self):
        with self.assertRaises(visibility.AccountVisibilityError):
            self.rows(public_keys={"acme"}, public_held_keys={"acme"})

    def test_an_unsupported_health_state_is_refused(self):
        with self.assertRaises(visibility.AccountVisibilityError):
            self.rows(public_keys={"acme"}, public_health="PROBABLY_FINE")


class AccessClaimTests(unittest.TestCase):
    """Interpretation, from explicit provider evidence and nothing else."""

    def test_intigriti_states_its_own_classes(self):
        for value, expected in (
            ("Public", visibility.ACCESS_PUBLIC),
            ("InviteOnly", visibility.ACCESS_INVITE_ONLY),
            ("Application", visibility.ACCESS_APPLICATION),
            ("Registered", visibility.ACCESS_REGISTERED),
        ):
            claim, evidence = visibility.access_claim(
                visibility.PROVIDER_INTIGRITI,
                {"confidentiality_level": value})
            self.assertEqual(claim, expected)
            self.assertEqual(evidence, value)

    def test_bugcrowd_states_private_or_not(self):
        self.assertEqual(
            visibility.access_claim(visibility.PROVIDER_BUGCROWD,
                                    {"isPrivate": True})[0],
            visibility.ACCESS_PRIVATE)
        self.assertEqual(
            visibility.access_claim(visibility.PROVIDER_BUGCROWD,
                                    {"isPrivate": False})[0],
            visibility.ACCESS_PUBLIC)

    def test_an_unreviewed_value_is_undetermined_not_guessed(self):
        for evidence in ({"confidentiality_level": "SomethingNew"},
                         {"confidentiality_level": None},
                         {"confidentiality_level": ["a"]},
                         {}, None, "not a mapping"):
            claim, _ = visibility.access_claim(visibility.PROVIDER_INTIGRITI,
                                               evidence)
            self.assertEqual(claim, visibility.ACCESS_UNDETERMINED)

    def test_the_claim_cannot_see_the_observation(self):
        """Structural: no argument here carries stream membership."""

        import inspect
        parameters = list(
            inspect.signature(visibility.access_claim).parameters)
        self.assertEqual(parameters, ["provider", "evidence"])
        for forbidden in ("public", "account", "keys", "health", "observation"):
            self.assertNotIn(forbidden, parameters)

    def test_an_unregistered_provider_is_refused(self):
        with self.assertRaises(visibility.AccountVisibilityError):
            visibility.access_claim("hackerone", {"isPrivate": True})


class SeparationTests(unittest.TestCase):
    """Observation and interpretation never fill each other in."""

    def artifact(self, **kwargs):
        options = {
            "public_keys": set(), "account_keys": set(),
            "public_health": HEALTHY, "account_health": HEALTHY,
        }
        options.update(kwargs)
        return visibility.visibility(visibility.PROVIDER_INTIGRITI, **options)

    def test_account_only_with_a_public_claim_keeps_both_answers(self):
        """A programme only the account saw, that the provider calls public.

        Both statements are true and neither corrects the other: our coverage
        is incomplete and the provider says it is a public programme.
        """

        rows = self.artifact(
            public_keys={"intigriti:other"}, account_keys={"intigriti:acme"},
            evidence_by_key={"intigriti:acme": {"confidentiality_level": "Public"}}
        )["programs"]
        row = [r for r in rows if r["canonical_program_key"] == "intigriti:acme"][0]
        self.assertEqual(row["observation"], visibility.OBSERVED_ACCOUNT_ONLY)
        self.assertEqual(row["access_claim"], visibility.ACCESS_PUBLIC)

    def test_an_unresolved_observation_keeps_an_explicit_claim(self):
        rows = self.artifact(
            account_keys={"intigriti:acme"}, public_health=UNUSABLE,
            evidence_by_key={
                "intigriti:acme": {"confidentiality_level": "InviteOnly"}}
        )["programs"]
        self.assertEqual(rows[0]["observation"], visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(rows[0]["access_claim"], visibility.ACCESS_INVITE_ONLY)

    def test_invite_only_evidence_is_what_produces_the_narrow_label(self):
        without = self.artifact(public_keys={"intigriti:other"},
                                account_keys={"intigriti:acme"})["programs"]
        with_evidence = self.artifact(
            public_keys={"intigriti:other"}, account_keys={"intigriti:acme"},
            evidence_by_key={
                "intigriti:acme": {"confidentiality_level": "InviteOnly"}}
        )["programs"]
        same = [r for r in without
                if r["canonical_program_key"] == "intigriti:acme"][0]
        narrowed = [r for r in with_evidence
                    if r["canonical_program_key"] == "intigriti:acme"][0]
        self.assertEqual(same["observation"], narrowed["observation"])
        self.assertEqual(same["access_claim"], visibility.ACCESS_UNDETERMINED)
        self.assertEqual(narrowed["access_claim"], visibility.ACCESS_INVITE_ONLY)

    def test_the_subject_key_is_namespaced_and_idempotent(self):
        self.assertEqual(visibility.subject_key("bugcrowd", "acme"),
                         "bugcrowd:acme")
        self.assertEqual(visibility.subject_key("intigriti", "intigriti:uuid"),
                         "intigriti:uuid")
        self.assertNotEqual(visibility.subject_key("bugcrowd", "acme"),
                            visibility.subject_key("intigriti", "acme"))


class BugcrowdEquivalenceTests(unittest.TestCase):
    """The live Bugcrowd contract must keep meaning exactly what it meant."""

    CASES = (
        ({"acme"}, {"acme"}, set(), HEALTHY, HEALTHY),
        ({"acme"}, set(), set(), HEALTHY, HEALTHY),
        (set(), {"acme"}, set(), HEALTHY, HEALTHY),
        (set(), {"acme"}, {"acme"}, HEALTHY, HEALTHY),
        (set(), {"acme"}, set(), UNUSABLE, HEALTHY),
        ({"acme"}, set(), set(), HEALTHY, UNUSABLE),
        (set(), set(), {"acme"}, HEALTHY, HEALTHY),
        (set(), set(), {"acme"}, HEALTHY, UNUSABLE),
    )

    def test_the_generic_rule_agrees_with_the_live_one_case_by_case(self):
        for public, account, held, ph, ah in self.CASES:
            legacy = reconcile.classify_presence(
                "acme", public_keys=public, auth_keys=account,
                public_health=ph, auth_health=ah, public_held_keys=held)
            generic = visibility.classify(
                "acme", public_keys=public, account_keys=account,
                public_health=ph, account_health=ah, public_held_keys=held)
            self.assertEqual(
                (visibility._BUGCROWD_OBSERVATION[legacy[0]],
                 visibility._BUGCROWD_REASON[legacy[1]]),
                generic,
                msg=f"{public} {account} {held} {ph} {ah}")

    def test_an_existing_presence_artifact_translates_without_loss(self):
        artifact = reconcile.reconcile_presence(
            public_keys={"shared", "public-side"},
            auth_keys={"shared", "account-side"},
            public_health=reconcile.HEALTH_OK,
            auth_health=reconcile.HEALTH_OK,
            account_alias="bugcrowd-a",
            public_held_keys={"held-one"})
        translated = visibility.from_bugcrowd_presence(artifact)
        self.assertEqual(translated["counts"][visibility.OBSERVED_BOTH], 1)
        self.assertEqual(translated["counts"][visibility.OBSERVED_PUBLIC_ONLY], 1)
        self.assertEqual(
            translated["counts"][visibility.OBSERVED_ACCOUNT_ONLY], 1)
        self.assertEqual(translated["counts"][visibility.OBSERVED_UNRESOLVED], 1)
        self.assertEqual(len(translated["programs"]), len(artifact["programs"]))
        self.assertEqual(translated["provider"], visibility.PROVIDER_BUGCROWD)

    def test_a_held_program_stays_unresolved_after_translation(self):
        artifact = reconcile.reconcile_presence(
            public_keys=set(), auth_keys={"held-one"},
            public_health=reconcile.HEALTH_OK, auth_health=reconcile.HEALTH_OK,
            account_alias="bugcrowd-a", public_held_keys={"held-one"})
        row = visibility.from_bugcrowd_presence(artifact)["programs"][0]
        self.assertEqual(row["observation"], visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(row["unresolved_reason"],
                         visibility.UNRESOLVED_PUBLIC_LOCAL_HOLD)
        self.assertTrue(row["public_held"])
        self.assertEqual(row["access_claim"], visibility.ACCESS_UNDETERMINED)

    def test_translation_never_invents_a_claim(self):
        artifact = reconcile.reconcile_presence(
            public_keys=set(), auth_keys={"account-side"},
            public_health=reconcile.HEALTH_OK, auth_health=reconcile.HEALTH_OK,
            account_alias="bugcrowd-a")
        row = visibility.from_bugcrowd_presence(artifact)["programs"][0]
        self.assertEqual(row["observation"], visibility.OBSERVED_ACCOUNT_ONLY)
        self.assertEqual(row["access_claim"], visibility.ACCESS_UNDETERMINED)

    def test_a_scaled_shared_population_keeps_its_shape(self):
        """Two hundred and thirty-four shared programmes, as in production."""

        shared = {f"shared-{index:03d}" for index in range(234)}
        artifact = reconcile.reconcile_presence(
            public_keys=shared, auth_keys=shared,
            public_health=reconcile.HEALTH_OK, auth_health=reconcile.HEALTH_OK,
            account_alias="bugcrowd-a")
        translated = visibility.from_bugcrowd_presence(artifact)
        self.assertEqual(translated["counts"][visibility.OBSERVED_BOTH], 234)
        self.assertEqual(translated["counts"][visibility.OBSERVED_ACCOUNT_ONLY], 0)
        self.assertEqual(
            translated["access_claim_counts"][visibility.ACCESS_UNDETERMINED], 234)

    def test_sixteen_held_programs_never_become_account_only(self):
        """The real normalizer hold that would have been a fabricated signal."""

        shared = {f"shared-{index:03d}" for index in range(234)}
        held = {f"held-{index:02d}" for index in range(16)}
        artifact = reconcile.reconcile_presence(
            public_keys=shared, auth_keys=shared | held,
            public_health=reconcile.HEALTH_OK, auth_health=reconcile.HEALTH_OK,
            account_alias="bugcrowd-a", public_held_keys=held)
        translated = visibility.from_bugcrowd_presence(artifact)
        self.assertEqual(translated["counts"][visibility.OBSERVED_ACCOUNT_ONLY], 0)
        self.assertEqual(translated["counts"][visibility.OBSERVED_UNRESOLVED], 16)


class TransitionTests(unittest.TestCase):
    def artifact(self, provider=visibility.PROVIDER_INTIGRITI, **kwargs):
        options = {
            "public_keys": set(), "account_keys": set(),
            "public_health": HEALTHY, "account_health": HEALTHY,
        }
        options.update(kwargs)
        return visibility.visibility(provider, **options)

    def test_an_identical_repeat_moves_nothing(self):
        first = self.artifact(public_keys={"a"}, account_keys={"a"})
        second = self.artifact(public_keys={"a"}, account_keys={"a"})
        self.assertEqual(visibility.transitions(first, second), [])
        self.assertEqual(visibility.digest(first), visibility.digest(second))

    def test_disappearance_and_return_are_two_transitions(self):
        present = self.artifact(public_keys={"a"}, account_keys={"a"})
        gone = self.artifact(public_keys=set(), account_keys=set())
        away = visibility.transitions(present, gone)
        back = visibility.transitions(gone, present)
        self.assertEqual(len(away), 1)
        self.assertEqual(away[0]["previous_observation"],
                         visibility.OBSERVED_BOTH)
        self.assertIsNone(away[0]["new_observation"])
        self.assertEqual(len(back), 1)
        self.assertEqual(back[0]["new_observation"], visibility.OBSERVED_BOTH)
        self.assertIsNone(back[0]["previous_observation"])

    def test_a_genuine_reclassification_is_reported_with_its_reason(self):
        # "other" is present in both so the only thing that moves is "a";
        # otherwise its disappearance would be a second, unrelated transition.
        resolved = self.artifact(public_keys={"other"}, account_keys={"a"})
        unhealthy = self.artifact(public_keys={"other"}, account_keys={"a"},
                                  public_health=UNUSABLE)
        moved = [row for row in visibility.transitions(resolved, unhealthy)
                 if row["subject_key"].endswith(":a")]
        self.assertEqual(len(moved), 1)
        self.assertEqual(moved[0]["previous_observation"],
                         visibility.OBSERVED_ACCOUNT_ONLY)
        self.assertEqual(moved[0]["new_observation"],
                         visibility.OBSERVED_UNRESOLVED)
        self.assertEqual(moved[0]["unresolved_reason"],
                         visibility.UNRESOLVED_PUBLIC_UNHEALTHY)

    def test_a_claim_change_alone_is_a_transition(self):
        without = self.artifact(public_keys={"a"}, account_keys={"a"})
        with_claim = self.artifact(
            public_keys={"a"}, account_keys={"a"},
            evidence_by_key={"a": {"confidentiality_level": "InviteOnly"}})
        moved = visibility.transitions(without, with_claim)
        self.assertEqual(len(moved), 1)
        self.assertEqual(moved[0]["previous_access_claim"],
                         visibility.ACCESS_UNDETERMINED)
        self.assertEqual(moved[0]["new_access_claim"],
                         visibility.ACCESS_INVITE_ONLY)
        self.assertEqual(moved[0]["new_observation"], moved[0]["previous_observation"])

    def test_two_providers_never_collide_on_one_slug(self):
        left = self.artifact(visibility.PROVIDER_BUGCROWD,
                             public_keys={"acme"}, account_keys={"acme"})
        right = self.artifact(visibility.PROVIDER_INTIGRITI,
                              public_keys={"acme"}, account_keys={"acme"})
        self.assertEqual(len(visibility.transitions(left, right)), 2)


class IsolationTests(unittest.TestCase):
    def test_the_module_reads_and_writes_nothing(self):
        source = Path(visibility.__file__).read_text(encoding="utf-8")
        body = source.split('"""', 2)[2]
        for forbidden in ("open(", "Path(", "os.", "import urllib",
                          "import socket", "subprocess", "requests",
                          "telegram"):
            self.assertNotIn(forbidden, body)


if __name__ == "__main__":
    unittest.main()
