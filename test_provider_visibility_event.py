#!/usr/bin/env python3

"""Visibility state and its event family.  Pure derivation, zero network.

The interesting tests are the ones about memory: a repeat must be silent, a
restart must be silent, and a change must be exactly one event -- including the
change back, which a naive digest would collapse into a replay.
"""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_account_visibility as semantics  # noqa: E402
import provider_bugcrowd_reconcile as reconcile  # noqa: E402
import provider_visibility_event as events  # noqa: E402
import provider_visibility_state as state  # noqa: E402


HEALTHY = semantics.HEALTH_OK
UNUSABLE = semantics.HEALTH_UNUSABLE


class BridgeFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-visibility.")
        self.root = Path(self._temporary.name)
        os.chmod(self.root, 0o700)
        self.addCleanup(self._temporary.cleanup)

    def artifact(self, provider=semantics.PROVIDER_BUGCROWD, **kwargs):
        options = {
            "public_keys": set(), "account_keys": set(),
            "public_health": HEALTHY, "account_health": HEALTHY,
        }
        options.update(kwargs)
        return semantics.visibility(provider, **options)

    def cycle(self, artifact):
        """One pass: derive, hand over, remember -- the safe order."""

        seen = []
        moves = state.reconcile(self.root, artifact, seen.append)
        return events.build_events(moves), seen

    def stored(self, provider, key):
        return state.read_state(self.root, semantics.subject_key(provider, key))


class BaselineTests(BridgeFixture):
    def test_a_first_run_announces_nothing_and_remembers_everything(self):
        artifact = self.artifact(public_keys={"acme"}, account_keys={"acme"})
        emitted, _ = self.cycle(artifact)
        self.assertEqual(emitted, [])
        row = self.stored(semantics.PROVIDER_BUGCROWD, "acme")
        self.assertEqual(row["observation"], semantics.OBSERVED_BOTH)
        self.assertEqual(row["access_claim"], semantics.ACCESS_UNDETERMINED)

    def test_an_identical_replay_emits_nothing(self):
        artifact = self.artifact(public_keys={"acme"}, account_keys={"acme"})
        self.cycle(artifact)
        emitted, _ = self.cycle(artifact)
        self.assertEqual(emitted, [])

    def test_a_restart_reading_the_same_durable_state_emits_nothing(self):
        artifact = self.artifact(public_keys={"acme"}, account_keys={"acme"})
        self.cycle(artifact)
        # Nothing in memory: a fresh derivation against the same durable root.
        self.assertEqual(state.transitions(self.root, artifact), [])
        self.assertEqual(state.commit(self.root, artifact), 0)

    def test_a_subject_missing_from_the_artifact_is_left_alone(self):
        """A run that could not see something has not proved it gone."""

        self.cycle(self.artifact(public_keys={"acme"}, account_keys={"acme"}))
        emitted, _ = self.cycle(self.artifact(public_keys={"other"},
                                              account_keys={"other"}))
        self.assertEqual(emitted, [])
        self.assertIsNotNone(self.stored(semantics.PROVIDER_BUGCROWD, "acme"))

    def test_a_baseline_can_never_be_rendered_as_a_change(self):
        with self.assertRaises(events.VisibilityEventError):
            events.build_events([{"current": {}, "previous": None,
                                  "subject_key": "bugcrowd:acme"}])


class TransitionTests(BridgeFixture):
    def both(self):
        return self.artifact(public_keys={"acme"}, account_keys={"acme"})

    def account_only(self):
        return self.artifact(public_keys={"other"}, account_keys={"acme"})

    def test_public_and_account_to_account_only_is_one_event(self):
        self.cycle(self.both())
        emitted, _ = self.cycle(self.account_only())
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["event_type"],
                         events.EVENT_VISIBILITY_CHANGED)
        self.assertEqual(emitted[0]["previous_observation"],
                         semantics.OBSERVED_BOTH)
        self.assertEqual(emitted[0]["new_observation"],
                         semantics.OBSERVED_ACCOUNT_ONLY)

    def test_account_only_to_public_and_account_is_one_event(self):
        self.cycle(self.account_only())
        emitted, _ = self.cycle(self.both())
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["previous_observation"],
                         semantics.OBSERVED_ACCOUNT_ONLY)
        self.assertEqual(emitted[0]["new_observation"],
                         semantics.OBSERVED_BOTH)

    def test_a_source_failure_is_a_real_unresolved_transition(self):
        self.cycle(self.account_only())
        emitted, _ = self.cycle(self.artifact(account_keys={"acme"},
                                              public_health=UNUSABLE))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["new_observation"],
                         semantics.OBSERVED_UNRESOLVED)
        self.assertEqual(emitted[0]["new_unresolved_reason"],
                         semantics.UNRESOLVED_PUBLIC_UNHEALTHY)

    def test_a_local_hold_is_a_real_unresolved_transition(self):
        self.cycle(self.account_only())
        emitted, _ = self.cycle(self.artifact(public_keys={"other"},
                                              account_keys={"acme"},
                                              public_held_keys={"acme"}))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["new_unresolved_reason"],
                         semantics.UNRESOLVED_PUBLIC_LOCAL_HOLD)

    def test_a_join_failure_is_a_real_unresolved_transition(self):
        self.cycle(self.account_only())
        emitted, _ = self.cycle(self.artifact(public_keys={"other"},
                                              account_keys={"acme"},
                                              join_failed_keys={"acme"}))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["new_unresolved_reason"],
                         semantics.UNRESOLVED_JOIN_FAILED)

    def test_recovery_from_unresolved_is_another_real_transition(self):
        self.cycle(self.account_only())
        self.cycle(self.artifact(account_keys={"acme"}, public_health=UNUSABLE))
        emitted, _ = self.cycle(self.account_only())
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["previous_observation"],
                         semantics.OBSERVED_UNRESOLVED)
        self.assertEqual(emitted[0]["new_observation"],
                         semantics.OBSERVED_ACCOUNT_ONLY)
        self.assertIsNone(emitted[0]["new_unresolved_reason"])

    def test_a_to_b_to_a_is_two_transitions_not_a_collapsed_replay(self):
        self.cycle(self.both())
        first, _ = self.cycle(self.account_only())
        second, _ = self.cycle(self.both())
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertNotEqual(first[0]["new_observation"],
                            second[0]["new_observation"])
        self.assertEqual(self.cycle(self.both())[0], [])

    def test_an_access_claim_change_alone_is_one_event(self):
        both = self.artifact(semantics.PROVIDER_INTIGRITI,
                             public_keys={"intigriti:a"},
                             account_keys={"intigriti:a"})
        narrowed = self.artifact(
            semantics.PROVIDER_INTIGRITI, public_keys={"intigriti:a"},
            account_keys={"intigriti:a"},
            evidence_by_key={"intigriti:a":
                             {"confidentiality_level": "InviteOnly"}})
        self.cycle(both)
        emitted, _ = self.cycle(narrowed)
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["previous_observation"],
                         emitted[0]["new_observation"])
        self.assertEqual(emitted[0]["previous_access_claim"],
                         semantics.ACCESS_UNDETERMINED)
        self.assertEqual(emitted[0]["new_access_claim"],
                         semantics.ACCESS_INVITE_ONLY)
        self.assertEqual(emitted[0]["new_access_evidence"], "InviteOnly")
        self.assertEqual(emitted[0]["access_evidence_field"],
                         "confidentiality_level")

    def test_a_public_to_invite_only_claim_change_is_reported(self):
        def artifact(value):
            return self.artifact(
                semantics.PROVIDER_INTIGRITI, public_keys={"intigriti:a"},
                account_keys={"intigriti:a"},
                evidence_by_key={"intigriti:a":
                                 {"confidentiality_level": value}})
        self.cycle(artifact("Public"))
        emitted, _ = self.cycle(artifact("InviteOnly"))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["previous_access_claim"],
                         semantics.ACCESS_PUBLIC)
        self.assertEqual(emitted[0]["new_access_claim"],
                         semantics.ACCESS_INVITE_ONLY)

    def test_two_providers_do_not_share_a_subject(self):
        self.cycle(self.artifact(semantics.PROVIDER_BUGCROWD,
                                 public_keys={"acme"}, account_keys={"acme"}))
        emitted, _ = self.cycle(self.artifact(
            semantics.PROVIDER_INTIGRITI, public_keys={"acme"},
            account_keys={"acme"}))
        self.assertEqual(emitted, [])
        self.assertIsNotNone(self.stored(semantics.PROVIDER_INTIGRITI, "acme"))
        self.assertNotEqual(
            semantics.subject_key(semantics.PROVIDER_BUGCROWD, "acme"),
            semantics.subject_key(semantics.PROVIDER_INTIGRITI, "acme"))


class OrderingTests(BridgeFixture):
    """Derive, hand over, then remember.  Never the other way round."""

    def test_a_failing_sink_leaves_the_memory_untouched(self):
        self.cycle(self.artifact(public_keys={"acme"}, account_keys={"acme"}))
        moved = self.artifact(public_keys={"other"}, account_keys={"acme"})

        def refuse(_move):
            raise RuntimeError("consumer is down")

        with self.assertRaises(RuntimeError):
            state.reconcile(self.root, moved, refuse)
        self.assertEqual(self.stored(semantics.PROVIDER_BUGCROWD,
                                     "acme")["observation"],
                         semantics.OBSERVED_BOTH)
        # And the next run offers the same transition again.
        emitted, _ = self.cycle(moved)
        self.assertEqual(len(emitted), 1)

    def test_commit_is_idempotent_and_rewrites_nothing_unchanged(self):
        artifact = self.artifact(public_keys={"acme"}, account_keys={"acme"})
        self.assertEqual(state.commit(self.root, artifact), 1)
        path = state.state_path(
            self.root, semantics.subject_key(semantics.PROVIDER_BUGCROWD,
                                             "acme"))
        before = path.read_bytes()
        self.assertEqual(state.commit(self.root, artifact), 0)
        self.assertEqual(path.read_bytes(), before)

    def test_state_is_owner_only(self):
        self.cycle(self.artifact(public_keys={"acme"}, account_keys={"acme"}))
        for path in (self.root / state.STATE_DIRECTORY).rglob("*"):
            self.assertEqual(
                oct(path.lstat().st_mode & 0o077), oct(0), str(path))

    def test_a_corrupt_state_fails_closed(self):
        artifact = self.artifact(public_keys={"acme"}, account_keys={"acme"})
        self.cycle(artifact)
        key = semantics.subject_key(semantics.PROVIDER_BUGCROWD, "acme")
        path = state.state_path(self.root, key)
        for payload in (b"{not json",
                        json.dumps({"subject_key": "bugcrowd:other"}).encode(),
                        json.dumps({"state_schema_version": 9}).encode()):
            path.write_bytes(payload)
            with self.assertRaises(state.VisibilityStateError):
                state.read_state(self.root, key)

    def test_a_relative_root_is_refused(self):
        with self.assertRaises(state.VisibilityStateError):
            state.commit("relative/root",
                         self.artifact(public_keys={"acme"},
                                       account_keys={"acme"}))


class RenderingTests(BridgeFixture):
    def message(self, before, after):
        self.cycle(before)
        emitted, _ = self.cycle(after)
        self.assertEqual(len(emitted), 1)
        return events.render_event(emitted[0])

    def test_a_coverage_change_reads_as_coverage(self):
        text = self.message(
            self.artifact(public_keys={"acme"}, account_keys={"acme"}),
            self.artifact(public_keys={"other"}, account_keys={"acme"}))
        self.assertIn("VISIBILITY CHANGED", text)
        self.assertIn("seen by both the public and the account view", text)
        self.assertIn("seen only by the account view", text)
        self.assertIn("not a statement about who may take part", text)

    def test_account_only_is_never_rendered_as_private(self):
        text = self.message(
            self.artifact(public_keys={"acme"}, account_keys={"acme"}),
            self.artifact(public_keys={"other"}, account_keys={"acme"}))
        lowered = text.lower()
        for forbidden in ("private", "invite", "restricted", "confirmed",
                          "verified"):
            self.assertNotIn(forbidden, lowered)

    def test_a_provider_claim_is_always_attributed(self):
        def artifact(value):
            return self.artifact(
                semantics.PROVIDER_INTIGRITI, public_keys={"intigriti:a"},
                account_keys={"intigriti:a"},
                evidence_by_key={"intigriti:a":
                                 {"confidentiality_level": value}})
        text = self.message(artifact("Public"), artifact("InviteOnly"))
        self.assertIn("the provider states invite only", text)
        self.assertIn("confidentiality_level=InviteOnly", text)
        for forbidden in ("verified private", "confirmed private",
                          "confirmed invite", "is private", "is invite"):
            self.assertNotIn(forbidden, text.lower())

    def test_a_private_claim_stays_a_claim(self):
        def artifact(value):
            return self.artifact(
                semantics.PROVIDER_BUGCROWD, public_keys={"acme"},
                account_keys={"acme"},
                evidence_by_key={"acme": {"isPrivate": value}})
        text = self.message(artifact(False), artifact(True))
        self.assertIn("the provider states private", text)
        self.assertIn("isPrivate=True", text)
        for forbidden in ("verified private", "confirmed private",
                          "known private", "proven"):
            self.assertNotIn(forbidden, text.lower())

    def test_an_unresolved_message_names_its_reason(self):
        text = self.message(
            self.artifact(public_keys={"other"}, account_keys={"acme"}),
            self.artifact(public_keys={"other"}, account_keys={"acme"},
                          public_held_keys={"acme"}))
        self.assertIn("not comparable", text)
        self.assertIn("our own normalizer held the public row", text)

    def test_a_long_but_legal_value_is_truncated_in_the_message(self):
        """The semantics layer bounds keys at 256; the renderer bounds at 160.

        A key can therefore be legal and still too long to print in full, and
        the message is the thing that has to give way.
        """

        long_key = "a" * 250
        before = self.artifact(public_keys={long_key}, account_keys={long_key})
        after = self.artifact(public_keys={"other"}, account_keys={long_key})
        text = self.message(before, after)
        self.assertLessEqual(len(text), events.MAX_MESSAGE_CHARS)
        self.assertIn("…", text)
        self.assertNotIn(long_key, text)


class BugcrowdControlTests(BridgeFixture):
    """The live population must keep meaning exactly what it meant."""

    SHARED = {f"shared-{index:03d}" for index in range(234)}
    HELD = {f"held-{index:02d}" for index in range(16)}

    def presence(self, **kwargs):
        options = {
            "public_keys": self.SHARED, "auth_keys": self.SHARED,
            "public_health": reconcile.HEALTH_OK,
            "auth_health": reconcile.HEALTH_OK,
            "account_alias": "bugcrowd-a",
        }
        options.update(kwargs)
        return semantics.from_bugcrowd_presence(
            reconcile.reconcile_presence(**options))

    def test_the_shared_population_is_stable_across_cycles(self):
        artifact = self.presence()
        self.assertEqual(
            artifact["counts"][semantics.OBSERVED_BOTH], 234)
        self.cycle(artifact)
        emitted, _ = self.cycle(artifact)
        self.assertEqual(emitted, [])

    def test_sixteen_held_programs_stay_unresolved_and_never_private(self):
        artifact = self.presence(auth_keys=self.SHARED | self.HELD,
                                 public_held_keys=self.HELD)
        self.assertEqual(
            artifact["counts"][semantics.OBSERVED_ACCOUNT_ONLY], 0)
        self.assertEqual(
            artifact["counts"][semantics.OBSERVED_UNRESOLVED], 16)
        self.cycle(artifact)
        for key in sorted(self.HELD):
            row = self.stored(semantics.PROVIDER_BUGCROWD, key)
            self.assertEqual(row["observation"], semantics.OBSERVED_UNRESOLVED)
            self.assertEqual(row["unresolved_reason"],
                             semantics.UNRESOLVED_PUBLIC_LOCAL_HOLD)
            self.assertEqual(row["access_claim"],
                             semantics.ACCESS_UNDETERMINED)

    def test_a_hold_appearing_is_a_transition_and_not_a_discovery(self):
        self.cycle(self.presence(auth_keys=self.SHARED | self.HELD,
                                 public_keys=self.SHARED | self.HELD))
        emitted, _ = self.cycle(
            self.presence(auth_keys=self.SHARED | self.HELD,
                          public_held_keys=self.HELD))
        self.assertEqual(len(emitted), 16)
        for event in emitted:
            self.assertEqual(event["new_observation"],
                             semantics.OBSERVED_UNRESOLVED)
            self.assertNotEqual(event["new_access_claim"],
                                semantics.ACCESS_PRIVATE)

    def test_canonical_identity_is_unchanged(self):
        artifact = self.presence()
        self.cycle(artifact)
        for row in artifact["programs"][:5]:
            stored = self.stored(semantics.PROVIDER_BUGCROWD,
                                 row["canonical_program_key"])
            self.assertEqual(stored["canonical_program_key"],
                             row["canonical_program_key"])
            self.assertEqual(stored["subject_key"], row["subject_key"])


class IsolationTests(BridgeFixture):
    def test_neither_module_transports_anything(self):
        for module in (state, events):
            source = Path(module.__file__).read_text(encoding="utf-8")
            body = source.split('"""', 2)[2]
            for forbidden in ("import urllib", "import socket", "import http",
                              "import requests", "subprocess", "urlopen(",
                              "send_message(", "telegram"):
                self.assertNotIn(forbidden, body, module.__name__)

    def test_neither_module_reaches_the_toolkit(self):
        for module in (state, events):
            source = Path(module.__file__).read_text(encoding="utf-8")
            for forbidden in ("bbprogram", "toolkit", "TOOLKIT_HEAD"):
                self.assertNotIn(forbidden, source, module.__name__)


if __name__ == "__main__":
    unittest.main()
