#!/usr/bin/env python3

"""The ordering the outbox enforces, and the difference between a replay and
a recurrence."""

import ast
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import provider_source_delta as technical
import provider_surface_extract as surface
import provider_technical_outbox as outbox
import provider_technical_radar as radar
import provider_technical_sender as sender

from test_provider_technical_radar import PAGE_A, PAGE_B, URL, Fetcher, manifest


OTHER_URL = "https://sources.example.com/second"


class DeliveryTest(unittest.TestCase):

    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.root = self.temporary.name
        self.addCleanup(self.temporary.cleanup)

    def cycle(self, fetcher, manifests=None, outbox_root=None, sink=None):
        return radar.run_cycle(
            manifests=manifests or [manifest("programme-one", URL)],
            state_root=self.root, fetcher=fetcher, sink=sink,
            outbox_root=self.root if outbox_root is None else outbox_root)

    def key(self):
        return technical.source_key(URL)

    def records(self):
        directory = Path(self.root, outbox.OUTBOX_DIRECTORY, outbox.NAMESPACE,
                         outbox.OCCURRENCE_DIRECTORY)
        return sorted(directory.glob("*/*.json")) if directory.is_dir() else []

    def only(self):
        pending = outbox.pending(self.root)
        self.assertEqual(len(pending), 1)
        return pending[0]

    # ------------------------------------------------------------ sequences

    # 1 -- a first transition is occurrence one, and it is owed.
    def test_first_transition_is_occurrence_one(self):
        self.cycle(Fetcher(PAGE_A))
        events, summary = self.cycle(Fetcher(PAGE_B))
        record = self.only()
        self.assertEqual(record["occurrence_seq"], 1)
        self.assertEqual(record["status"], outbox.STATUS_PENDING)
        self.assertEqual(record["event_id"], events[0]["event_id"])
        self.assertEqual(record["source_key"], self.key())
        self.assertEqual(summary["admitted"], 1)

    # 2 -- re-deriving the same uncommitted change is the same occurrence.
    def test_exact_retry_before_state_advance_keeps_its_occurrence(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        first = self.only()
        again = outbox.admit(self.root, events[0])
        self.assertEqual(again["outcome"], outbox.OUTCOME_REPEATED)
        self.assertEqual(again["record"]["occurrence_seq"], 1)
        self.assertEqual(again["record"]["occurrence_id"], first["occurrence_id"])
        self.assertEqual(len(self.records()), 1)

    # 3 -- the whole point: a replay and a recurrence are not the same thing.
    def test_a_b_a_b_is_three_occurrences_of_two_transitions(self):
        self.cycle(Fetcher(PAGE_A))
        semantic = []
        for body in (PAGE_B, PAGE_A, PAGE_B):
            events, _ = self.cycle(Fetcher(body))
            semantic.append(events[0]["event_id"])

        pending = outbox.pending(self.root)
        self.assertEqual([record["occurrence_seq"] for record in pending], [1, 2, 3])
        self.assertEqual(len({record["occurrence_id"] for record in pending}), 3)
        # The transition signature repeats, exactly as it should.
        self.assertEqual(semantic[0], semantic[2])
        self.assertNotEqual(semantic[0], semantic[1])
        self.assertEqual([record["event_id"] for record in pending], semantic)

    # 4 + 5 -- all three are really delivered, and only once each.
    def test_every_recurrence_is_sent_and_never_resent(self):
        self.cycle(Fetcher(PAGE_A))
        for body in (PAGE_B, PAGE_A, PAGE_B):
            self.cycle(Fetcher(body))

        sent = []
        summary, failures = sender.drain(
            self.root, lambda record: sent.append(record["occurrence_id"]))
        self.assertEqual(summary, {"failed": 0, "pending": 0, "sent": 3})
        self.assertEqual(failures, [])
        self.assertEqual(len(set(sent)), 3)

        summary, _ = sender.drain(self.root, lambda record: self.fail("resent"))
        self.assertEqual(summary["sent"], 0)

    # 8 -- the sequence lives on disk, so a restart continues it.
    def test_the_sequence_survives_a_restart(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        self.cycle(Fetcher(PAGE_A))

        # Nothing is cached in this process; a fresh run is a fresh process.
        state = outbox.read_source(self.root, self.key())
        self.assertEqual(state["occurrence_seq"], 2)
        self.cycle(Fetcher(PAGE_B))
        self.assertEqual([record["occurrence_seq"]
                          for record in outbox.pending(self.root)], [1, 2, 3])

    # 7 -- one source's history is none of another's business.
    def test_two_sources_keep_independent_sequences(self):
        manifests = [manifest("programme-one", URL),
                     manifest("programme-two", OTHER_URL)]

        class Pair:
            def __init__(self, first, second):
                self.bodies = {URL: first, OTHER_URL: second}
                self.calls = []

            def __call__(self, url, *, timeout=None):
                self.calls.append(url)
                return (200, url, "text/html; charset=utf-8", self.bodies[url])

        radar.run_cycle(manifests=manifests, state_root=self.root,
                        outbox_root=self.root, fetcher=Pair(PAGE_A, PAGE_A))
        radar.run_cycle(manifests=manifests, state_root=self.root,
                        outbox_root=self.root, fetcher=Pair(PAGE_B, PAGE_A))
        radar.run_cycle(manifests=manifests, state_root=self.root,
                        outbox_root=self.root, fetcher=Pair(PAGE_A, PAGE_B))

        first = outbox.read_source(self.root, technical.source_key(URL))
        second = outbox.read_source(self.root, technical.source_key(OTHER_URL))
        self.assertEqual(first["occurrence_seq"], 2)
        self.assertEqual(second["occurrence_seq"], 1)
        self.assertEqual(len(outbox.pending(self.root)), 3)

    # ------------------------------------------------------------- ordering

    # PENDING is durable before either baseline moves.
    def test_pending_is_durable_before_the_baselines_advance(self):
        self.cycle(Fetcher(PAGE_A))
        before_k = technical.read_snapshot(self.root, self.key())["raw_sha256"]
        before_l = surface.read_state(self.root, self.key())["content_sha256"]
        seen = []

        def sink(event):
            record = outbox.read(self.root, event["source_key"], 1)
            seen.append((
                record is not None and record["status"] == outbox.STATUS_PENDING,
                technical.read_snapshot(self.root, self.key())["raw_sha256"],
                surface.read_state(self.root, self.key())["content_sha256"],
            ))

        self.cycle(Fetcher(PAGE_B), sink=sink)
        self.assertEqual(seen, [(True, before_k, before_l)])

    def test_admission_failure_leaves_both_baselines_untouched(self):
        self.cycle(Fetcher(PAGE_A))
        before_k = technical.read_snapshot(self.root, self.key())
        before_l = surface.read_state(self.root, self.key())

        original = outbox.admit

        def refuse(root, event):
            raise outbox.TechnicalOutboxError("disk went away")

        outbox.admit = refuse
        try:
            with self.assertRaises(outbox.TechnicalOutboxError):
                self.cycle(Fetcher(PAGE_B))
        finally:
            outbox.admit = original

        self.assertEqual(before_k, technical.read_snapshot(self.root, self.key()))
        self.assertEqual(before_l, surface.read_state(self.root, self.key()))
        self.assertEqual(outbox.pending(self.root), [])

    # 6 -- a crash after PENDING recovers the occurrence, never the next one.
    def test_crash_after_pending_recovers_the_same_occurrence(self):
        self.cycle(Fetcher(PAGE_A))

        def die(event):
            raise RuntimeError("process died")

        with self.assertRaises(RuntimeError):
            self.cycle(Fetcher(PAGE_B), sink=die)
        first = self.only()

        events, summary = self.cycle(Fetcher(PAGE_B))
        recovered = self.only()
        self.assertEqual(summary["repeated"], 1)
        self.assertEqual(summary["admitted"], 0)
        self.assertEqual(recovered["occurrence_seq"], 1)
        self.assertEqual(recovered["occurrence_id"], first["occurrence_id"])
        self.assertEqual(len(self.records()), 1)
        # And this time the baselines were allowed to move.
        self.assertEqual(
            technical.read_snapshot(self.root, self.key())["raw_sha256"],
            events[0]["current_content_sha256"])

    def test_a_crash_between_the_record_and_the_sequence_recovers(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        # The sequence file is the second write; losing it must not cost the
        # occurrence or hand the same change a second number.
        outbox.source_path(self.root, self.key()).unlink()
        result = outbox.admit(self.root, events[0])
        self.assertEqual(result["outcome"], outbox.OUTCOME_REPEATED)
        self.assertEqual(result["record"]["occurrence_seq"], 1)
        self.assertEqual(len(self.records()), 1)

    # -------------------------------------------------------------- refusals

    # 9 -- a record or a sequence we cannot trust stops the drain.
    def test_a_corrupt_record_fails_closed(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        record = self.only()
        path = outbox.record_path(self.root, record["source_key"], 1)
        good = path.read_bytes()

        broken = [b"{", b"[]", b'{"status": "PENDING"}']
        for field, value in (("outbox_schema_version", 99),
                             ("status", "SENDING"),
                             ("occurrence_seq", 2),
                             ("occurrence_id", "0" * 64),
                             ("source_key", "1" * 64)):
            broken.append(json.dumps(dict(record, **{field: value})).encode())
        for payload in broken:
            path.write_bytes(payload)
            with self.assertRaises(outbox.TechnicalOutboxError):
                outbox.pending(self.root)
            with self.assertRaises(outbox.TechnicalOutboxError):
                sender.drain(self.root, lambda item: None)
        path.write_bytes(good)
        self.assertEqual(len(outbox.pending(self.root)), 1)

    def test_a_corrupt_sequence_fails_closed(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        state = outbox.read_source(self.root, self.key())
        for field, value in (("source_schema_version", 9),
                             ("occurrence_seq", 0),
                             ("event_id", "nope"),
                             ("source_key", "2" * 64)):
            outbox.source_path(self.root, self.key()).write_bytes(
                json.dumps(dict(state, **{field: value})).encode())
            with self.assertRaises(outbox.TechnicalOutboxError):
                outbox.admit(self.root, events[0])

    def test_a_different_transition_at_the_same_position_is_refused(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        forged = dict(events[0], source_type="something-else")
        # Rewind the sequence so the forgery lands on the taken position.
        outbox._publish_source(self.root, self.key(), occurrence_seq=1,
                               event_id=forged["event_id"])
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.admit(self.root, forged)
        self.assertEqual(outbox.read(self.root, self.key(), 1)["event"], events[0])

    def test_marking_an_unadmitted_or_altered_occurrence_is_refused(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        record = self.only()

        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.mark_sent(other.name, record)

        tampered = dict(record)
        tampered["event"] = dict(record["event"], source_type="something-else")
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.mark_sent(self.root, tampered)

    def test_an_event_without_an_identity_is_never_admitted(self):
        for candidate in ({"event_id": "not-a-digest", "source_key": "a" * 64},
                          {"event_id": "b" * 64}, {"no": "identity"},
                          "not an event"):
            with self.assertRaises(outbox.TechnicalOutboxError):
                outbox.admit(self.root, candidate)

    # ---------------------------------------------------------------- quiet

    def test_baseline_and_unchanged_cycles_owe_nothing(self):
        self.cycle(Fetcher(PAGE_A))
        self.assertEqual(outbox.pending(self.root), [])
        self.cycle(Fetcher(PAGE_A))
        self.assertEqual(outbox.pending(self.root), [])
        self.assertFalse(
            Path(self.root, outbox.OUTBOX_DIRECTORY, outbox.NAMESPACE).is_dir())

    def test_duplicate_manifest_rows_owe_one_message(self):
        manifests = [manifest("programme-one", URL),
                     manifest("programme-one", URL, URL),
                     manifest("programme-one", URL)]
        self.cycle(Fetcher(PAGE_A), manifests=manifests)
        self.cycle(Fetcher(PAGE_B), manifests=manifests)
        self.assertEqual(len(outbox.pending(self.root)), 1)

    # ------------------------------------------------------------- delivery

    def test_render_is_bounded_but_the_counts_are_true(self):
        wide = b"<html><title>t</title>" + b"".join(
            f"<a href='https://h{index}.example.com/p{index}/v3/x'>l</a>".encode()
            for index in range(40)) + b"</html>"
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(wide))
        record = self.only()
        event = record["event"]
        self.assertEqual(len(event["surfaces_added"]), radar.MAX_SURFACES_SHOWN)
        self.assertGreater(event["surfaces_added_count"], radar.MAX_SURFACES_SHOWN)
        message = sender.format_message(record)
        self.assertLessEqual(len(message), radar.MAX_MESSAGE_CHARS)
        self.assertIn(str(event["surfaces_added_count"]), message)

    def test_transport_failure_stays_pending_and_retries_later(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        record = self.only()

        def refuse(item):
            raise OSError("telegram unreachable")

        summary, failures = sender.drain(self.root, refuse)
        self.assertEqual(summary, {"failed": 1, "pending": 1, "sent": 0})
        self.assertEqual(failures[0]["occurrence_id"], record["occurrence_id"])
        self.assertEqual(
            outbox.read(self.root, self.key(), 1)["status"], outbox.STATUS_PENDING)

        summary, _ = sender.drain(self.root, lambda item: None)
        self.assertEqual(summary["sent"], 1)

    def test_a_replayed_admission_cannot_undo_sent(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        sender.drain(self.root, lambda item: None)
        result = outbox.admit(self.root, events[0])
        self.assertEqual(result["outcome"], outbox.OUTCOME_REPEATED)
        self.assertEqual(result["record"]["status"], outbox.STATUS_SENT)
        self.assertEqual(outbox.read(self.root, self.key(), 1)["status"],
                         outbox.STATUS_SENT)

    def test_the_rendered_message_claims_no_provider(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        record = self.only()
        message = sender.format_message(record)
        self.assertIn(f"Provider binding: {radar.BINDING_UNKNOWN}", message)
        self.assertTrue(message.endswith(radar.DISCLAIMER))
        observed = message[: -len(radar.DISCLAIMER)]
        for claim in ("bugcrowd", "intigriti", "in scope", "vulnerab",
                      "exploit", "severity", "because"):
            self.assertNotIn(claim, observed.lower(), claim)
        self.assertIn(record["event"]["current_content_sha256"][:12], message)
        self.assertNotIn(record["event"]["current_content_sha256"], message)

    # ------------------------------------------------------------ structure

    def test_no_dependency_on_provider_delivery_schemas(self):
        # Checked over the parsed module rather than its text: prose that
        # *denies* borrowing a provider concept is not borrowing it.
        for name in ("provider_technical_outbox.py", "provider_technical_sender.py"):
            tree = ast.parse(Path(name).read_text(encoding="utf-8"))
            imported, identifiers = set(), set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.add(node.module or "")
                elif isinstance(node, ast.Name):
                    identifiers.add(node.id)
                elif isinstance(node, ast.Attribute):
                    identifiers.add(node.attr)
            for module in imported:
                self.assertFalse(
                    module.startswith(("provider_intigriti", "provider_bugcrowd",
                                       "provider_delivery_gate", "provider_auth",
                                       "provider_shadow", "provider_observation")),
                    f"{name} imports {module}")
            for word in ("semantic_subject_id", "transition_signature",
                         "accepted_root_id", "provider_program_key",
                         "from_accepted_root_id", "targeting_digest"):
                self.assertNotIn(word, identifiers, f"{name}: {word}")
        self.assertEqual(outbox.STATUSES, ("PENDING", "SENT"))
        self.assertEqual(set(outbox.SOURCE_FIELDS),
                         {"event_id", "occurrence_seq", "source_key",
                          "source_schema_version"})

    def test_the_sender_reaches_a_transport_only_through_text(self):
        source = Path("provider_technical_sender.py").read_text(encoding="utf-8")
        for forbidden in ("TELEGRAM_TOKEN", "api.telegram.org", "urllib",
                          "chat_id"):
            self.assertNotIn(forbidden, source, forbidden)
        self.assertIn("send_message(format_message(record)", source)


if __name__ == "__main__":
    unittest.main()
