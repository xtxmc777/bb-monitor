#!/usr/bin/env python3

"""The ordering the outbox exists to enforce, and the ways it must refuse."""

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


class DeliveryTest(unittest.TestCase):

    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.root = self.temporary.name
        self.addCleanup(self.temporary.cleanup)

    def cycle(self, fetcher, manifests=None, outbox_root=None):
        return radar.run_cycle(
            manifests=manifests or [manifest("programme-one", URL)],
            state_root=self.root, fetcher=fetcher,
            outbox_root=self.root if outbox_root is None else outbox_root)

    def key(self):
        return technical.source_key(URL)

    # 1 -- the admission has to be durable before either baseline moves.
    def test_pending_is_durable_before_the_baselines_advance(self):
        self.cycle(Fetcher(PAGE_A))
        before_k = technical.read_snapshot(self.root, self.key())["raw_sha256"]
        before_l = surface.read_state(self.root, self.key())["content_sha256"]
        seen = []

        def sink(event):
            record = outbox.read(self.root, event["event_id"])
            seen.append((
                record is not None and record["status"] == outbox.STATUS_PENDING,
                technical.read_snapshot(self.root, self.key())["raw_sha256"],
                surface.read_state(self.root, self.key())["content_sha256"],
            ))

        radar.run_cycle(manifests=[manifest("programme-one", URL)],
                        state_root=self.root, fetcher=Fetcher(PAGE_B),
                        outbox_root=self.root, sink=sink)
        self.assertEqual(seen, [(True, before_k, before_l)])

    # 2 -- if we cannot take responsibility, nothing is allowed to move on.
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

    # 3 -- a crash between admission and the commits costs one comparison.
    def test_crash_after_pending_recovers_to_the_same_single_record(self):
        self.cycle(Fetcher(PAGE_A))
        crashed = []

        def sink(event):
            crashed.append(event["event_id"])
            raise RuntimeError("process died")

        with self.assertRaises(RuntimeError):
            radar.run_cycle(manifests=[manifest("programme-one", URL)],
                            state_root=self.root, fetcher=Fetcher(PAGE_B),
                            outbox_root=self.root, sink=sink)

        # The baselines never moved, so the restart sees the same change.
        events, summary = self.cycle(Fetcher(PAGE_B))
        self.assertEqual([event["event_id"] for event in events], crashed)
        self.assertEqual(summary["repeated"], 1)
        self.assertEqual(summary["admitted"], 0)
        self.assertEqual(len(outbox.pending(self.root)), 1)
        # And this time they did.
        self.assertEqual(
            technical.read_snapshot(self.root, self.key())["raw_sha256"],
            events[0]["current_content_sha256"])

    # 4 -- the same change admitted twice is one record.
    def test_identical_replay_creates_no_second_record(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        first = outbox.admit(self.root, events[0])
        second = outbox.admit(self.root, events[0])
        self.assertEqual(first["outcome"], outbox.OUTCOME_REPEATED)
        self.assertEqual(second["outcome"], outbox.OUTCOME_REPEATED)
        self.assertEqual(len(list(
            Path(self.root, outbox.OUTBOX_DIRECTORY, outbox.NAMESPACE)
            .glob("*.json"))), 1)

    # 5 -- coming back is a different occurrence, not the same one again.
    def test_a_b_a_is_two_distinct_events(self):
        self.cycle(Fetcher(PAGE_A))
        forward, _ = self.cycle(Fetcher(PAGE_B))
        backward, _ = self.cycle(Fetcher(PAGE_A))
        self.assertNotEqual(forward[0]["event_id"], backward[0]["event_id"])
        self.assertEqual(len(outbox.pending(self.root)), 2)

    # 6 + 7 -- silence is durable too: nothing owed means nothing written.
    def test_baseline_and_unchanged_cycles_owe_nothing(self):
        self.cycle(Fetcher(PAGE_A))
        self.assertEqual(outbox.pending(self.root), [])
        self.cycle(Fetcher(PAGE_A))
        self.assertEqual(outbox.pending(self.root), [])
        self.assertFalse(
            Path(self.root, outbox.OUTBOX_DIRECTORY, outbox.NAMESPACE).is_dir())

    # 8 -- the message is bounded; the counts are not.
    def test_render_is_bounded_but_the_counts_are_true(self):
        wide = b"<html><title>t</title>" + b"".join(
            f"<a href='https://h{index}.example.com/p{index}/v3/x'>l</a>".encode()
            for index in range(40)) + b"</html>"
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(wide))
        record = outbox.pending(self.root)[0]
        event = record["event"]
        self.assertEqual(len(event["surfaces_added"]), radar.MAX_SURFACES_SHOWN)
        self.assertGreater(event["surfaces_added_count"], radar.MAX_SURFACES_SHOWN)
        message = sender.format_message(record)
        self.assertLessEqual(len(message), radar.MAX_MESSAGE_CHARS)
        self.assertIn(str(event["surfaces_added_count"]), message)

    # 9 -- one owed message, sent, and remembered as sent.
    def test_drain_sends_and_marks_sent(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        sent = []
        summary, failures = sender.drain(self.root, lambda record: sent.append(
            sender.format_message(record)))
        self.assertEqual(summary, {"failed": 0, "pending": 0, "sent": 1})
        self.assertEqual(failures, [])
        self.assertEqual(len(sent), 1)
        self.assertEqual(outbox.pending(self.root), [])

    # 10 -- a refused transport owes the same message again, unprompted.
    def test_transport_failure_stays_pending_and_retries_later(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))

        def refuse(record):
            raise OSError("telegram unreachable")

        summary, failures = sender.drain(self.root, refuse)
        self.assertEqual(summary, {"failed": 1, "pending": 1, "sent": 0})
        self.assertEqual(failures[0]["event_id"], events[0]["event_id"])
        record = outbox.read(self.root, events[0]["event_id"])
        self.assertEqual(record["status"], outbox.STATUS_PENDING)

        # No new source change is needed to try again.
        summary, _ = sender.drain(self.root, lambda record: None)
        self.assertEqual(summary["sent"], 1)

    # 11 -- sent stays sent.
    def test_sent_is_not_resent_and_cannot_be_undone(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        sender.drain(self.root, lambda record: None)

        calls = []
        summary, _ = sender.drain(self.root, lambda record: calls.append(record))
        self.assertEqual(calls, [])
        self.assertEqual(summary["sent"], 0)

        # A replayed admission must not push it back to PENDING.
        result = outbox.admit(self.root, events[0])
        self.assertEqual(result["outcome"], outbox.OUTCOME_REPEATED)
        self.assertEqual(result["record"]["status"], outbox.STATUS_SENT)
        self.assertEqual(
            outbox.read(self.root, events[0]["event_id"])["status"],
            outbox.STATUS_SENT)

    # 12 -- a record we cannot trust stops the drain rather than being skipped.
    def test_a_corrupt_record_fails_closed(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        path = outbox.record_path(self.root, events[0]["event_id"])

        for payload in (b"{", b"[]", b'{"status": "PENDING"}',
                        json.dumps({"event": {"event_id": events[0]["event_id"]},
                                    "event_id": events[0]["event_id"],
                                    "outbox_schema_version": 99,
                                    "status": "PENDING"}).encode(),
                        json.dumps({"event": {"event_id": "other"},
                                    "event_id": events[0]["event_id"],
                                    "outbox_schema_version": 1,
                                    "status": "PENDING"}).encode(),
                        json.dumps({"event": {"event_id": events[0]["event_id"]},
                                    "event_id": events[0]["event_id"],
                                    "outbox_schema_version": 1,
                                    "status": "SENDING"}).encode()):
            path.write_bytes(payload)
            with self.assertRaises(outbox.TechnicalOutboxError):
                outbox.pending(self.root)
            with self.assertRaises(outbox.TechnicalOutboxError):
                sender.drain(self.root, lambda record: None)

    def test_marking_an_unadmitted_or_altered_event_is_refused(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        record = outbox.read(self.root, events[0]["event_id"])

        other = TemporaryDirectory()
        self.addCleanup(other.cleanup)
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.mark_sent(other.name, record)

        tampered = dict(record)
        tampered["event"] = dict(record["event"], source_type="something-else")
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.mark_sent(self.root, tampered)

    # 13 -- the message never claims an owner it does not have.
    def test_the_rendered_message_claims_no_provider(self):
        self.cycle(Fetcher(PAGE_A))
        self.cycle(Fetcher(PAGE_B))
        record = outbox.pending(self.root)[0]
        message = sender.format_message(record)
        self.assertIn(f"Provider binding: {radar.BINDING_UNKNOWN}", message)
        self.assertTrue(message.endswith(radar.DISCLAIMER))
        observed = message[: -len(radar.DISCLAIMER)]
        for claim in ("bugcrowd", "intigriti", "in scope", "vulnerab",
                      "exploit", "severity", "because"):
            self.assertNotIn(claim, observed.lower(), claim)
        # The evidence is quoted, not the whole document.
        self.assertIn(record["event"]["current_content_sha256"][:12], message)
        self.assertNotIn(record["event"]["current_content_sha256"], message)

    # 14 -- one source moving once is one owed message, however often named.
    def test_duplicate_manifest_rows_owe_one_message(self):
        manifests = [manifest("programme-one", URL),
                     manifest("programme-one", URL, URL),
                     manifest("programme-one", URL)]
        self.cycle(Fetcher(PAGE_A), manifests=manifests)
        self.cycle(Fetcher(PAGE_B), manifests=manifests)
        self.assertEqual(len(outbox.pending(self.root)), 1)

    # 17 -- structural: this lane borrows no provider vocabulary.
    def test_no_dependency_on_provider_delivery_schemas(self):
        # Checked over the parsed module rather than its text: prose that
        # *denies* borrowing a provider concept is not borrowing it.
        for name in ("provider_technical_outbox.py", "provider_technical_sender.py"):
            tree = ast.parse(Path(name).read_text(encoding="utf-8"))
            imported = set()
            identifiers = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imported.add(node.module or "")
                elif isinstance(node, ast.Name):
                    identifiers.add(node.id)
                elif isinstance(node, ast.Attribute):
                    identifiers.add(node.attr)
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if not isinstance(getattr(node, "parent", None), ast.Expr):
                        identifiers.add(node.value)
            for module in imported:
                self.assertFalse(
                    module.startswith(("provider_intigriti", "provider_bugcrowd",
                                       "provider_delivery_gate",
                                       "provider_auth", "provider_shadow",
                                       "provider_observation")),
                    f"{name} imports {module}")
            for word in ("occurrence_id", "occurrence_seq", "semantic_subject_id",
                         "transition_signature", "accepted_root_id",
                         "provider_program_key", "from_accepted_root_id"):
                self.assertNotIn(word, identifiers, f"{name}: {word}")
        self.assertEqual(set(outbox.RECORD_FIELDS),
                         {"event", "event_id", "outbox_schema_version", "status"})
        self.assertEqual(outbox.STATUSES, ("PENDING", "SENT"))
        # The one module it does reach is loaded by path at send time, never
        # imported, and is handed text.
        self.assertNotIn("provider_observation_telegram",
                         {node.names[0].name for node in ast.walk(
                             ast.parse(Path("provider_technical_sender.py")
                                       .read_text(encoding="utf-8")))
                          if isinstance(node, ast.Import)})

    def test_the_sender_reaches_a_transport_only_through_text(self):
        source = Path("provider_technical_sender.py").read_text(encoding="utf-8")
        # No credential is read and no URL is built here; the reviewed
        # assets-channel sender owns both, and is handed a string.
        for forbidden in ("TELEGRAM_TOKEN", "api.telegram.org", "urllib",
                          "chat_id", "env_file=None"):
            self.assertNotIn(forbidden, source, forbidden)
        self.assertIn("send_message(format_message(record)", source)

    def test_a_different_event_under_the_same_identity_is_refused(self):
        self.cycle(Fetcher(PAGE_A))
        events, _ = self.cycle(Fetcher(PAGE_B))
        forged = dict(events[0], source_type="something-else")
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.admit(self.root, forged)
        self.assertEqual(
            outbox.read(self.root, events[0]["event_id"])["event"], events[0])

    def test_an_event_without_an_identity_is_never_admitted(self):
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.admit(self.root, {"event_id": "not-a-digest"})
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.admit(self.root, {"no": "identity"})
        with self.assertRaises(outbox.TechnicalOutboxError):
            outbox.admit(self.root, "not an event")


if __name__ == "__main__":
    unittest.main()
