#!/usr/bin/env python3

"""Offline tests for the account-visible change alert bridge (2A-2c.1).

Zero provider network and zero Telegram network: the store is synthetic and the
transport is injected.
"""

import hashlib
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

import provider_auth_alert as bridge  # noqa: E402


FAKE_TOKEN = "1234567890:FAKE-TOKEN-VALUE-FOR-TESTS-ONLY-AAAA"
FAKE_ASSETS_CHAT = "-1001234567890"
FAKE_COOKIE = "_bugcrowd_session=THIS-MUST-NEVER-APPEAR"


def record_identity(program_key, asset_type, canonical_value):
    """Mirrors the toolkit: identity excludes scope_status, on purpose."""

    payload = "\n".join(("provider-scope", program_key, asset_type, canonical_value))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def snapshot_for(source_id, assets, *, slug="acme", name="Acme Corp"):
    program_key = f"bugcrowd:{slug}"
    records = [
        {
            "asset_type": asset_type,
            "canonical_value": value,
            "internal_program_id_hint": None,
            "normalization_reason_codes": [],
            "platform": "bugcrowd",
            "program_name": name,
            "program_slug": slug,
            "program_url": f"https://bugcrowd.com/{slug}",
            "provider_program_key": program_key,
            "provider_provenance": {},
            "raw_value": value,
            "record_id": record_identity(program_key, asset_type, value),
            "record_kind": "scope",
            "scope_status": status,
        }
        for asset_type, value, status in assets
    ]
    document = {
        "asset_type_counts": {},
        "normalizer_version": "bb-provider-normalize-v2",
        "partition": "bugcrowd-auth-scope",
        "program_count": 1,
        "programs": [
            {
                "platform": "bugcrowd",
                "program_name": name,
                "program_slug": slug,
                "program_url": f"https://bugcrowd.com/{slug}",
                "provider_program_key": program_key,
                "provider_provenance": {},
                "record_id": hashlib.sha256(program_key.encode()).hexdigest(),
                "record_kind": "program",
            }
        ],
        "provider": "bugcrowd",
        "records": records,
        "schema_variant": "bugcrowd-engagement-brief-v1",
        "schema_version": 1,
        "scope_record_count": len(records),
        "scope_status_counts": {},
        "semantics": "program_scope",
        "source_id": source_id,
        "trust_class": "untrusted_upstream",
    }
    semantic = hashlib.sha256(bridge._canonical_bytes(document)).hexdigest()
    document["semantic_sha256"] = semantic
    return document


class Telegram:
    def __init__(self, raises=None, ok=True):
        self.raises = raises
        self.ok = ok
        self.calls = []

    def __call__(self, url, payload, *, timeout):
        self.calls.append({"payload": payload, "url": url})
        if self.raises is not None:
            raise self.raises
        return 200, json.dumps({"ok": self.ok}).encode("utf-8")

    @property
    def messages(self):
        return [call["payload"]["text"] for call in self.calls]


class BridgeFixture(unittest.TestCase):
    """Builds a synthetic auth Observation Store on disk."""

    ACCOUNT = "bugcrowd-a"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.store_root = self.root / "observation-store"
        self.state_root = self.root / "auth-alert-state"
        self.env_file = self.root / "telegram.env"
        self.env_file.write_text(
            f"TELEGRAM_TOKEN={FAKE_TOKEN}\nTG_ASSETS={FAKE_ASSETS_CHAT}\n",
            encoding="utf-8",
        )
        os.chmod(self.env_file, 0o600)
        self.clock = 0

    # ------------------------------------------------------------- fixtures

    def source_key_for(self, source_id):
        return hashlib.sha256(source_id.encode("utf-8")).hexdigest()

    def observe(self, source_id, assets, *, slug="acme", name="Acme Corp"):
        """Publish one successful observation, exactly as the collector would."""

        document = snapshot_for(source_id, assets, slug=slug, name=name)
        payload = bridge._canonical_bytes(document)
        semantic = document["semantic_sha256"]
        objects = (
            self.store_root / "v1" / "objects"
            / bridge.OBJECT_KIND / "sha256" / semantic[:2]
        )
        objects.mkdir(parents=True, exist_ok=True)
        (objects / f"{semantic}.json").write_bytes(payload)

        self.clock += 1
        source_key = self.source_key_for(source_id)
        receipts = self.store_root / "v1" / "sources" / source_key / "receipts"
        receipts.mkdir(parents=True, exist_ok=True)
        receipt = {
            "artifact_ref": {
                "artifact_schema_version": 1,
                "binding_payload_sha256": "b" * 64,
                "object_kind": bridge.OBJECT_KIND,
                "object_payload_sha256": hashlib.sha256(payload).hexdigest(),
                "semantic_sha256": semantic,
            },
            "observation_binding": {
                "fetched_at": "2026-08-15T%02d:00:00.000Z" % self.clock,
                "provider_revision": None,
                "raw_sha256": "a" * 64,
            },
            "receipt_id": hashlib.sha256(
                f"{source_key}:{self.clock}".encode()
            ).hexdigest(),
            "receipt_schema_version": 1,
            "run_id": f"auth-cycle-{self.clock}",
            "sizes": {"object_byte_count": len(payload), "raw_byte_count": 1},
            "source": {
                "partition": "bugcrowd-auth-scope",
                "provider": "bugcrowd",
                "source_id": source_id,
            },
            "source_key": source_key,
            "status": {
                "completeness": True,
                "decision_status": "NOT_EVALUATED",
                "normalization_status": "COMPLETE_CANDIDATE",
                "transport_status": "FETCHED",
            },
            "validated_by": {"toolkit_head": "0" * 40},
        }
        (receipts / f"{receipt['receipt_id']}.json").write_text(
            json.dumps(receipt), encoding="utf-8"
        )
        return receipt

    def collection_failed(self):
        """A failed collection publishes nothing at all.  That is the whole rule."""

        self.clock += 1

    def sweep(self, *, telegram=None, send=True, account=None):
        telegram = telegram if telegram is not None else Telegram()
        summary = bridge.run_bridge(
            store_root=self.store_root,
            state_root=self.state_root,
            account_alias=account or self.ACCOUNT,
            env_file=self.env_file,
            transport=telegram,
            send=send,
        )
        return summary, telegram

    def source_id(self, slug="acme", account=None):
        return f"bugcrowd:auth-scope:{account or self.ACCOUNT}:{slug}"


class BaselineTestCase(BridgeFixture):
    def test_a_a_first_observation_is_baseline_not_news(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        summary, telegram = self.sweep()
        self.assertEqual(summary["baseline_written"], 1)
        self.assertEqual(summary["event_count"], 0)
        self.assertEqual(telegram.messages, [])

    def test_a_two_hundred_fifty_first_sightings_send_nothing(self):
        for index in range(250):
            self.observe(
                self.source_id(f"program-{index}"),
                [("url", f"https://{index}.example.com", "in_scope")],
                slug=f"program-{index}",
            )
        summary, telegram = self.sweep()
        self.assertEqual(summary["source_count"], 250)
        self.assertEqual(summary["baseline_written"], 250)
        self.assertEqual(telegram.messages, [])

    def test_a_repeated_identical_receipt_never_rewrites_the_baseline(self):
        """Confirmation is not news, and it is not a write either."""

        assets = [("url", "https://a.example.com", "in_scope")]
        self.observe(self.source_id(), assets)
        self.sweep()
        path = (
            self.state_root / bridge.BASELINE_DIRECTORY / bridge.SOURCE_STREAM
            / self.ACCOUNT / f"{self.source_key_for(self.source_id())}.json"
        )
        before = (path.read_bytes(), path.stat().st_mtime_ns)
        for _ in range(3):
            self.observe(self.source_id(), assets)
            self.sweep()
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)

    def test_a_retained_baseline_still_yields_the_right_later_delta(self):
        """Keeping the first receipt cannot make a future comparison wrong."""

        assets = [("url", "https://a.example.com", "in_scope")]
        self.observe(self.source_id(), assets)
        self.sweep()
        for _ in range(3):
            self.observe(self.source_id(), assets)
            self.sweep()
        self.observe(
            self.source_id(),
            assets + [("wildcard", "*.late.example.com", "in_scope")],
        )
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_added"], 1)
        self.assertEqual(summary["scope_removed"], 0)
        self.assertEqual(len(telegram.messages), 1)
        self.assertIn("*.late.example.com", telegram.messages[0])

    def test_b_an_identical_later_observation_is_not_a_change(self):
        assets = [("url", "https://a.example.com", "in_scope")]
        self.observe(self.source_id(), assets)
        self.sweep()
        self.observe(self.source_id(), assets)
        summary, telegram = self.sweep()
        self.assertEqual(summary["unchanged_sources"], 1)
        self.assertEqual(summary["event_count"], 0)
        self.assertEqual(telegram.messages, [])


class DeltaTestCase(BridgeFixture):
    def test_c_one_new_asset_is_one_added_event(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(
            self.source_id(),
            [
                ("url", "https://a.example.com", "in_scope"),
                ("wildcard", "*.new.example.com", "in_scope"),
            ],
        )
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_added"], 1)
        self.assertEqual(summary["scope_removed"], 0)
        self.assertEqual(summary["sent"], 1)
        self.assertIn("*.new.example.com", telegram.messages[0])
        self.assertIn("BUGCROWD SCOPE ADDED", telegram.messages[0])

    def test_d_one_dropped_asset_is_one_removed_event(self):
        self.observe(
            self.source_id(),
            [
                ("url", "https://a.example.com", "in_scope"),
                ("url", "https://b.example.com", "in_scope"),
            ],
        )
        self.sweep()
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_removed"], 1)
        self.assertEqual(summary["scope_added"], 0)
        self.assertIn("BUGCROWD SCOPE REMOVED", telegram.messages[0])
        self.assertIn("https://b.example.com", telegram.messages[0])

    def test_e_many_changes_are_emitted_in_a_deterministic_order(self):
        self.observe(
            self.source_id(),
            [
                ("url", "https://keep.example.com", "in_scope"),
                ("url", "https://drop-1.example.com", "in_scope"),
                ("url", "https://drop-2.example.com", "in_scope"),
                ("url", "https://flip.example.com", "in_scope"),
            ],
        )
        self.sweep()
        self.observe(
            self.source_id(),
            [
                ("url", "https://keep.example.com", "in_scope"),
                ("url", "https://flip.example.com", "out_of_scope"),
                ("url", "https://add-1.example.com", "in_scope"),
                ("url", "https://add-2.example.com", "in_scope"),
            ],
        )
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_added"], 2)
        self.assertEqual(summary["scope_removed"], 2)
        self.assertEqual(summary["scope_status_changed"], 1)
        self.assertEqual(summary["event_count"], 5)
        headings = [message.split("]")[0] + "]" for message in telegram.messages]
        self.assertEqual(
            headings,
            ["[BUGCROWD SCOPE ADDED]"] * 2
            + ["[BUGCROWD SCOPE REMOVED]"] * 2
            + ["[BUGCROWD SCOPE STATUS CHANGED]"],
        )
        # Same inputs, same order, every time.
        again = self.plan_events()
        self.assertEqual([event["event_type"] for event in again], [
            bridge.EVENT_SCOPE_ADDED, bridge.EVENT_SCOPE_ADDED,
            bridge.EVENT_SCOPE_REMOVED, bridge.EVENT_SCOPE_REMOVED,
            bridge.EVENT_SCOPE_STATUS_CHANGED,
        ])

    def plan_events(self):
        previous = snapshot_for(
            self.source_id(),
            [
                ("url", "https://keep.example.com", "in_scope"),
                ("url", "https://drop-1.example.com", "in_scope"),
                ("url", "https://drop-2.example.com", "in_scope"),
                ("url", "https://flip.example.com", "in_scope"),
            ],
        )
        current = snapshot_for(
            self.source_id(),
            [
                ("url", "https://keep.example.com", "in_scope"),
                ("url", "https://flip.example.com", "out_of_scope"),
                ("url", "https://add-1.example.com", "in_scope"),
                ("url", "https://add-2.example.com", "in_scope"),
            ],
        )
        return bridge.build_events(
            previous, current,
            account_alias=self.ACCOUNT, source_id=self.source_id(),
            from_digest="a" * 64, to_digest="b" * 64,
        )


class StatusChangeTestCase(BridgeFixture):
    def test_an_in_out_flip_is_one_status_change_not_a_removal_and_an_addition(self):
        assets_before = [("url", "https://flip.example.com", "in_scope")]
        assets_after = [("url", "https://flip.example.com", "out_of_scope")]
        self.observe(self.source_id(), assets_before)
        self.sweep()
        self.observe(self.source_id(), assets_after)
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_status_changed"], 1)
        self.assertEqual(summary["scope_added"], 0)
        self.assertEqual(summary["scope_removed"], 0)
        self.assertEqual(len(telegram.messages), 1)
        self.assertIn("Status: in_scope → out_of_scope", telegram.messages[0])

    def test_asset_identity_deliberately_excludes_scope_status(self):
        before = scope_ids(snapshot_for(
            self.source_id(), [("url", "https://x.example.com", "in_scope")]
        ))
        after = scope_ids(snapshot_for(
            self.source_id(), [("url", "https://x.example.com", "out_of_scope")]
        ))
        self.assertEqual(before, after)

    def test_the_status_change_event_carries_both_sides(self):
        self.observe(self.source_id(), [("url", "https://f.example.com", "out_of_scope")])
        self.sweep()
        self.observe(self.source_id(), [("url", "https://f.example.com", "in_scope")])
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_status_changed"], 1)
        self.assertIn("Status: out_of_scope → in_scope", telegram.messages[0])


def scope_ids(snapshot):
    return sorted(bridge.scope_records(snapshot))


class FailedCollectionTestCase(BridgeFixture):
    def test_f_a_failed_collection_is_not_a_removal(self):
        self.observe(
            self.source_id(),
            [
                ("url", "https://a.example.com", "in_scope"),
                ("url", "https://b.example.com", "in_scope"),
            ],
        )
        self.sweep()
        before = bridge.read_baseline(
            self.state_root, self.ACCOUNT, self.source_key_for(self.source_id())
        )
        self.collection_failed()
        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_removed"], 0)
        self.assertEqual(summary["event_count"], 0)
        self.assertEqual(telegram.messages, [])
        after = bridge.read_baseline(
            self.state_root, self.ACCOUNT, self.source_key_for(self.source_id())
        )
        self.assertEqual(after["semantic_sha256"], before["semantic_sha256"])

    def test_g_a_failure_between_successes_never_becomes_the_baseline(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.collection_failed()
        self.sweep()
        self.observe(
            self.source_id(),
            [
                ("url", "https://a.example.com", "in_scope"),
                ("url", "https://c.example.com", "in_scope"),
            ],
        )
        summary, telegram = self.sweep()
        # T1 baseline compared against T3 observation, T2 ignored entirely.
        self.assertEqual(summary["scope_added"], 1)
        self.assertEqual(summary["scope_removed"], 0)
        self.assertIn("https://c.example.com", telegram.messages[0])

    def test_a_source_that_never_succeeded_produces_nothing(self):
        self.collection_failed()
        summary, telegram = self.sweep()
        self.assertEqual(summary["source_count"], 0)
        self.assertEqual(telegram.messages, [])


class DeliveryTestCase(BridgeFixture):
    def change(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(
            self.source_id(),
            [
                ("url", "https://a.example.com", "in_scope"),
                ("url", "https://b.example.com", "in_scope"),
            ],
        )

    def test_h_a_restart_after_a_sent_alert_does_not_duplicate_it(self):
        self.change()
        first, one = self.sweep()
        self.assertEqual(first["sent"], 1)
        # Nothing new observed: the baseline already advanced.
        second, two = self.sweep()
        self.assertEqual(second["event_count"], 0)
        self.assertEqual(two.messages, [])
        self.assertEqual(len(one.messages), 1)

    def test_h_a_replayed_transition_is_suppressed_by_the_ledger(self):
        self.change()
        self.sweep()
        # Force the transition open again as a crash between send and baseline
        # advance would leave it.
        source_key = self.source_key_for(self.source_id())
        baseline = bridge.read_baseline(self.state_root, self.ACCOUNT, source_key)
        receipts = bridge.read_receipts(self.store_root, source_key)
        baseline["semantic_sha256"] = receipts[0]["artifact_ref"]["semantic_sha256"]
        baseline["object_payload_sha256"] = (
            receipts[0]["artifact_ref"]["object_payload_sha256"]
        )
        bridge.write_baseline(self.state_root, baseline)
        summary, telegram = self.sweep()
        self.assertEqual(summary["event_count"], 1)
        self.assertEqual(summary["already_sent"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(telegram.messages, [])

    def test_i_a_telegram_failure_stays_retryable(self):
        self.change()
        failed, broken = self.sweep(telegram=Telegram(raises=OSError("refused")))
        self.assertEqual(failed["failed"], 1)
        self.assertEqual(failed["sent"], 0)
        self.assertIn("delivery_failures", failed)
        source_key = self.source_key_for(self.source_id())
        baseline = bridge.read_baseline(self.state_root, self.ACCOUNT, source_key)
        receipts = bridge.read_receipts(self.store_root, source_key)
        # The baseline did not move past the undelivered event.
        self.assertEqual(
            baseline["semantic_sha256"],
            receipts[0]["artifact_ref"]["semantic_sha256"],
        )
        retry, telegram = self.sweep()
        self.assertEqual(retry["sent"], 1)
        self.assertEqual(len(telegram.messages), 1)
        self.assertEqual(
            bridge.read_baseline(self.state_root, self.ACCOUNT, source_key)[
                "semantic_sha256"
            ],
            receipts[-1]["artifact_ref"]["semantic_sha256"],
        )

    def test_the_ledger_is_written_pending_before_the_request(self):
        self.change()
        self.sweep(telegram=Telegram(raises=OSError("refused")))
        directory = (
            self.state_root / bridge.DELIVERY_DIRECTORY
            / bridge.SOURCE_STREAM / self.ACCOUNT
        )
        records = [json.loads(p.read_text()) for p in directory.glob("*.json")]
        self.assertEqual([r["status"] for r in records], [bridge.STATUS_PENDING])

    def test_delivery_records_are_private_and_exactly_schemad(self):
        self.change()
        self.sweep()
        directory = (
            self.state_root / bridge.DELIVERY_DIRECTORY
            / bridge.SOURCE_STREAM / self.ACCOUNT
        )
        paths = sorted(directory.glob("*.json"))
        self.assertEqual(len(paths), 1)
        self.assertEqual(stat.S_IMODE(paths[0].stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        record = json.loads(paths[0].read_text())
        self.assertEqual(sorted(record), sorted(bridge.DELIVERY_FIELDS))
        self.assertEqual(record["source"], bridge.SOURCE_STREAM)
        self.assertEqual(record["status"], bridge.STATUS_SENT)


class IdentityTestCase(BridgeFixture):
    def test_j_two_accounts_watching_one_slug_never_collide(self):
        other = "bugcrowd-b"
        assets = [("url", "https://a.example.com", "in_scope")]
        self.observe(self.source_id("acme"), assets)
        self.observe(self.source_id("acme", account=other), assets)
        self.sweep()
        self.sweep(account=other)
        first = self.source_key_for(self.source_id("acme"))
        second = self.source_key_for(self.source_id("acme", account=other))
        self.assertNotEqual(first, second)
        self.assertIsNotNone(bridge.read_baseline(self.state_root, self.ACCOUNT, first))
        self.assertIsNotNone(bridge.read_baseline(self.state_root, other, second))
        # State is partitioned by account before it is partitioned by source.
        base = self.state_root / bridge.BASELINE_DIRECTORY / bridge.SOURCE_STREAM
        self.assertEqual(
            sorted(entry.name for entry in base.iterdir()), [self.ACCOUNT, other]
        )

    def test_a_baseline_of_another_account_is_refused(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        source_key = self.source_key_for(self.source_id())
        path = (
            self.state_root / bridge.BASELINE_DIRECTORY / bridge.SOURCE_STREAM
            / self.ACCOUNT / f"{source_key}.json"
        )
        record = json.loads(path.read_text())
        record["account_alias"] = "bugcrowd-b"
        path.write_text(json.dumps(record), encoding="utf-8")
        with self.assertRaises(bridge.AuthAlertError):
            bridge.read_baseline(self.state_root, self.ACCOUNT, source_key)

    def test_event_identity_carries_its_source_provenance(self):
        self.assertIn("source", bridge.EVENT_IDENTITY_FIELDS)
        self.assertIn("account_alias", bridge.EVENT_IDENTITY_FIELDS)
        events = DeltaTestCase.plan_events(self)
        for event in events:
            self.assertEqual(event["source"], "bugcrowd-auth")
        one = bridge.event_id_for(events[0])
        drifted = dict(events[0], source="bugcrowd-public")
        self.assertNotEqual(one, bridge.event_id_for(drifted))

    def test_a_renamed_program_does_not_split_one_event_into_two(self):
        events = DeltaTestCase.plan_events(self)
        renamed = dict(events[0], program_name="Acme Corporation Ltd")
        self.assertEqual(
            bridge.event_id_for(events[0]), bridge.event_id_for(renamed)
        )

    def test_a_malformed_persisted_baseline_is_refused(self):
        directory = bridge._account_directory(
            self.state_root, bridge.BASELINE_DIRECTORY, self.ACCOUNT, create=True
        )
        (directory / "abc.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(bridge.AuthAlertError):
            bridge.read_baseline(self.state_root, self.ACCOUNT, "abc")

    def test_an_observation_that_does_not_match_its_receipt_is_refused(self):
        receipt = self.observe(
            self.source_id(), [("url", "https://a.example.com", "in_scope")]
        )
        semantic = receipt["artifact_ref"]["semantic_sha256"]
        path = (
            self.store_root / "v1" / "objects" / bridge.OBJECT_KIND
            / "sha256" / semantic[:2] / f"{semantic}.json"
        )
        path.write_text('{"records": [], "semantic_sha256": "x"}', encoding="utf-8")
        with self.assertRaises(bridge.AuthAlertError):
            bridge.read_snapshot(self.store_root, receipt["artifact_ref"])


class BoundaryTestCase(BridgeFixture):
    def test_the_bridge_never_speaks_of_program_presence(self):
        text = (ROOT / "provider_auth_alert.py").read_text(encoding="utf-8")
        for forbidden in (
            "PROGRAM_REMOVED", "PROGRAM_ADDED", "PROGRAM_PRIVATE",
            "PROGRAM_INVITE", "INVITE", "PUBLIC_ONLY", "AUTH_ONLY",
            "invite_only", "private_program",
        ):
            self.assertNotIn(forbidden, text)
        for event_type in bridge.EVENT_TYPES:
            self.assertTrue(event_type.startswith("AUTH_SCOPE_"))

    def test_the_closed_event_set_is_scope_only(self):
        self.assertEqual(
            sorted(bridge.EVENT_TYPES),
            ["AUTH_SCOPE_ADDED", "AUTH_SCOPE_REMOVED", "AUTH_SCOPE_STATUS_CHANGED"],
        )

    def test_alerts_use_the_reviewed_assets_channel(self):
        self.assertEqual(bridge.telegram_sender().DESTINATION_VARIABLE, "TG_ASSETS")
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(
            self.source_id(),
            [("url", "https://a.example.com", "in_scope"),
             ("url", "https://b.example.com", "in_scope")],
        )
        _, telegram = self.sweep()
        self.assertEqual(telegram.calls[0]["payload"]["chat_id"], FAKE_ASSETS_CHAT)

    def test_no_send_mode_writes_no_baseline_and_sends_nothing(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(
            self.source_id(),
            [("url", "https://a.example.com", "in_scope"),
             ("url", "https://b.example.com", "in_scope")],
        )
        summary, telegram = self.sweep(send=False)
        self.assertEqual(summary["scope_added"], 1)
        self.assertEqual(summary["sent"], 0)
        self.assertEqual(telegram.messages, [])

    def test_the_comparison_path_loads_no_public_pipeline_module(self):
        """Reading and diffing observations must not need the public chain."""

        before = set(sys.modules)
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(
            self.source_id(),
            [("url", "https://a.example.com", "in_scope"),
             ("url", "https://b.example.com", "in_scope")],
        )
        summary, _ = self.sweep(send=False)
        self.assertEqual(summary["scope_added"], 1)
        loaded = set(sys.modules) - before
        for name in loaded:
            self.assertNotIn("provider_observation", name)
            self.assertNotIn("provider_shadow", name)

    def test_an_all_delivered_transition_loads_no_public_transport(self):
        """Nothing to send must not drag the public transport in."""

        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        before = set(sys.modules)
        summary, telegram = self.sweep()
        self.assertEqual(summary["unchanged_sources"], 1)
        self.assertEqual(telegram.messages, [])
        for name in set(sys.modules) - before:
            self.assertNotIn("provider_observation", name)

    def test_an_invalid_account_alias_is_refused(self):
        with self.assertRaises(bridge.AuthAlertError):
            bridge._account_directory(
                self.state_root, bridge.BASELINE_DIRECTORY, "../escape", create=True
            )

    def test_a_relative_state_root_is_refused(self):
        with self.assertRaises(bridge.AuthAlertError):
            bridge._secure_directory("relative/path")


class SecrecyTestCase(BridgeFixture):
    def test_no_authentication_material_can_reach_state_or_message(self):
        text = (ROOT / "provider_auth_alert.py").read_text(encoding="utf-8")
        for forbidden in ("cookie", "Cookie", "Authorization", "session",
                          "auth_profile", "jar", "auth-root", "auth_root"):
            self.assertNotIn(forbidden, text)

    def test_a_snapshot_carrying_session_text_never_leaks_it(self):
        """Even if provenance were polluted upstream, none of it is carried."""

        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        document = snapshot_for(
            self.source_id(),
            [("url", "https://a.example.com", "in_scope"),
             ("url", "https://b.example.com", "in_scope")],
        )
        for record in document["records"]:
            record["provider_provenance"] = {"leak": FAKE_COOKIE}
        document["programs"][0]["provider_provenance"] = {"leak": FAKE_COOKIE}
        payload = bridge._canonical_bytes(document)
        semantic = document["semantic_sha256"]
        objects = (
            self.store_root / "v1" / "objects" / bridge.OBJECT_KIND
            / "sha256" / semantic[:2]
        )
        objects.mkdir(parents=True, exist_ok=True)
        (objects / f"{semantic}.json").write_bytes(payload)
        source_key = self.source_key_for(self.source_id())
        receipts = self.store_root / "v1" / "sources" / source_key / "receipts"
        receipt = json.loads(
            sorted(receipts.glob("*.json"))[-1].read_text(encoding="utf-8")
        )
        receipt["artifact_ref"]["semantic_sha256"] = semantic
        receipt["artifact_ref"]["object_payload_sha256"] = hashlib.sha256(
            payload
        ).hexdigest()
        receipt["receipt_id"] = "f" * 64
        receipt["observation_binding"]["fetched_at"] = "2026-08-15T23:00:00.000Z"
        (receipts / "ffff.json").write_text(json.dumps(receipt), encoding="utf-8")

        summary, telegram = self.sweep()
        self.assertEqual(summary["scope_added"], 1)
        self.assertEqual(len(telegram.messages), 1)
        self.assertNotIn(FAKE_COOKIE, telegram.messages[0])
        self.assertNotIn("_bugcrowd_session", telegram.messages[0])
        blob = json.dumps(
            [
                json.loads(p.read_text())
                for p in sorted(self.state_root.rglob("*.json"))
            ]
        )
        self.assertNotIn(FAKE_COOKIE, blob)
        self.assertNotIn("provenance", blob)

    def test_the_message_never_names_the_account(self):
        self.observe(self.source_id(), [("url", "https://a.example.com", "in_scope")])
        self.sweep()
        self.observe(
            self.source_id(),
            [("url", "https://a.example.com", "in_scope"),
             ("url", "https://b.example.com", "in_scope")],
        )
        _, telegram = self.sweep()
        self.assertNotIn(self.ACCOUNT, telegram.messages[0])
        self.assertNotIn(FAKE_TOKEN, telegram.messages[0])
        self.assertNotIn(str(self.state_root), telegram.messages[0])
        self.assertIn("Visibility: account-visible", telegram.messages[0])

    def test_the_event_field_set_is_closed(self):
        events = DeltaTestCase.plan_events(self)
        for event in events:
            self.assertEqual(sorted(event), sorted(bridge.EVENT_FIELDS))


if __name__ == "__main__":
    unittest.main()
