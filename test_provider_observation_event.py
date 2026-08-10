#!/usr/bin/env python3

"""Offline tests for accepted-delta notification events (2A-2b.7m)."""

import json
import os
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
TOOLKIT_ROOT = Path(
    os.environ.get(
        "BB_TOOLKIT_ROOT",
        "/home/mich45/bb-toolkit",
    )
)
PI_ROOT = TOOLKIT_ROOT / "program-intelligence"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(PI_ROOT) not in sys.path:
    sys.path.insert(0, str(PI_ROOT))

import provider_observation_delta as delta  # noqa: E402
import provider_observation_event as event  # noqa: E402


def asset(index, *, kind="host"):
    return {
        "asset_type": kind,
        "canonical_value": f"api{index}.example.com",
        "record_id": f"{index:064d}",
    }


def program_row(key, *, added=(), removed=()):
    return {
        "assets_added": list(added),
        "assets_added_count": len(added),
        "assets_added_truncated": False,
        "assets_removed": list(removed),
        "assets_removed_count": len(removed),
        "assets_removed_truncated": False,
        "platform": "bugcrowd",
        "program_name": f"Program {key}",
        "program_slug": key,
        "program_url": f"https://bugcrowd.com/engagements/{key}",
        "provider_program_key": f"bugcrowd:{key}",
    }


def build_delta(*, added=(), removed=(), changed=()):
    return {
        "delta_schema_version": delta.DELTA_SCHEMA_VERSION,
        "from_accepted_root_id": "a" * 64,
        "from_generation": 1,
        "program_added_count": len(added),
        "program_changed_count": len(changed),
        "program_removed_count": len(removed),
        "programs_added": list(added),
        "programs_added_truncated": False,
        "programs_changed": list(changed),
        "programs_changed_truncated": False,
        "programs_removed": list(removed),
        "programs_removed_truncated": False,
        "source_key": "b" * 64,
        "to_accepted_root_id": "c" * 64,
        "to_generation": 2,
    }


class EventSelectionTests(unittest.TestCase):
    def test_a_a_program_added_produces_one_event(self):
        events = event.build_events(build_delta(added=[program_row("alpha")]))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], event.EVENT_PROGRAM_ADDED)
        self.assertEqual(events[0]["provider_program_key"], "bugcrowd:alpha")

    def test_b_a_program_removed_produces_one_event(self):
        events = event.build_events(build_delta(removed=[program_row("beta")]))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], event.EVENT_PROGRAM_REMOVED)

    def test_c_an_asset_added_produces_an_event(self):
        events = event.build_events(
            build_delta(changed=[program_row("gamma", added=[asset(1)])])
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], event.EVENT_SCOPE_CHANGED)
        self.assertEqual(events[0]["assets_added_count"], 1)
        self.assertEqual(events[0]["assets_removed_count"], 0)

    def test_d_an_asset_removed_produces_an_event(self):
        events = event.build_events(
            build_delta(changed=[program_row("gamma", removed=[asset(2)])])
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["assets_removed_count"], 1)

    def test_e_both_directions_produce_one_event(self):
        events = event.build_events(
            build_delta(
                changed=[program_row("gamma", added=[asset(1)], removed=[asset(2)])]
            )
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["assets_added_count"], 1)
        self.assertEqual(events[0]["assets_removed_count"], 1)

    def test_f_a_metadata_only_change_produces_no_event(self):
        """The exact shape of the first real production delta."""

        document = build_delta(changed=[program_row("intigriti-noise")])
        self.assertEqual(document["program_changed_count"], 1)
        self.assertEqual(event.build_events(document), [])

    def test_g_an_empty_delta_produces_no_events(self):
        self.assertEqual(event.build_events(build_delta()), [])

    def test_a_metadata_only_change_is_dropped_beside_a_real_one(self):
        events = event.build_events(
            build_delta(
                changed=[
                    program_row("quiet"),
                    program_row("loud", added=[asset(1)]),
                ]
            )
        )
        self.assertEqual(
            [row["provider_program_key"] for row in events], ["bugcrowd:loud"]
        )

    def test_h_events_are_deterministically_ordered(self):
        document = build_delta(
            added=[program_row("z"), program_row("a")],
            removed=[program_row("m")],
            changed=[program_row("k", added=[asset(1)])],
        )
        first = event.build_events(document)
        self.assertEqual(
            [(row["event_type"], row["provider_program_key"]) for row in first],
            [
                ("PROGRAM_ADDED", "bugcrowd:a"),
                ("PROGRAM_ADDED", "bugcrowd:z"),
                ("PROGRAM_CHANGED", "bugcrowd:k"),
                ("PROGRAM_REMOVED", "bugcrowd:m"),
            ],
        )
        self.assertEqual(
            json.dumps(first, sort_keys=True),
            json.dumps(event.build_events(document), sort_keys=True),
        )

    def test_k_a_held_program_never_reaches_an_event(self):
        """Acceptance already carried it forward, so no delta, so no event."""

        self.assertEqual(event.build_events(build_delta()), [])

    def test_an_unsupported_delta_schema_is_refused(self):
        document = build_delta()
        document["delta_schema_version"] = 2
        with self.assertRaises(event.ObservationEventError):
            event.build_events(document)

    def test_missing_display_values_are_never_invented(self):
        row = program_row("bare", added=[asset(1)])
        for field in ("platform", "program_name", "program_slug", "program_url"):
            row[field] = None
        events = event.build_events(build_delta(changed=[row]))
        for field in ("platform", "program_name", "program_slug", "program_url"):
            self.assertIsNone(events[0][field])


class FormatterTests(unittest.TestCase):
    def message(self, row, kind=None):
        document = build_delta(
            changed=[row] if kind is None else [], added=[row] if kind else []
        )
        events = event.build_events(document)
        self.assertEqual(len(events), 1)
        return event.format_telegram_message(events[0])

    def test_a_scope_change_reads_well_on_a_phone(self):
        text = self.message(
            program_row("acme", added=[asset(1), asset(2)], removed=[asset(3)])
        )
        self.assertIn("[SCOPE CHANGED] bugcrowd — Program acme", text)
        self.assertIn("Assets: +2 / -1", text)
        self.assertIn("Added:", text)
        self.assertIn("+ api1.example.com", text)
        self.assertIn("Removed:", text)
        self.assertIn("- api3.example.com", text)
        self.assertIn("https://bugcrowd.com/engagements/acme", text)

    def test_i_the_asset_list_is_bounded_and_counts_stay_exact(self):
        many = [asset(index) for index in range(40)]
        row = program_row("huge", added=many)
        text = self.message(row)
        self.assertIn("Assets: +40 / -0", text)
        shown = text.count("+ api")
        self.assertEqual(shown, event.MAX_ASSETS_SHOWN)
        self.assertIn("… and %d more" % (40 - event.MAX_ASSETS_SHOWN), text)
        self.assertLessEqual(len(text), event.MAX_MESSAGE_CHARS)

    def test_a_message_never_exceeds_its_bound(self):
        many = [
            {
                "asset_type": "host",
                "canonical_value": "x" * 400,
                "record_id": f"{index:064d}",
            }
            for index in range(200)
        ]
        text = self.message(program_row("wide", added=many))
        self.assertLessEqual(len(text), event.MAX_MESSAGE_CHARS)
        self.assertIn("Assets: +200 / -0", text)

    def test_j_no_secret_or_raw_provider_payload_reaches_the_message(self):
        row = program_row("acme", added=[asset(1)])
        text = self.message(row)
        for forbidden in (
            "TELEGRAM",
            "token",
            "Bearer",
            "provider_provenance",
            "source_observations",
            "raw_value",
            "api.telegram.org",
        ):
            self.assertNotIn(forbidden, text)

    def test_a_program_added_message_states_the_program(self):
        text = self.message(program_row("newbie"), kind="added")
        self.assertIn("[PROGRAM ADDED]", text)
        self.assertIn("Assets: +0 / -0", text)

    def test_a_bare_program_still_renders(self):
        row = program_row("bare", added=[asset(1)])
        for field in ("platform", "program_name", "program_slug", "program_url"):
            row[field] = None
        text = self.message(row)
        self.assertIn("bugcrowd:bare", text)
        self.assertNotIn("None", text)

    def test_an_unsupported_event_is_refused(self):
        with self.assertRaises(event.ObservationEventError):
            event.format_telegram_message({"event_type": "SOMETHING_ELSE"})


if __name__ == "__main__":
    unittest.main()
