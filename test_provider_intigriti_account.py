#!/usr/bin/env python3

"""Offline tests for the Intigriti account shadow (Researcher API, slice 2).

Zero network: every response is a fixture and the transport is injected.  Every
token here is synthetic; the real PAT is never read, referenced or reachable
from this file.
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

import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_account_state as state  # noqa: E402


UUID_A = "0083a5bf-e54f-4f79-a972-12a795272c8b"
UUID_B = "11111111-2222-3333-4444-555555555555"
UUID_C = "22222222-3333-4444-5555-666666666666"
VERSION_A = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
VERSION_B = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
ASSET_A = "12121212-3434-5656-7878-909090909090"
ASSET_B = "13131313-3434-5656-7878-909090909090"

# Synthetic. Shaped like a PAT so the "never serialized" assertions are real.
FAKE_TOKEN = "sYnTh3t1c-t0k3n-f0r-t3sts-0nly-not-a-real-secret-000"
ALIAS = "shadow-a"


def enumeration(value, identity=1):
    return {"id": identity, "value": value}


def program_record(program_id=UUID_A, confidentiality="Public", status="Open",
                   following=False, name="Acme Program", handle="acme"):
    return {
        "confidentialityLevel": enumeration(confidentiality),
        "following": following,
        "handle": handle,
        "id": program_id,
        "industry": "Software",
        "maxBounty": {"currency": "EUR", "value": 5000},
        "minBounty": {"currency": "EUR", "value": 50},
        "name": name,
        "status": enumeration(status),
        "type": enumeration("Bug Bounty"),
        "webLinks": {},
    }


def catalog_page(records, max_count=None):
    return {
        "maxCount": len(records) if max_count is None else max_count,
        "records": records,
    }


def activity_record(program_id=UUID_A, created_at=1781000000, type_id=1,
                    type_value="ScopeChange", activity=None, following=False):
    return {
        "activity": {"detail": "scope updated"} if activity is None else activity,
        "createdAt": created_at,
        "following": following,
        "programId": program_id,
        "type": enumeration(type_value, type_id),
    }


def activity_page(records, max_count=None):
    return {
        "maxCount": len(records) if max_count is None else max_count,
        "records": records,
    }


def asset(asset_id=ASSET_A, endpoint="https://acme.example", type_value="Url",
          tier="Tier 1", description="main site", skills=None):
    return {
        "description": description,
        "endpoint": endpoint,
        "id": asset_id,
        "requiredSkills": skills if skills is not None else [{"id": "1",
                                                              "name": "Web"}],
        "tier": enumeration(tier),
        "type": enumeration(type_value),
    }


def scope_document(program_id=UUID_A, version_id=VERSION_A, assets=None,
                   created_at=1781000000, confidentiality="Registered"):
    return {
        "confidentialityLevel": enumeration(confidentiality),
        "domains": {
            "content": [asset()] if assets is None else assets,
            "createdAt": created_at,
            "id": version_id,
        },
        "following": False,
        "handle": "acme",
        "id": program_id,
        "industry": "Software",
        "name": "Acme Program",
        "rulesOfEngagement": None,
        "status": enumeration("Open"),
        "type": enumeration("Bug Bounty"),
        "webLinks": {},
    }


class Transport:
    """An injected transport that records what it was asked to do."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = []

    def __call__(self, url, *, header, maximum=api.MAX_RESPONSE_BYTES,
                 timeout=None):
        self.calls.append(url)
        self.headers.append(header)
        if not self.responses:
            raise AssertionError("transport called more times than scripted")
        status, body = self.responses.pop(0)
        if isinstance(body, (bytes, bytearray)):
            return status, bytes(body)
        return status, json.dumps(body).encode("utf-8")


def ok(body):
    return (200, body)


class CatalogTests(unittest.TestCase):
    def test_bearer_success_builds_a_deterministic_artifact(self):
        transport = Transport([ok(catalog_page([program_record()]))])
        artifact = api.fetch_catalog(
            account_alias=ALIAS, token=FAKE_TOKEN, transport=transport
        )
        self.assertEqual(artifact["total_program_count"], 1)
        self.assertEqual(artifact["source_id"], f"intigriti:account:{ALIAS}")
        self.assertEqual(artifact["source_context"], api.CONTEXT_ACCOUNT)
        self.assertEqual(transport.headers[0], f"Bearer {FAKE_TOKEN}")
        self.assertTrue(transport.calls[0].startswith(api.API_BASE))

    def test_the_digest_is_stable_across_record_order(self):
        first = api.build_catalog(
            [catalog_page([program_record(UUID_A), program_record(UUID_B)])],
            account_alias=ALIAS,
        )
        second = api.build_catalog(
            [catalog_page([program_record(UUID_B), program_record(UUID_A)])],
            account_alias=ALIAS,
        )
        self.assertEqual(first["semantic_sha256"], second["semantic_sha256"])

    def test_the_digest_moves_when_a_provider_field_moves(self):
        base = api.build_catalog([catalog_page([program_record()])],
                                 account_alias=ALIAS)
        moved = api.build_catalog(
            [catalog_page([program_record(confidentiality="Registered")])],
            account_alias=ALIAS,
        )
        self.assertNotEqual(base["semantic_sha256"], moved["semantic_sha256"])

    def test_the_alias_is_not_part_of_the_program_key(self):
        key = api.canonical_program_key(UUID_A)
        self.assertEqual(key, f"intigriti:{UUID_A}")
        self.assertNotIn(ALIAS, key)

    def test_the_alias_is_part_of_the_source_identity(self):
        self.assertIn(ALIAS, api.source_id(ALIAS))

    def test_401_is_a_source_failure_not_an_empty_catalog(self):
        transport = Transport([(401, {"message": "unauthorized"})])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=transport)
        self.assertEqual(caught.exception.reason, api.FAIL_UNAUTHORIZED)

    def test_403_is_recorded_as_ambiguous_not_as_forbidden(self):
        """The provider documents 403 for rate limiting too."""

        transport = Transport([(403, {"message": "forbidden"})])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=transport)
        self.assertEqual(caught.exception.reason,
                         api.FAIL_FORBIDDEN_OR_RATE_LIMITED)
        self.assertIn("RATE_LIMITED", caught.exception.reason)

    def test_malformed_json_is_a_failure(self):
        transport = Transport([(200, b"{not json")])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=transport)
        self.assertEqual(caught.exception.reason, api.FAIL_MALFORMED_JSON)

    def test_schema_drift_is_a_failure(self):
        record = program_record()
        del record["following"]
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.build_catalog([catalog_page([record])], account_alias=ALIAS)
        self.assertEqual(caught.exception.reason, api.FAIL_SCHEMA_DRIFT)

    def test_a_missing_identity_is_a_failure(self):
        record = program_record()
        record["id"] = "not-a-uuid"
        with self.assertRaises(api.IntigritiAccountError):
            api.build_catalog([catalog_page([record])], account_alias=ALIAS)

    def test_pagination_reads_every_page(self):
        transport = Transport([
            ok(catalog_page([program_record(UUID_A)], max_count=3)),
            ok(catalog_page([program_record(UUID_B)], max_count=3)),
            ok(catalog_page([program_record(UUID_C)], max_count=3)),
        ])
        artifact = api.fetch_catalog(
            account_alias=ALIAS, token=FAKE_TOKEN, transport=transport, limit=1
        )
        self.assertEqual(artifact["total_program_count"], 3)
        self.assertEqual(len(transport.calls), 3)
        self.assertIn("offset=2", transport.calls[2])

    def test_a_short_catalog_is_a_pagination_failure_not_a_small_account(self):
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.build_catalog([catalog_page([program_record()], max_count=9)],
                              account_alias=ALIAS)
        self.assertEqual(caught.exception.reason, api.FAIL_PAGINATION)

    def test_a_count_that_moves_between_pages_fails(self):
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.build_catalog(
                [
                    catalog_page([program_record(UUID_A)], max_count=2),
                    catalog_page([program_record(UUID_B)], max_count=3),
                ],
                account_alias=ALIAS,
            )
        self.assertEqual(caught.exception.reason, api.FAIL_PAGINATION)

    def test_a_repeated_program_identity_fails(self):
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.build_catalog(
                [catalog_page([program_record(UUID_A), program_record(UUID_A)])],
                account_alias=ALIAS,
            )
        self.assertEqual(caught.exception.reason, api.FAIL_PAGINATION)

    def test_an_empty_catalog_is_never_a_success(self):
        with self.assertRaises(api.IntigritiAccountError):
            api.build_catalog([catalog_page([])], account_alias=ALIAS)

    def test_an_endless_page_loop_is_refused(self):
        transport = Transport([ok(catalog_page([], max_count=5))])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=transport, limit=1)
        self.assertEqual(caught.exception.reason, api.FAIL_PAGINATION)

    def test_an_unknown_confidentiality_value_is_preserved_not_rejected(self):
        artifact = api.build_catalog(
            [catalog_page([program_record(confidentiality="SomethingNew")])],
            account_alias=ALIAS,
        )
        self.assertEqual(artifact["programs"][0]["confidentiality_level"],
                         "SomethingNew")


class ActivityTests(unittest.TestCase):
    def test_a_window_builds_and_reports_its_payload_fields(self):
        artifact = api.build_activities(
            [activity_page([activity_record()])],
            account_alias=ALIAS, created_since=1780000000,
        )
        self.assertEqual(artifact["total_activity_count"], 1)
        self.assertEqual(artifact["activity_payload_fields"], ["detail"])
        self.assertEqual(artifact["window_created_since"], 1780000000)

    def test_an_empty_window_is_a_valid_answer(self):
        """Unlike a catalog: 'nothing happened since' is a real state."""

        artifact = api.build_activities(
            [activity_page([])], account_alias=ALIAS, created_since=1780000000
        )
        self.assertEqual(artifact["total_activity_count"], 0)
        self.assertEqual(artifact["identity_collision_count"], 0)

    def test_identity_excludes_following_because_it_describes_the_reader(self):
        left = api.build_activity_record(
            activity_record(following=False), label="a"
        )
        right = api.build_activity_record(
            activity_record(following=True), label="b"
        )
        self.assertEqual(left["activity_identity"], right["activity_identity"])

    def test_identity_is_not_the_timestamp_alone(self):
        left = api.build_activity_record(
            activity_record(activity={"detail": "one"}), label="a"
        )
        right = api.build_activity_record(
            activity_record(activity={"detail": "two"}), label="b"
        )
        self.assertEqual(left["created_at"], right["created_at"])
        self.assertNotEqual(left["activity_identity"], right["activity_identity"])

    def test_same_timestamp_different_program_is_a_different_activity(self):
        left = api.build_activity_record(activity_record(UUID_A), label="a")
        right = api.build_activity_record(activity_record(UUID_B), label="b")
        self.assertNotEqual(left["activity_identity"], right["activity_identity"])

    def test_identical_records_collide_and_the_collision_is_counted(self):
        artifact = api.build_activities(
            [activity_page([activity_record(), activity_record()])],
            account_alias=ALIAS, created_since=None,
        )
        self.assertEqual(artifact["total_activity_count"], 2)
        self.assertEqual(artifact["identity_collision_count"], 1)

    def test_activity_pagination_reads_every_page(self):
        transport = Transport([
            ok(activity_page([activity_record(created_at=1)], max_count=2)),
            ok(activity_page([activity_record(created_at=2)], max_count=2)),
        ])
        artifact = api.fetch_activities(
            account_alias=ALIAS, token=FAKE_TOKEN, transport=transport,
            created_since=0, limit=1,
        )
        self.assertEqual(artifact["total_activity_count"], 2)
        self.assertIn("createdSince=0", transport.calls[0])

    def test_an_unfamiliar_activity_type_is_still_accepted(self):
        """Refusing an unknown activity would turn a working feed into a failure."""

        artifact = api.build_activities(
            [activity_page([activity_record(
                type_id=99, type_value="Something New",
                activity={"unheardOfField": "x"})])],
            account_alias=ALIAS, created_since=None,
        )
        self.assertEqual(artifact["total_activity_count"], 1)
        self.assertEqual(artifact["records"][0]["type_value"], "Something New")
        self.assertEqual(artifact["activity_payload_fields"], ["unheardOfField"])

    def test_the_observed_payload_fields_are_recorded_not_enforced(self):
        for field in api.OBSERVED_ACTIVITY_PAYLOAD_FIELDS:
            self.assertIsInstance(field, str)
        self.assertIn("toVersionId", api.OBSERVED_ACTIVITY_PAYLOAD_FIELDS)
        self.assertEqual(
            api.OBSERVED_ACTIVITY_TYPES[api.ACTIVITY_TYPE_DOMAINS_VERSION],
            "New domains version added",
        )

    def test_a_scope_version_transition_survives_into_the_record(self):
        record = api.build_activity_record(
            activity_record(activity={"fromVersionId": VERSION_A,
                                      "toVersionId": VERSION_B}),
            label="a",
        )
        self.assertEqual(record["activity_payload"]["toVersionId"], VERSION_B)

    def test_created_since_is_omitted_when_unset(self):
        url = api.activities_url(created_since=None, limit=10, offset=0)
        self.assertNotIn("createdSince", url)

    def test_a_non_epoch_boundary_is_refused(self):
        with self.assertRaises(api.IntigritiAccountError):
            api.activities_url(created_since="yesterday", limit=10, offset=0)


class CursorTests(unittest.TestCase):
    def setUp(self):
        self.cursor = state.initial_cursor(ALIAS, bootstrap_created_since=1000)

    def window(self, records, created_since=None):
        return api.build_activities(
            [activity_page(records)], account_alias=ALIAS,
            created_since=created_since,
        )

    def test_bootstrap_admits_that_earlier_history_was_never_observed(self):
        self.assertTrue(self.cursor["history_before_bootstrap_unobserved"])
        self.assertEqual(state.query_created_since(self.cursor), 1000)

    def test_the_query_boundary_sits_behind_the_cursor(self):
        moved = state.advance_cursor(
            self.cursor, self.window([activity_record(created_at=10000)]),
            accepted=True,
        )
        self.assertEqual(moved["created_since"], 10000)
        self.assertEqual(
            state.query_created_since(moved), 10000 - state.DEFAULT_OVERLAP_SECONDS
        )

    def test_an_overlapping_window_yields_only_the_new_activity(self):
        first = self.window([activity_record(created_at=10000)])
        moved = state.advance_cursor(self.cursor, first, accepted=True)
        second = self.window([
            activity_record(created_at=10000),
            activity_record(created_at=10500, activity={"detail": "later"}),
        ])
        novel = state.novel_activities(moved, second)
        self.assertEqual(len(novel), 1)
        self.assertEqual(novel[0]["created_at"], 10500)

    def test_a_repeated_identity_is_a_multiset_difference_not_a_set_one(self):
        """Two identical activities, one already accepted, leaves one new."""

        first = self.window([activity_record(created_at=10000)])
        moved = state.advance_cursor(self.cursor, first, accepted=True)
        second = self.window([
            activity_record(created_at=10000),
            activity_record(created_at=10000),
        ])
        self.assertEqual(len(state.novel_activities(moved, second)), 1)

    def test_nothing_new_yields_nothing(self):
        first = self.window([activity_record(created_at=10000)])
        moved = state.advance_cursor(self.cursor, first, accepted=True)
        self.assertEqual(state.novel_activities(moved, first), [])

    def test_a_rejected_artifact_does_not_move_the_cursor(self):
        window = self.window([activity_record(created_at=10000)])
        unmoved = state.advance_cursor(self.cursor, window, accepted=False)
        self.assertEqual(unmoved["created_since"], None)
        self.assertEqual(unmoved["accepted_activity_count"], 0)
        self.assertEqual(state.query_created_since(unmoved), 1000)

    def test_a_failed_fetch_leaves_the_next_window_identical(self):
        moved = state.advance_cursor(
            self.cursor, self.window([activity_record(created_at=10000)]),
            accepted=True,
        )
        before = state.query_created_since(moved)
        after = state.query_created_since(
            state.advance_cursor(moved, self.window([]), accepted=False)
        )
        self.assertEqual(before, after)

    def test_an_empty_accepted_window_does_not_step_over_unobserved_time(self):
        moved = state.advance_cursor(self.cursor, self.window([]), accepted=True)
        self.assertEqual(moved["created_since"], None)
        self.assertEqual(state.query_created_since(moved), 1000)

    def test_the_cursor_never_moves_backwards(self):
        moved = state.advance_cursor(
            self.cursor, self.window([activity_record(created_at=10000)]),
            accepted=True,
        )
        older = state.advance_cursor(
            moved, self.window([activity_record(created_at=500,
                                                activity={"detail": "old"})]),
            accepted=True,
        )
        self.assertEqual(older["created_since"], 10000)

    def test_accepted_count_grows_only_by_the_novel_records(self):
        first = self.window([activity_record(created_at=10000)])
        moved = state.advance_cursor(self.cursor, first, accepted=True)
        self.assertEqual(moved["accepted_activity_count"], 1)
        again = state.advance_cursor(moved, first, accepted=True)
        self.assertEqual(again["accepted_activity_count"], 1)

    def test_a_crash_between_reading_and_persisting_costs_a_repeat_not_a_gap(self):
        """The cursor is the pre-crash one; the window is re-read in full."""

        window = self.window([
            activity_record(created_at=10000),
            activity_record(created_at=10001, activity={"detail": "b"}),
        ])
        state.advance_cursor(self.cursor, window, accepted=True)  # lost to crash
        recovered = state.novel_activities(self.cursor, window)
        self.assertEqual(len(recovered), 2)

    def test_retained_entries_outside_the_overlap_are_dropped(self):
        cursor = state.initial_cursor(ALIAS, bootstrap_created_since=0,
                                      overlap_seconds=10)
        moved = state.advance_cursor(
            cursor, self.window([activity_record(created_at=100)]), accepted=True
        )
        later = state.advance_cursor(
            moved,
            self.window([activity_record(created_at=1000,
                                         activity={"detail": "far later"})]),
            accepted=True,
        )
        self.assertEqual(len(later["retained"]), 1)
        self.assertEqual(later["retained"][0]["created_at"], 1000)

    def test_a_corrupt_cursor_is_refused(self):
        broken = dict(self.cursor)
        del broken["retained"]
        with self.assertRaises(state.IntigritiAccountStateError):
            state.query_created_since(broken)


class ScopeTests(unittest.TestCase):
    def test_a_valid_detail_carries_the_provider_version(self):
        artifact = api.build_scope(scope_document(), program_id=UUID_A,
                                   account_alias=ALIAS)
        self.assertEqual(artifact["scope_version_id"], VERSION_A)
        self.assertEqual(artifact["scope_version_created_at"], 1781000000)
        self.assertEqual(len(artifact["assets"]), 1)

    def test_a_body_describing_another_program_is_refused(self):
        with self.assertRaises(api.IntigritiAccountError):
            api.build_scope(scope_document(program_id=UUID_B),
                            program_id=UUID_A, account_alias=ALIAS)

    def test_an_empty_scope_is_valid_but_an_unreadable_one_is_not(self):
        empty = api.build_scope(scope_document(assets=[]), program_id=UUID_A,
                                account_alias=ALIAS)
        self.assertEqual(empty["assets"], [])
        broken = scope_document()
        broken["domains"] = None
        with self.assertRaises(api.IntigritiAccountError):
            api.build_scope(broken, program_id=UUID_A, account_alias=ALIAS)

    def test_a_malformed_target_is_dropped_and_counted_not_repaired(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(), asset(asset_id=ASSET_B, endpoint="")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(len(artifact["assets"]), 1)
        self.assertEqual(artifact["rejected_asset_counts"],
                         {api.REJECT_MISSING_FIELD: 1})

    def test_a_control_character_target_is_dropped(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(endpoint="https://a\x00b.example")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(artifact["assets"], [])
        self.assertEqual(artifact["rejected_asset_counts"],
                         {api.REJECT_CONTROL_CHARACTERS: 1})

    def test_a_malformed_asset_identity_is_dropped(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(asset_id="nope")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(artifact["rejected_asset_counts"],
                         {api.REJECT_IDENTITY_MALFORMED: 1})

    def test_too_many_rejections_fail_the_program_rather_than_shrink_it(self):
        broken = [asset(asset_id="nope") for _ in range(api.MAX_REJECTED_ASSETS + 1)]
        with self.assertRaises(api.IntigritiAccountError):
            api.build_scope(scope_document(assets=broken), program_id=UUID_A,
                            account_alias=ALIAS)

    def test_one_asset_id_described_two_ways_fails_the_program(self):
        with self.assertRaises(api.IntigritiAccountError):
            api.build_scope(
                scope_document(assets=[
                    asset(endpoint="https://a.example"),
                    asset(endpoint="https://b.example"),
                ]),
                program_id=UUID_A, account_alias=ALIAS,
            )

    def test_an_identical_repeated_asset_is_collapsed_not_failed(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(), asset()]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(len(artifact["assets"]), 1)

    def test_one_target_both_in_and_out_of_scope_fails_the_program(self):
        with self.assertRaises(api.IntigritiAccountError):
            api.build_scope(
                scope_document(assets=[
                    asset(tier="Tier 1"),
                    asset(asset_id=ASSET_B, tier=api.OUT_OF_SCOPE_TIER),
                ]),
                program_id=UUID_A, account_alias=ALIAS,
            )

    def test_an_unknown_tier_is_preserved_and_left_undetermined(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(tier="Tier 9")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        row = artifact["assets"][0]
        self.assertEqual(row["provider_tier"], "Tier 9")
        self.assertEqual(row["scope_status_provisional"], api.SCOPE_UNDETERMINED)

    def test_an_unknown_asset_type_is_preserved(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(type_value="Quantum")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(artifact["assets"][0]["provider_asset_type"], "Quantum")

    def test_a_verbose_description_keeps_the_target_and_counts_the_loss(self):
        """Losing a real in-scope target over its prose is the worse error."""

        artifact = api.build_scope(
            scope_document(assets=[
                asset(description="x" * (api.MAX_DESCRIPTION_CHARS + 1))
            ]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(len(artifact["assets"]), 1)
        self.assertIsNone(artifact["assets"][0]["description"])
        self.assertEqual(artifact["dropped_field_counts"],
                         {api.DROP_DESCRIPTION_TOO_LONG: 1})
        self.assertEqual(artifact["rejected_asset_counts"], {})

    def test_a_long_description_does_not_fail_the_program(self):
        long_text = "y" * (api.MAX_TEXT_CHARS + 500)
        artifact = api.build_scope(
            scope_document(assets=[asset(description=long_text)]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(artifact["assets"][0]["description"], long_text)

    def test_an_unreadable_description_is_dropped_not_repaired(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(description="a\x00b")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(len(artifact["assets"]), 1)
        self.assertIsNone(artifact["assets"][0]["description"])
        self.assertEqual(artifact["dropped_field_counts"],
                         {api.DROP_DESCRIPTION_UNREADABLE: 1})

    def test_both_first_party_spellings_of_out_of_scope_map_alike(self):
        """The API says 'Out Of Scope'; the anonymous client says otherwise."""

        for spelling in ("Out Of Scope", "Out of scope", "out of scope",
                         " Out Of Scope "):
            self.assertEqual(api.provisional_scope_status(spelling),
                             api.SCOPE_OUT)

    def test_an_out_of_scope_asset_is_never_counted_as_in_scope(self):
        artifact = api.build_scope(
            scope_document(assets=[asset(tier="Out Of Scope")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(artifact["assets"][0]["scope_status_provisional"],
                         api.SCOPE_OUT)
        self.assertEqual(artifact["assets"][0]["provider_tier"], "Out Of Scope")

    def test_the_out_of_scope_mapping_is_declared_provisional(self):
        artifact = api.build_scope(scope_document(), program_id=UUID_A,
                                   account_alias=ALIAS)
        self.assertTrue(artifact["scope_status_mapping_provisional"])
        self.assertEqual(api.provisional_scope_status(api.OUT_OF_SCOPE_TIER),
                         api.SCOPE_OUT)

    def test_the_digest_moves_with_content_tier_and_version(self):
        base = api.build_scope(scope_document(), program_id=UUID_A,
                               account_alias=ALIAS)
        content = api.build_scope(
            scope_document(assets=[asset(endpoint="https://other.example")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        tier = api.build_scope(
            scope_document(assets=[asset(tier="Tier 3")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        version = api.build_scope(scope_document(version_id=VERSION_B),
                                  program_id=UUID_A, account_alias=ALIAS)
        digests = {
            base["semantic_sha256"], content["semantic_sha256"],
            tier["semantic_sha256"], version["semantic_sha256"],
        }
        self.assertEqual(len(digests), 4)

    def test_the_digest_is_stable_across_asset_order(self):
        first = api.build_scope(
            scope_document(assets=[asset(), asset(asset_id=ASSET_B,
                                                  endpoint="https://b.example")]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        second = api.build_scope(
            scope_document(assets=[asset(asset_id=ASSET_B,
                                         endpoint="https://b.example"), asset()]),
            program_id=UUID_A, account_alias=ALIAS,
        )
        self.assertEqual(first["semantic_sha256"], second["semantic_sha256"])

    def test_a_scope_fetch_failure_is_never_an_empty_scope(self):
        transport = Transport([(500, {"message": "boom"})])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_scope(UUID_A, account_alias=ALIAS, token=FAKE_TOKEN,
                            transport=transport)
        self.assertEqual(caught.exception.reason, api.FAIL_HTTP_STATUS)


class SecurityTests(unittest.TestCase):
    def artifacts(self):
        catalog = api.build_catalog([catalog_page([program_record()])],
                                    account_alias=ALIAS)
        activities = api.build_activities([activity_page([activity_record()])],
                                          account_alias=ALIAS, created_since=1)
        scope = api.build_scope(scope_document(), program_id=UUID_A,
                                account_alias=ALIAS)
        cursor = state.advance_cursor(
            state.initial_cursor(ALIAS), activities, accepted=True
        )
        return (catalog, activities, scope, cursor)

    def test_the_token_is_never_serialized_into_any_artifact(self):
        for artifact in self.artifacts():
            text = json.dumps(artifact, sort_keys=True)
            self.assertNotIn(FAKE_TOKEN, text)
            self.assertNotIn("Bearer", text)
            self.assertNotIn("Authorization", text)

    def test_the_token_is_never_in_a_failure_message(self):
        transport = Transport([(401, {"message": "unauthorized"})])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=transport)
        self.assertNotIn(FAKE_TOKEN, str(caught.exception))

    def test_a_transport_exception_carries_only_a_class_name(self):
        def explode(url, *, header, maximum=None, timeout=None):
            raise OSError(f"failed to reach {url} with {header}")

        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=explode)
        message = str(caught.exception)
        self.assertNotIn(FAKE_TOKEN, message)
        self.assertNotIn("http", message)
        self.assertEqual(caught.exception.reason, api.FAIL_TRANSPORT)

    def test_only_the_one_first_party_host_is_allowed(self):
        self.assertEqual(api.ALLOWED_HOSTS, frozenset({api.API_HOST}))
        for url in ("https://evil.example/v1/programs",
                    "https://api.intigriti.com.evil.example/v1/programs"):
            with self.assertRaises(api.IntigritiAccountError):
                api._assert_allowed(url)

    def test_plain_http_is_refused(self):
        with self.assertRaises(api.IntigritiAccountError):
            api._assert_allowed("http://api.intigriti.com/v1/programs")

    def test_every_built_url_is_on_the_allowlist(self):
        for url in (
            api.catalog_url(limit=10, offset=0),
            api.activities_url(created_since=1, limit=10, offset=0),
            api.scope_url(UUID_A),
        ):
            self.assertEqual(api._assert_allowed(url), url)

    def test_a_program_identity_from_a_response_cannot_become_a_url(self):
        for hostile in ("../../payouts", "a/b", "https://evil.example",
                        "%2e%2e%2f"):
            with self.assertRaises(api.IntigritiAccountError):
                api.scope_url(hostile)

    def test_redirects_are_refused_rather_than_followed(self):
        handler = api._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, ""))

    def test_a_response_beyond_its_bound_is_refused(self):
        payload = b"x" * (api.MAX_RESPONSE_BYTES + 1)
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api._read_json(200, payload)
        self.assertEqual(caught.exception.reason, api.FAIL_TOO_LARGE)

    def test_the_request_budget_is_a_hard_ceiling(self):
        budget = api.RequestBudget(limit=2)
        transport = Transport([
            ok(catalog_page([program_record(UUID_A)], max_count=3)),
            ok(catalog_page([program_record(UUID_B)], max_count=3)),
            ok(catalog_page([program_record(UUID_C)], max_count=3)),
        ])
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.fetch_catalog(account_alias=ALIAS, token=FAKE_TOKEN,
                              transport=transport, budget=budget, limit=1)
        self.assertEqual(caught.exception.reason, api.FAIL_BUDGET)
        self.assertEqual(budget.spent, 2)

    def test_the_budget_is_a_small_fraction_of_the_documented_allowance(self):
        """600 GET / 5 min is the account's, not ours to spend."""

        self.assertLessEqual(api.DEFAULT_REQUEST_BUDGET, 60)

    def test_the_token_file_is_validated_before_use(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pat")
            with open(path, "w", encoding="ascii") as handle:
                handle.write(FAKE_TOKEN + "\n")
            self.assertEqual(api.load_token(path), FAKE_TOKEN)

            with open(path, "w", encoding="ascii") as handle:
                handle.write("short")
            with self.assertRaises(api.IntigritiAccountError) as caught:
                api.load_token(path)
            self.assertEqual(caught.exception.reason, api.FAIL_SECRET)

            with open(path, "wb") as handle:
                handle.write("tökeń-with-non-ascii-characters-here".encode("utf-8"))
            with self.assertRaises(api.IntigritiAccountError):
                api.load_token(path)

    def test_a_missing_token_file_is_a_closed_failure(self):
        with self.assertRaises(api.IntigritiAccountError) as caught:
            api.load_token("/nonexistent/bb-monitor/pat")
        self.assertEqual(caught.exception.reason, api.FAIL_SECRET)

    def test_the_module_never_reads_the_token_from_the_environment(self):
        text = Path(api.__file__).read_text(encoding="utf-8")
        self.assertNotIn("os.environ", text)
        self.assertNotIn("getenv(", text)
        self.assertNotIn("sys.argv", text)


class RefreshTests(unittest.TestCase):
    def catalog(self, records):
        return api.build_catalog([catalog_page(records)], account_alias=ALIAS)

    def test_an_appeared_program_outranks_the_rotation(self):
        before = self.catalog([program_record(UUID_A)])
        after = self.catalog([program_record(UUID_A), program_record(UUID_B)])
        plan = state.select_refresh_batch(
            catalog=after, previous_catalog=before, batch_size=1
        )
        self.assertEqual(plan["appeared"], [UUID_B])
        self.assertEqual(plan["reasons"][UUID_B], state.REASON_APPEARED)
        self.assertEqual(plan["selected"], [UUID_B])

    def test_a_changed_catalog_row_is_a_refresh_reason(self):
        before = self.catalog([program_record(UUID_A, confidentiality="Public")])
        after = self.catalog([program_record(UUID_A,
                                             confidentiality="Registered")])
        plan = state.select_refresh_batch(
            catalog=after, previous_catalog=before, batch_size=1
        )
        self.assertEqual(plan["catalog_changed"], [UUID_A])
        self.assertEqual(plan["reasons"][UUID_A], state.REASON_CATALOG_CHANGED)

    def test_an_activity_signal_selects_its_program(self):
        catalog = self.catalog([program_record(UUID_A), program_record(UUID_B)])
        plan = state.select_refresh_batch(
            catalog=catalog, activity_program_ids=[UUID_B], batch_size=1
        )
        self.assertEqual(plan["signalled"], [UUID_B])
        self.assertEqual(plan["reasons"][UUID_B], state.REASON_ACTIVITY)

    def test_an_activity_for_an_unknown_program_is_ignored(self):
        catalog = self.catalog([program_record(UUID_A)])
        plan = state.select_refresh_batch(
            catalog=catalog, activity_program_ids=[UUID_C], batch_size=0
        )
        self.assertEqual(plan["signalled"], [])

    def test_the_rotation_reaches_every_program_without_any_signal(self):
        """No activity must never mean never looking again."""

        records = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        catalog = self.catalog(records)
        verification = state.initial_verification_state(ALIAS)
        covered = set()
        for _ in range(3):
            plan = state.select_refresh_batch(
                catalog=catalog, verification_state=verification, batch_size=1
            )
            self.assertEqual(len(plan["selected"]), 1)
            covered.update(plan["selected"])
            verification = state.record_verification(verification,
                                                     plan["selected"])
        self.assertEqual(covered, {UUID_A, UUID_B, UUID_C})

    def test_the_rotation_reports_how_long_full_coverage_takes(self):
        catalog = self.catalog([program_record(uuid)
                                for uuid in (UUID_A, UUID_B, UUID_C)])
        plan = state.select_refresh_batch(catalog=catalog, batch_size=2)
        self.assertEqual(plan["rotation_cycles_for_full_coverage"], 2)
        self.assertEqual(plan["rotation_pending"], 1)

    def test_the_rotation_prefers_the_least_recently_verified(self):
        catalog = self.catalog([program_record(UUID_A), program_record(UUID_B)])
        verification = state.record_verification(
            state.initial_verification_state(ALIAS), [UUID_A]
        )
        plan = state.select_refresh_batch(
            catalog=catalog, verification_state=verification, batch_size=1
        )
        self.assertEqual(plan["selected"], [UUID_B])

    def test_an_unreadable_program_does_not_starve_the_rotation(self):
        """A programme the provider always refuses must not be re-picked forever.

        Ordering on validation alone leaves it unstamped, so it sorts first on
        every cycle and permanently consumes a slot.  Enough of them and the
        rotation stops advancing while still reporting that it ran.
        """

        catalog = self.catalog([program_record(uuid)
                                for uuid in (UUID_A, UUID_B, UUID_C)])
        verification = state.initial_verification_state(ALIAS)
        reached = []
        for _ in range(3):
            plan = state.select_refresh_batch(
                catalog=catalog, verification_state=verification, batch_size=1
            )
            picked = plan["selected"][0]
            reached.append(picked)
            # UUID_A is never readable; the others validate normally.
            validated = [] if picked == UUID_A else [picked]
            verification = state.record_verification(
                verification, validated, attempted=[picked]
            )
        self.assertEqual(sorted(reached), sorted([UUID_A, UUID_B, UUID_C]))

    def test_an_attempt_is_never_recorded_as_a_verification(self):
        verification = state.record_verification(
            state.initial_verification_state(ALIAS), [], attempted=[UUID_A]
        )
        self.assertNotIn(UUID_A, verification["verified_at_sequence"])
        self.assertIn(UUID_A, verification["attempted_at_sequence"])

    def test_a_verification_also_counts_as_having_been_reached(self):
        verification = state.record_verification(
            state.initial_verification_state(ALIAS), [UUID_A]
        )
        self.assertEqual(verification["verified_at_sequence"][UUID_A],
                         verification["attempted_at_sequence"][UUID_A])

    def test_an_older_state_without_attempts_still_orders_correctly(self):
        legacy = {
            "account_alias": ALIAS,
            "sequence": 3,
            "verified_at_sequence": {UUID_A: 3},
            "verification_schema_version": 1,
        }
        catalog = self.catalog([program_record(UUID_A), program_record(UUID_B)])
        plan = state.select_refresh_batch(
            catalog=catalog, verification_state=legacy, batch_size=1
        )
        self.assertEqual(plan["selected"], [UUID_B])

    def test_the_batch_respects_a_request_budget(self):
        catalog = self.catalog([program_record(uuid)
                                for uuid in (UUID_A, UUID_B, UUID_C)])
        plan = state.select_refresh_batch(catalog=catalog, batch_size=3, budget=1)
        self.assertEqual(len(plan["selected"]), 1)

    def test_a_bootstrap_calls_nothing_appeared_and_fans_out_to_nothing(self):
        """With no baseline, 218 programmes are not 218 new programmes."""

        catalog = self.catalog([program_record(uuid)
                                for uuid in (UUID_A, UUID_B, UUID_C)])
        plan = state.select_refresh_batch(catalog=catalog, batch_size=1)
        self.assertTrue(plan["bootstrap"])
        self.assertEqual(plan["appeared"], [])
        self.assertEqual(len(plan["selected"]), 1)
        self.assertEqual(plan["reasons"][plan["selected"][0]],
                         state.REASON_ROTATION)

    def test_work_that_did_not_fit_is_reported_not_dropped(self):
        before = self.catalog([program_record(UUID_A)])
        after = self.catalog([program_record(uuid)
                              for uuid in (UUID_A, UUID_B, UUID_C)])
        plan = state.select_refresh_batch(
            catalog=after, previous_catalog=before, batch_size=1
        )
        self.assertEqual(len(plan["selected"]), 1)
        self.assertEqual(plan["deferred_count"], 2)
        self.assertEqual(sum(plan["deferred_by_reason"].values()), 2)

    def test_a_signal_outranks_the_rotation_when_capacity_is_scarce(self):
        before = self.catalog([program_record(UUID_A), program_record(UUID_B)])
        after = self.catalog([program_record(UUID_A), program_record(UUID_B),
                              program_record(UUID_C)])
        plan = state.select_refresh_batch(
            catalog=after, previous_catalog=before, batch_size=1
        )
        self.assertEqual(plan["selected"], [UUID_C])
        self.assertEqual(plan["deferred_by_reason"],
                         {state.REASON_ROTATION: 2})

    def test_a_disappearance_is_reported_and_never_acted_on(self):
        before = self.catalog([program_record(UUID_A), program_record(UUID_B)])
        after = self.catalog([program_record(UUID_A)])
        plan = state.select_refresh_batch(
            catalog=after, previous_catalog=before, batch_size=0
        )
        self.assertEqual(plan["disappeared"], [UUID_B])
        self.assertNotIn(UUID_B, plan["selected"])


class EvidenceTests(unittest.TestCase):
    def scope(self, version_id=VERSION_A, endpoint="https://acme.example"):
        return api.build_scope(
            scope_document(version_id=version_id, assets=[asset(endpoint=endpoint)]),
            program_id=UUID_A, account_alias=ALIAS,
        )

    def test_a_first_observation_concludes_nothing(self):
        row = state.change_signal_row(
            UUID_A, previous_scope=None, current_scope=self.scope(),
            activity_signalled=False,
        )
        self.assertTrue(row["first_observation"])
        self.assertIsNone(row["correlation"])

    def test_a_signalled_change_is_recorded_as_such(self):
        row = state.change_signal_row(
            UUID_A, previous_scope=self.scope(),
            current_scope=self.scope(version_id=VERSION_B,
                                     endpoint="https://new.example"),
            activity_signalled=True,
        )
        self.assertEqual(row["correlation"], state.CORRELATION_SIGNALLED)
        self.assertTrue(row["scope_digest_changed"])
        self.assertTrue(row["version_changed"])

    def test_a_silent_scope_change_disproves_the_activity_oracle(self):
        rows = [
            state.change_signal_row(
                UUID_A, previous_scope=self.scope(),
                current_scope=self.scope(endpoint="https://new.example"),
                activity_signalled=False,
            )
        ]
        self.assertEqual(rows[0]["correlation"], state.CORRELATION_SILENT)
        report = state.oracle_status(rows)
        self.assertEqual(report[state.SIGNAL_ACTIVITY]["verdict"],
                         state.ORACLE_DISPROVEN)

    def test_a_scope_change_without_a_version_change_disproves_the_version(self):
        rows = [
            state.change_signal_row(
                UUID_A, previous_scope=self.scope(),
                current_scope=self.scope(endpoint="https://new.example"),
                activity_signalled=True,
            )
        ]
        self.assertFalse(rows[0]["version_changed"])
        report = state.oracle_status(rows)
        self.assertEqual(report[state.SIGNAL_VERSION]["verdict"],
                         state.ORACLE_DISPROVEN)

    def test_no_observed_change_means_insufficient_evidence_not_proof(self):
        rows = [
            state.change_signal_row(
                UUID_A, previous_scope=self.scope(), current_scope=self.scope(),
                activity_signalled=False,
            )
        ]
        report = state.oracle_status(rows)
        for signal in state.SIGNALS:
            self.assertEqual(report[signal]["verdict"], state.ORACLE_INSUFFICIENT)

    def test_the_best_available_verdict_is_never_called_proven(self):
        rows = [
            state.change_signal_row(
                UUID_A, previous_scope=self.scope(),
                current_scope=self.scope(version_id=VERSION_B,
                                         endpoint="https://new.example"),
                activity_signalled=True, catalog_row_changed=True,
            )
        ]
        report = state.oracle_status(rows)
        self.assertEqual(report[state.SIGNAL_ACTIVITY]["verdict"],
                         state.ORACLE_CANDIDATE)
        self.assertEqual(report[state.SIGNAL_ACTIVITY]["observed_scope_changes"], 1)
        for signal in state.SIGNALS:
            self.assertNotEqual(report[signal]["verdict"], "PROVEN")

    def test_a_signal_without_a_scope_change_is_a_false_alarm_not_a_change(self):
        row = state.change_signal_row(
            UUID_A, previous_scope=self.scope(), current_scope=self.scope(),
            activity_signalled=True,
        )
        self.assertEqual(row["correlation"], state.CORRELATION_FALSE_ALARM)


class PresenceTests(unittest.TestCase):
    def test_presence_is_defined_by_context_and_class_reported_beside_it(self):
        summary = state.presence_summary(
            account_keys=[UUID_A, UUID_B],
            anonymous_keys=[UUID_A],
            account_classes={UUID_A: "Public", UUID_B: "Registered"},
        )
        self.assertEqual(summary["anon_and_account"], [UUID_A])
        self.assertEqual(summary["account_only"], [UUID_B])
        self.assertEqual(summary["anon_only"], [])
        self.assertEqual(summary["account_only_by_class"], {"Registered": 1})

    def test_an_account_only_public_program_is_still_account_only(self):
        """The class must never define the presence."""

        summary = state.presence_summary(
            account_keys=[UUID_B], anonymous_keys=[],
            account_classes={UUID_B: "Public"},
        )
        self.assertEqual(summary["account_only"], [UUID_B])
        self.assertEqual(summary["account_only_by_class"], {"Public": 1})

    def test_an_unhealthy_source_makes_every_difference_unresolved(self):
        summary = state.presence_summary(
            account_keys=[UUID_A, UUID_B], anonymous_keys=[UUID_A],
            account_classes={}, anonymous_healthy=False,
        )
        self.assertEqual(summary["account_only"], [])
        self.assertEqual(summary["unresolved"], sorted([UUID_A, UUID_B]))
        self.assertEqual(summary["unresolved_reason"],
                         "ANONYMOUS_SOURCE_UNHEALTHY")

    def test_the_presence_vocabulary_never_says_private_or_invite_only(self):
        summary = state.presence_summary(
            account_keys=[UUID_A], anonymous_keys=[],
            account_classes={UUID_A: "InviteOnly"},
        )
        for key in summary:
            for forbidden in ("private", "invite_only", "confidential"):
                self.assertNotIn(forbidden, key.lower())


class MirrorTests(unittest.TestCase):
    def test_the_gap_is_reported_with_the_class_distribution(self):
        gap = state.arkadiyt_gap(
            account_keys=[UUID_A, UUID_B, UUID_C],
            mirror_keys=[UUID_A],
            account_classes={UUID_A: "Public", UUID_B: "Registered",
                             UUID_C: "InviteOnly"},
        )
        self.assertEqual(gap["account_visible"], 3)
        self.assertEqual(gap["covered_by_mirror"], 1)
        self.assertEqual(gap["missing_from_mirror"], 2)
        self.assertEqual(gap["missing_by_class"],
                         {"InviteOnly": 1, "Registered": 1})

    def test_mirror_absence_is_never_a_removal_signal(self):
        gap = state.arkadiyt_gap(account_keys=[UUID_A], mirror_keys=[],
                                 account_classes={UUID_A: "Public"})
        self.assertFalse(gap["removal_signal"])

    def test_the_mirror_is_not_a_dependency_of_the_client(self):
        text = Path(api.__file__).read_text(encoding="utf-8")
        self.assertNotIn("import provider_shadow", text)
        self.assertNotIn("arkadiyt_ids", text)


class ContractTests(unittest.TestCase):
    def test_the_module_sends_no_telegram_and_accepts_nothing(self):
        for module in (api, state):
            text = Path(module.__file__).read_text(encoding="utf-8")
            self.assertNotIn("TG_ASSETS", text)
            self.assertNotIn("TG_PROGRAMS", text)
            self.assertNotIn("api.telegram.org", text)
            self.assertNotIn("sendMessage", text)

    def test_the_state_modules_use_no_wall_clock(self):
        """Durable state stamped by a clock makes two runs disagree."""

        text = Path(state.__file__).read_text(encoding="utf-8")
        self.assertNotIn("time.time", text)
        self.assertNotIn("datetime.now", text)
        self.assertNotIn("utcnow", text)

    def test_the_catalog_artifact_carries_no_wall_clock_field(self):
        artifact = api.build_catalog([catalog_page([program_record()])],
                                     account_alias=ALIAS)
        for field in api.CATALOG_FIELDS:
            self.assertNotIn("fetched", field)
            self.assertNotIn("observed_at", field)
        self.assertEqual(set(artifact), set(api.CATALOG_FIELDS))

    def test_every_failure_reason_is_in_the_closed_set(self):
        for reason in api.FAIL_REASONS:
            self.assertEqual(
                api.IntigritiAccountError(reason).reason, reason
            )
        with self.assertRaises(ValueError):
            api.IntigritiAccountError("MADE_UP_REASON")

    def test_the_offline_entry_point_fetches_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "catalog.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump([catalog_page([program_record()])], handle)
            self.assertEqual(
                api.main(["--catalog", path, "--account-alias", ALIAS]), 0
            )

    def test_the_offline_entry_point_reports_failure_without_raising(self):
        self.assertEqual(
            api.main(["--catalog", "/nonexistent", "--account-alias", ALIAS]), 3
        )


if __name__ == "__main__":
    unittest.main()
