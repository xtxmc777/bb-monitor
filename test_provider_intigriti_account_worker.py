#!/usr/bin/env python3

"""Offline tests for the Intigriti account shadow worker.

Zero network: the transport is injected.  Every token is synthetic; the
production PAT is never read or reachable from this file.
"""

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

import provider_intigriti_account as api  # noqa: E402
import provider_intigriti_account_state as state  # noqa: E402
import provider_intigriti_account_worker as worker  # noqa: E402
import provider_intigriti_alert as alert  # noqa: E402

from test_provider_intigriti_account import (  # noqa: E402
    ALIAS, ASSET_B, FAKE_TOKEN, UUID_A, UUID_B, UUID_C, VERSION_A, VERSION_B,
    activity_page, activity_record, asset, catalog_page, program_record,
    scope_document,
)


class Router:
    """Answers by endpoint rather than by call order, and counts requests."""

    def __init__(self, *, catalog, activities, scopes, failures=None):
        self.catalog = catalog
        self.activities = activities
        self.scopes = scopes
        self.failures = failures or {}
        self.calls = []

    def __call__(self, url, *, header, maximum=api.MAX_RESPONSE_BYTES,
                 timeout=None):
        self.calls.append(url)
        if "/programs/activities" in url:
            return 200, json.dumps(self.activities).encode("utf-8")
        if url.rstrip("/").endswith("/v1/programs") or "/v1/programs?" in url:
            return 200, json.dumps(self.catalog).encode("utf-8")
        program_id = url.rsplit("/", 1)[-1]
        if program_id in self.failures:
            return self.failures[program_id], b'{"message":"no"}'
        return 200, json.dumps(self.scopes[program_id]).encode("utf-8")

    @property
    def scope_calls(self):
        return [
            url for url in self.calls
            if "/v1/programs/" in url and "/programs/activities" not in url
        ]


class NeverTransport:
    def __init__(self):
        self.calls = 0

    def __call__(self, *_args, **_kwargs):
        self.calls += 1
        raise AssertionError("transport must not run")


class WorkerFixture(unittest.TestCase):
    """Base fixture.  Deliberately holds no tests of its own."""

    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory(prefix="bb-intigriti-worker.")
        self.parent = Path(self._temporary.name)
        self.state_root = self.parent / "state"
        self.state_root.mkdir(mode=0o700)
        os.chmod(self.state_root, 0o700)
        self.token_file = self.parent / "pat"
        self.token_file.write_text(FAKE_TOKEN, encoding="ascii")
        os.chmod(self.token_file, 0o600)
        self.addCleanup(self._temporary.cleanup)

    def router(self, *, programs=None, activities=None, scopes=None,
               failures=None):
        programs = programs if programs is not None else [program_record(UUID_A)]
        scopes = scopes if scopes is not None else {
            row["id"]: scope_document(program_id=row["id"]) for row in programs
        }
        return Router(
            catalog=catalog_page(programs),
            activities=activity_page(activities if activities is not None else []),
            scopes=scopes,
            failures=failures,
        )

    def cycle(self, router, *, scope_batch=8, budget=40, now=1786900000,
              state_root=None, token_file=None):
        return worker.run_cycle(
            state_root=state_root or self.state_root,
            token_file=token_file or self.token_file,
            account_alias=ALIAS,
            scope_batch=scope_batch,
            budget_limit=budget,
            bootstrap_lookback=7 * 24 * 3600,
            transport=router,
            now=now,
        )

    def read(self, *parts):
        path = self.state_root.joinpath(*parts)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))


class LocalPreconditionTests(WorkerFixture):
    def test_a_missing_state_root_costs_zero_requests(self):
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, state_root=self.parent / "absent")
        self.assertEqual(transport.calls, 0)

    def test_a_wrong_mode_state_root_costs_zero_requests(self):
        loose = self.parent / "loose"
        loose.mkdir(mode=0o755)
        os.chmod(loose, 0o755)
        self.assertEqual(stat.S_IMODE(loose.lstat().st_mode), 0o755)
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, state_root=loose)
        self.assertEqual(transport.calls, 0)

    def test_a_relative_state_root_costs_zero_requests(self):
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, state_root=Path("relative-state"))
        self.assertEqual(transport.calls, 0)

    def test_a_symlinked_state_root_costs_zero_requests(self):
        link = self.parent / "link"
        link.symlink_to(self.state_root, target_is_directory=True)
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, state_root=link)
        self.assertEqual(transport.calls, 0)

    def test_a_missing_token_file_costs_zero_requests(self):
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, token_file=self.parent / "absent-pat")
        self.assertEqual(transport.calls, 0)

    def test_a_group_readable_token_file_costs_zero_requests(self):
        os.chmod(self.token_file, 0o640)
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport)
        self.assertEqual(transport.calls, 0)

    def test_a_budget_above_the_module_ceiling_costs_zero_requests(self):
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, budget=worker.MAX_CYCLE_REQUESTS + 1)
        self.assertEqual(transport.calls, 0)

    def test_a_local_failure_advances_no_state(self):
        transport = NeverTransport()
        with self.assertRaises(worker.WorkerError):
            self.cycle(transport, token_file=self.parent / "absent-pat")
        self.assertIsNone(self.read("catalog", "current.json"))
        self.assertIsNone(self.read("activities", "cursor.json"))


class BootstrapTests(WorkerFixture):
    def test_the_first_run_is_a_baseline_not_218_new_programs(self):
        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        summary = self.cycle(self.router(programs=programs), scope_batch=1)
        self.assertTrue(summary["bootstrap"])
        self.assertEqual(summary["programs"], 3)
        self.assertEqual(summary["catalog_appeared"], 0)
        self.assertEqual(summary["catalog_changed"], 0)
        self.assertEqual(summary["telegram_messages"], 0)

    def test_the_first_run_records_the_catalog_and_the_cursor(self):
        self.cycle(self.router())
        catalog = self.read("catalog", "current.json")
        self.assertEqual(catalog["total_program_count"], 1)
        cursor = self.read("activities", "cursor.json")
        self.assertTrue(cursor["history_before_bootstrap_unobserved"])

    def test_the_bootstrap_boundary_is_explicit_not_the_beginning_of_time(self):
        self.cycle(self.router(), now=1786900000)
        cursor = self.read("activities", "cursor.json")
        self.assertEqual(cursor["bootstrap_created_since"],
                         1786900000 - 7 * 24 * 3600)

    def test_historical_activities_are_measurement_not_user_changes(self):
        records = [activity_record(UUID_A, created_at=1786800000 + n,
                                   activity={"toVersionId": VERSION_A,
                                             "n": n})
                   for n in range(4)]
        summary = self.cycle(self.router(activities=records))
        self.assertEqual(summary["activities_in_window"], 4)
        self.assertEqual(summary["activities_novel"], 4)
        self.assertEqual(summary["telegram_messages"], 0)
        self.assertEqual(summary["catalog_appeared"], 0)

    def test_the_bootstrap_does_not_sweep_every_program(self):
        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        summary = self.cycle(self.router(programs=programs), scope_batch=1)
        self.assertEqual(summary["scope_validated"], 1)
        self.assertEqual(summary["deferred_count"], 2)


class CycleTests(WorkerFixture):
    def test_a_second_run_sees_an_appeared_program(self):
        self.cycle(self.router(programs=[program_record(UUID_A)]))
        summary = self.cycle(
            self.router(programs=[program_record(UUID_A), program_record(UUID_B)]),
            scope_batch=1,
        )
        self.assertFalse(summary["bootstrap"])
        self.assertEqual(summary["catalog_appeared"], 1)

    def test_a_disappeared_program_is_reported_and_not_acted_on(self):
        self.cycle(self.router(programs=[program_record(UUID_A),
                                         program_record(UUID_B)]))
        summary = self.cycle(self.router(programs=[program_record(UUID_A)]))
        self.assertEqual(summary["catalog_disappeared"], 1)
        self.assertEqual(summary["telegram_messages"], 0)

    def test_the_rotation_reaches_every_program_over_cycles(self):
        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        for _ in range(3):
            self.cycle(self.router(programs=programs), scope_batch=1)
        stored = sorted(p.stem for p in (self.state_root / "scope").iterdir())
        self.assertEqual(stored, sorted([UUID_A, UUID_B, UUID_C]))

    def test_the_request_budget_is_never_exceeded(self):
        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        router = self.router(programs=programs)
        summary = self.cycle(router, scope_batch=8, budget=4)
        self.assertLessEqual(summary["requests_spent"], 4)
        self.assertEqual(len(router.calls), summary["requests_spent"])

    def test_deferred_work_is_reported_never_silently_dropped(self):
        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        summary = self.cycle(self.router(programs=programs), scope_batch=2)
        self.assertEqual(summary["scope_validated"], 2)
        self.assertEqual(summary["deferred_count"], 1)
        self.assertEqual(sum(summary["deferred_by_reason"].values()), 1)

    def test_a_signalled_program_is_prioritised_over_the_rotation(self):
        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        self.cycle(self.router(programs=programs), scope_batch=3)
        router = self.router(
            programs=programs,
            activities=[activity_record(UUID_C, created_at=1786899000,
                                        type_id=1,
                                        activity={"toVersionId": VERSION_B})],
        )
        summary = self.cycle(router, scope_batch=1)
        self.assertEqual(summary["signalled_programs"], 1)
        self.assertIn(UUID_C, router.scope_calls[0])

    def test_the_cursor_advances_only_after_the_artifacts_are_durable(self):
        records = [activity_record(UUID_A, created_at=1786890000)]
        self.cycle(self.router(activities=records))
        cursor = self.read("activities", "cursor.json")
        self.assertEqual(cursor["created_since"], 1786890000)
        self.assertEqual(cursor["accepted_activity_count"], 1)

    def test_a_repeated_window_yields_no_new_activity(self):
        records = [activity_record(UUID_A, created_at=1786890000)]
        self.cycle(self.router(activities=records))
        summary = self.cycle(self.router(activities=records))
        self.assertEqual(summary["activities_novel"], 0)

    def test_a_provider_failure_leaves_the_cursor_where_it_was(self):
        records = [activity_record(UUID_A, created_at=1786890000)]
        self.cycle(self.router(activities=records))
        before = self.read("activities", "cursor.json")

        def refuse(url, *, header, maximum=None, timeout=None):
            return 401, b'{"message":"unauthorized"}'

        with self.assertRaises(api.IntigritiAccountError) as caught:
            self.cycle(refuse)
        self.assertEqual(caught.exception.reason, api.FAIL_UNAUTHORIZED)
        self.assertEqual(self.read("activities", "cursor.json"), before)

    def test_a_403_does_not_claim_the_token_was_revoked(self):
        def limited(url, *, header, maximum=None, timeout=None):
            return 403, b'{"message":"forbidden"}'

        with self.assertRaises(api.IntigritiAccountError) as caught:
            self.cycle(limited)
        self.assertEqual(caught.exception.reason,
                         api.FAIL_FORBIDDEN_OR_RATE_LIMITED)
        summary = worker.failure_summary(caught.exception.reason)
        self.assertNotIn("REVOKED", json.dumps(summary))

    def test_a_permanently_refused_program_does_not_block_the_rotation(self):
        """Measured on the first natural production cycle, then fixed here.

        Two Application-class programmes answered 403 to every scope request.
        Because only validated programmes were stamped, they sorted first on
        every cycle and would have consumed a quarter of the batch forever --
        and eight such programmes would have stalled the rotation completely
        while every run still reported success.
        """

        programs = [program_record(uuid) for uuid in (UUID_A, UUID_B, UUID_C)]
        for _ in range(3):
            self.cycle(
                self.router(programs=programs, failures={UUID_A: 403}),
                scope_batch=1,
            )
        stored = sorted(p.stem for p in (self.state_root / "scope").iterdir())
        self.assertEqual(stored, sorted([UUID_B, UUID_C]))
        rotation = self.read("rotation", "state.json")
        self.assertIn(UUID_A, rotation["attempted_at_sequence"])
        self.assertNotIn(UUID_A, rotation["verified_at_sequence"])

    def test_one_unreadable_program_is_not_a_removal(self):
        programs = [program_record(UUID_A), program_record(UUID_B)]
        self.cycle(self.router(programs=programs), scope_batch=2)
        stored_before = self.read("scope", f"{UUID_A}.json")
        summary = self.cycle(
            self.router(programs=programs, failures={UUID_A: 500}),
            scope_batch=2,
        )
        self.assertEqual(len(summary["scope_failures"]), 1)
        self.assertEqual(summary["scope_failures"][0]["reason"],
                         api.FAIL_HTTP_STATUS)
        self.assertEqual(self.read("scope", f"{UUID_A}.json"), stored_before)


class RetentionTests(WorkerFixture):
    """One revision back, so a future delta has something to compare against."""

    def moved_scope(self, endpoint="https://moved.example"):
        return {UUID_A: scope_document(
            assets=[asset(endpoint=endpoint)], version_id=VERSION_B)}

    def test_migration_leaves_previous_absent(self):
        """Existing production state has current only; it stays that way."""

        self.cycle(self.router())
        self.assertIsNotNone(self.read("scope", f"{UUID_A}.json"))
        self.assertIsNone(self.read("scope-previous", f"{UUID_A}.json"))
        self.assertIsNone(self.read("catalog", "previous.json"))

    def test_a_first_fetch_creates_current_without_inventing_a_previous(self):
        summary = self.cycle(self.router())
        self.assertEqual(summary["scope_retention"][worker.ROTATION_CREATED], 1)
        self.assertEqual(summary["catalog_rotation"], worker.ROTATION_CREATED)

    def test_an_unchanged_fetch_manufactures_no_revision(self):
        self.cycle(self.router())
        summary = self.cycle(self.router())
        self.assertEqual(summary["scope_retention"][worker.ROTATION_UNCHANGED], 1)
        self.assertEqual(summary["catalog_rotation"], worker.ROTATION_UNCHANGED)
        self.assertIsNone(self.read("scope-previous", f"{UUID_A}.json"))

    def test_a_changed_fetch_rotates_exactly_one_revision(self):
        self.cycle(self.router())
        before = self.read("scope", f"{UUID_A}.json")
        summary = self.cycle(self.router(scopes=self.moved_scope()))
        self.assertEqual(summary["scope_retention"][worker.ROTATION_ROTATED], 1)
        self.assertEqual(self.read("scope-previous", f"{UUID_A}.json"), before)
        current = self.read("scope", f"{UUID_A}.json")
        self.assertNotEqual(current["semantic_sha256"],
                            before["semantic_sha256"])

    def test_retention_never_grows_past_two_revisions(self):
        self.cycle(self.router())
        for index in range(4):
            self.cycle(self.router(
                scopes=self.moved_scope(f"https://step{index}.example")))
        self.assertEqual(len(list((self.state_root / "scope").iterdir())), 1)
        self.assertEqual(
            len(list((self.state_root / "scope-previous").iterdir())), 1)
        previous = self.read("scope-previous", f"{UUID_A}.json")
        current = self.read("scope", f"{UUID_A}.json")
        self.assertNotEqual(previous["semantic_sha256"],
                            current["semantic_sha256"])

    def test_the_retained_pair_is_a_usable_delta(self):
        self.cycle(self.router())
        self.cycle(self.router(scopes=self.moved_scope()))
        delta = alert.compute_delta(self.read("scope-previous", f"{UUID_A}.json"),
                                    self.read("scope", f"{UUID_A}.json"))
        self.assertTrue(alert.is_actionable(delta))
        self.assertEqual(delta["counts"].get(alert.DELTA_VALUE_CHANGED), 1)

    def test_a_403_never_rotates_and_erases_neither_artifact(self):
        self.cycle(self.router())
        self.cycle(self.router(scopes=self.moved_scope()))
        previous = self.read("scope-previous", f"{UUID_A}.json")
        current = self.read("scope", f"{UUID_A}.json")
        self.cycle(self.router(failures={UUID_A: 403}))
        self.assertEqual(self.read("scope-previous", f"{UUID_A}.json"), previous)
        self.assertEqual(self.read("scope", f"{UUID_A}.json"), current)

    def test_a_403_before_any_readable_scope_writes_nothing(self):
        self.cycle(self.router(failures={UUID_A: 403}))
        self.assertIsNone(self.read("scope", f"{UUID_A}.json"))
        self.assertIsNone(self.read("scope-previous", f"{UUID_A}.json"))

    def test_a_first_readable_scope_after_a_403_creates_only_current(self):
        self.cycle(self.router(failures={UUID_A: 403}))
        summary = self.cycle(self.router())
        self.assertEqual(summary["scope_retention"][worker.ROTATION_CREATED], 1)
        self.assertIsNone(self.read("scope-previous", f"{UUID_A}.json"))

    def test_readable_then_403_then_changed_compares_to_the_last_readable(self):
        self.cycle(self.router())
        original = self.read("scope", f"{UUID_A}.json")
        self.cycle(self.router(failures={UUID_A: 403}))
        self.cycle(self.router(scopes=self.moved_scope()))
        self.assertEqual(self.read("scope-previous", f"{UUID_A}.json"), original)

    def test_a_source_failure_moves_neither_revision(self):
        self.cycle(self.router())
        self.cycle(self.router(scopes=self.moved_scope()))
        previous = self.read("scope-previous", f"{UUID_A}.json")
        current = self.read("scope", f"{UUID_A}.json")

        def refuse(url, *, header, maximum=None, timeout=None):
            return 401, b'{"message":"unauthorized"}'

        with self.assertRaises(api.IntigritiAccountError):
            self.cycle(refuse)
        self.assertEqual(self.read("scope-previous", f"{UUID_A}.json"), previous)
        self.assertEqual(self.read("scope", f"{UUID_A}.json"), current)
        self.assertIsNotNone(self.read("catalog", "current.json"))

    def test_a_crash_between_the_two_writes_costs_a_repeat_not_a_loss(self):
        """previous is written first, so the survivable failure is a repeat."""

        previous_path = self.state_root / "scope-previous" / f"{UUID_A}.json"
        current_path = self.state_root / "scope" / f"{UUID_A}.json"
        previous_path.parent.mkdir(mode=0o700, exist_ok=True)
        current_path.parent.mkdir(mode=0o700, exist_ok=True)
        original = api.build_scope(scope_document(), program_id=UUID_A,
                                   account_alias=ALIAS)
        worker._write_json(current_path, original)

        moved = api.build_scope(
            scope_document(assets=[asset(endpoint="https://moved.example")],
                           version_id=VERSION_B),
            program_id=UUID_A, account_alias=ALIAS)

        # Simulate the crash: previous landed, current did not.
        worker._write_json(previous_path, original)
        self.assertEqual(json.loads(previous_path.read_text()), original)
        self.assertEqual(json.loads(current_path.read_text()), original)

        # The next cycle resolves it into a correct pair rather than a gap.
        outcome = worker.rotate_artifact(previous_path, current_path, moved)
        self.assertEqual(outcome, worker.ROTATION_ROTATED)
        self.assertEqual(json.loads(previous_path.read_text()), original)
        self.assertEqual(json.loads(current_path.read_text()), moved)

    def test_the_catalog_retains_one_revision_for_field_level_evidence(self):
        self.cycle(self.router(programs=[program_record(UUID_A)]))
        summary = self.cycle(self.router(
            programs=[program_record(UUID_A, status="Suspended")]))
        self.assertEqual(summary["catalog_rotation"], worker.ROTATION_ROTATED)
        previous = self.read("catalog", "previous.json")
        current = self.read("catalog", "current.json")
        delta = alert.program_metadata_delta(previous["programs"][0],
                                             current["programs"][0])
        self.assertEqual(delta["changed_fields"], ["status"])


class MeasurementTests(WorkerFixture):
    def test_a_first_scope_observation_concludes_nothing(self):
        self.cycle(self.router())
        rows = self.read("measurement", "correlation.json")["rows"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["first_observation"])
        self.assertIsNone(rows[0]["correlation"])

    def test_a_signalled_scope_change_is_recorded_with_both_versions(self):
        self.cycle(self.router())
        moved = scope_document(version_id=VERSION_B,
                               assets=[asset(endpoint="https://new.example")])
        router = self.router(
            activities=[activity_record(UUID_A, created_at=1786899000,
                                        type_id=1,
                                        activity={"fromVersionId": VERSION_A,
                                                  "toVersionId": VERSION_B})],
            scopes={UUID_A: moved},
        )
        self.cycle(router)
        rows = self.read("measurement", "correlation.json")["rows"]
        latest = rows[-1]
        self.assertEqual(latest["correlation"], state.CORRELATION_SIGNALLED)
        self.assertTrue(latest["scope_digest_changed"])
        self.assertTrue(latest["version_changed"])
        self.assertEqual(latest["activity_to_version_ids"], [VERSION_B])
        self.assertTrue(latest["version_id_matches_activity"])

    def test_a_silent_scope_change_is_recorded_as_such(self):
        self.cycle(self.router())
        moved = scope_document(assets=[asset(endpoint="https://silent.example")])
        self.cycle(self.router(scopes={UUID_A: moved}))
        rows = self.read("measurement", "correlation.json")["rows"]
        self.assertEqual(rows[-1]["correlation"], state.CORRELATION_SILENT)
        report = state.oracle_status(rows)
        self.assertEqual(report[state.SIGNAL_ACTIVITY]["verdict"],
                         state.ORACLE_DISPROVEN)

    def test_no_conclusion_is_drawn_from_an_unchanged_observation(self):
        self.cycle(self.router())
        self.cycle(self.router())
        rows = self.read("measurement", "correlation.json")["rows"]
        report = state.oracle_status(rows)
        for signal in state.SIGNALS:
            self.assertEqual(report[signal]["verdict"],
                             state.ORACLE_INSUFFICIENT)

    def test_the_evidence_table_is_bounded(self):
        self.assertLessEqual(worker.MAX_CORRELATION_ROWS, 10000)
        path = self.state_root / "measurement"
        path.mkdir(mode=0o700, exist_ok=True)
        worker.append_correlation(
            path, [{"program_id": UUID_A, "n": n}
                   for n in range(worker.MAX_CORRELATION_ROWS + 10)]
        )
        rows = json.loads((path / "correlation.json").read_text())["rows"]
        self.assertEqual(len(rows), worker.MAX_CORRELATION_ROWS)
        self.assertEqual(rows[-1]["n"], worker.MAX_CORRELATION_ROWS + 9)


class CorrelationV2Tests(WorkerFixture):
    """Each claim recorded separately, so a hypothesis can be judged honestly."""

    def suspended(self, value="Suspended"):
        document = scope_document()
        document["status"] = {"id": 1, "value": value}
        return {UUID_A: document}

    def rows(self):
        return self.read("measurement", "correlation-v2.json")["rows"]

    def test_the_new_schema_lives_in_its_own_file(self):
        self.cycle(self.router())
        self.assertIsNotNone(self.read("measurement", "correlation.json"))
        self.assertIsNotNone(self.read("measurement", "correlation-v2.json"))
        self.assertEqual(worker.CORRELATION_SCHEMA_VERSION, 2)

    def test_historical_rows_are_never_rewritten(self):
        self.cycle(self.router())
        before = self.read("measurement", "correlation.json")["rows"]
        for row in before:
            self.assertNotIn("targeting_digest_changed", row)
            self.assertNotIn("correlation_schema_version", row)

    def test_a_status_only_change_separates_artifact_from_targeting(self):
        self.cycle(self.router())
        self.cycle(self.router(scopes=self.suspended()))
        row = self.rows()[-1]
        self.assertTrue(row["artifact_changed"])
        self.assertFalse(row["targeting_digest_changed"])
        self.assertEqual(row["actionable_delta_count"], 0)
        self.assertTrue(row["program_status_changed"])
        self.assertTrue(row["program_metadata_changed"])
        self.assertEqual(row["artifact_explanation"],
                         alert.EXPLAINED_METADATA)

    def test_a_real_targeting_change_is_recorded_as_one(self):
        self.cycle(self.router())
        moved = {UUID_A: scope_document(
            assets=[asset(endpoint="https://moved.example")],
            version_id=VERSION_B)}
        self.cycle(self.router(scopes=moved))
        row = self.rows()[-1]
        self.assertTrue(row["targeting_digest_changed"])
        self.assertGreater(row["actionable_delta_count"], 0)
        self.assertEqual(row["artifact_explanation"],
                         alert.EXPLAINED_TARGETING)

    def test_every_activity_dimension_is_recorded_separately(self):
        self.cycle(self.router())
        records = [
            activity_record(UUID_A, created_at=1786890001, type_id=1,
                            activity={"toVersionId": VERSION_B}),
            activity_record(UUID_A, created_at=1786890002, type_id=3,
                            activity={"toStatus": "Open"}),
        ]
        self.cycle(self.router(activities=records))
        row = self.rows()[-1]
        self.assertTrue(row["any_activity"])
        self.assertTrue(row["domains_activity"])
        self.assertTrue(row["status_activity"])
        self.assertFalse(row["rules_activity"])
        self.assertEqual(row["activity_type_ids"], [1, 3])

    def test_no_activity_leaves_every_dimension_false(self):
        self.cycle(self.router())
        self.cycle(self.router())
        row = self.rows()[-1]
        for field in ("any_activity", "domains_activity", "status_activity",
                      "rules_activity"):
            self.assertFalse(row[field], field)

    def test_an_unknown_activity_type_is_preserved_not_rejected(self):
        self.cycle(self.router())
        self.cycle(self.router(activities=[
            activity_record(UUID_A, created_at=1786890003, type_id=97,
                            type_value="Something New",
                            activity={"unheardOf": 1})]))
        row = self.rows()[-1]
        self.assertEqual(row["activity_type_ids"], [97])
        self.assertTrue(row["any_activity"])
        self.assertFalse(row["domains_activity"])

    def test_rotation_provenance_is_recorded(self):
        self.cycle(self.router())
        self.cycle(self.router())
        self.assertTrue(self.rows()[-1]["rotation_selected"])

    def test_a_first_observation_concludes_nothing(self):
        self.cycle(self.router())
        row = self.rows()[-1]
        self.assertTrue(row["first_observation"])
        self.assertIsNone(row["targeting_digest_changed"])
        self.assertIsNone(row["artifact_changed"])

    def test_the_hypotheses_are_judged_on_relevant_observations_only(self):
        self.cycle(self.router())
        self.cycle(self.router(scopes=self.suspended()))
        report = state.hypothesis_status(self.rows())
        # A metadata-only change is not a counterexample to a targeting claim.
        self.assertEqual(report[state.HYPOTHESIS_H1]["verdict"],
                         state.ORACLE_INSUFFICIENT)
        self.assertEqual(report[state.HYPOTHESIS_H1]["relevant_observations"], 0)
        # ...but it IS the population for the status hypothesis.
        self.assertEqual(report[state.HYPOTHESIS_H3]["relevant_observations"], 1)
        self.assertEqual(report[state.HYPOTHESIS_H3]["verdict"],
                         state.ORACLE_DISPROVEN)

    def test_a_targeting_change_without_domains_activity_falsifies_h1(self):
        self.cycle(self.router())
        moved = {UUID_A: scope_document(
            assets=[asset(endpoint="https://moved.example")])}
        self.cycle(self.router(scopes=moved))
        report = state.hypothesis_status(self.rows())
        self.assertEqual(report[state.HYPOTHESIS_H1]["verdict"],
                         state.ORACLE_DISPROVEN)
        self.assertEqual(report[state.HYPOTHESIS_H2]["verdict"],
                         state.ORACLE_DISPROVEN)

    def test_a_status_activity_accompanying_a_status_change_supports_h3(self):
        self.cycle(self.router())
        self.cycle(self.router(
            scopes=self.suspended(),
            activities=[activity_record(UUID_A, created_at=1786890004,
                                        type_id=3,
                                        activity={"toStatus": "Suspended"})]))
        report = state.hypothesis_status(self.rows())
        self.assertEqual(report[state.HYPOTHESIS_H3]["verdict"],
                         state.ORACLE_CANDIDATE)
        self.assertNotEqual(report[state.HYPOTHESIS_H3]["verdict"], "PROVEN")

    def test_the_run_summary_counts_artifact_explanations(self):
        self.cycle(self.router())
        summary = self.cycle(self.router(scopes=self.suspended()))
        self.assertEqual(
            summary["artifact_change_explanations"].get(
                alert.EXPLAINED_METADATA), 1)

    def test_catalog_field_level_changes_are_reported(self):
        self.cycle(self.router(programs=[program_record(UUID_A)]))
        summary = self.cycle(self.router(
            programs=[program_record(UUID_A, status="Suspended")]))
        self.assertEqual(summary["catalog_metadata_changes"], {"status": 1})

    def test_the_v2_table_is_bounded_like_the_first(self):
        self.cycle(self.router())
        document = self.read("measurement", "correlation-v2.json")
        self.assertEqual(document["schema_version"],
                         worker.WORKER_SCHEMA_VERSION)
        self.assertLessEqual(len(document["rows"]), worker.MAX_CORRELATION_ROWS)


class IsolationTests(WorkerFixture):
    def test_no_secret_reaches_any_state_file(self):
        self.cycle(self.router(
            activities=[activity_record(UUID_A, created_at=1786890000)]
        ))
        written = [p for p in self.state_root.rglob("*") if p.is_file()]
        self.assertGreater(len(written), 3)
        for path in written:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(FAKE_TOKEN, text)
            self.assertNotIn("Bearer", text)
            self.assertNotIn("Authorization", text)

    def test_every_state_file_is_owner_only(self):
        self.cycle(self.router())
        for path in self.state_root.rglob("*"):
            mode = stat.S_IMODE(path.lstat().st_mode)
            self.assertEqual(mode & 0o077, 0, f"{path} is group/world accessible")

    def test_the_worker_can_send_nothing(self):
        text = Path(worker.__file__).read_text(encoding="utf-8")
        for forbidden in ("TG_ASSETS", "TG_PROGRAMS", "api.telegram.org",
                          "sendMessage", "telegram_delivery"):
            self.assertNotIn(forbidden, text)

    def test_the_worker_touches_no_other_production_state(self):
        """Test what it reaches, not what its prose mentions.

        An earlier version of this assertion forbade the word "bugcrowd"
        anywhere in the file and duly caught the sentence promising the worker
        cannot reach any Bugcrowd state.
        """

        text = Path(worker.__file__).read_text(encoding="utf-8")
        code = "\n".join(
            line for line in text.splitlines()
            if not line.lstrip().startswith("#")
        )
        for module in ("provider_auth_alert", "provider_bugcrowd_reconcile",
                       "provider_shadow", "source_health",
                       "provider_observation_telegram"):
            self.assertNotIn(f"import {module}", code)
        for path in ("/var/lib/bb-source-intelligence/provider-observations",
                     "/var/lib/bb-source-intelligence/bugcrowd",
                     "auth-alert-state"):
            self.assertNotIn(path, code)

    def test_the_worker_never_reads_the_token_from_the_environment(self):
        text = Path(worker.__file__).read_text(encoding="utf-8")
        self.assertNotIn("os.environ", text)
        self.assertNotIn("getenv(", text)

    def test_the_token_path_default_is_outside_the_repository(self):
        self.assertTrue(worker.DEFAULT_TOKEN_PATH.startswith("/etc/"))
        self.assertNotIn("bb-monitor", worker.DEFAULT_TOKEN_PATH)

    def test_a_partial_write_never_becomes_state(self):
        path = self.state_root / "probe.json"
        try:
            worker._write_json(path, {"cycle": ...})
        except TypeError:
            pass
        self.assertFalse(path.exists())
        self.assertEqual(list(self.state_root.glob(".probe.json.tmp*")), [])

    def test_the_summary_names_no_program(self):
        summary = self.cycle(self.router(
            programs=[program_record(UUID_A, name="Very Secret Programme",
                                     handle="secret-handle")]
        ))
        text = json.dumps(summary)
        self.assertNotIn("Very Secret Programme", text)
        self.assertNotIn("secret-handle", text)
        self.assertNotIn(UUID_A, text)


if __name__ == "__main__":
    unittest.main()
