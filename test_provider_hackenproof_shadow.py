#!/usr/bin/env python3

"""Proofs for the HackenProof authenticated shadow sweep (slice 2).

The sweep's whole job is to keep three answers apart -- read and trusted, read
and refused, not read -- and to make sure none of them can be mistaken for a
programme losing its targets.
"""

import contextlib
import copy
import io
import json
import os
import pathlib
import shutil
import stat
import tempfile
import unittest

import provider_hackenproof_first_party as adapter
import provider_hackenproof_shadow as sweep

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "hackenproof"
PARTITION = pathlib.Path(__file__).resolve().parent / "state" / "programs" / "current.json"

SESSION = "session-abcdef0123456789"
KEY = "k" * 64


def load(slug):
    with open(FIXTURES / f"{slug}.json", "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def envelope(document):
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{"type": "text", "text": json.dumps(document)}],
                "isError": False,
            },
        }
    ).encode("utf-8")


def initialize_reply():
    return json.dumps(
        {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {}}}
    ).encode("utf-8")


class Recorder:
    """A fake provider.  Records what was asked for, answers per slug."""

    def __init__(self, answers, *, session=SESSION):
        self.answers = answers
        self.session = session
        self.asked = []
        self.sessions = []
        self.initializes = 0
        self.slept = []

    def transport(self, body, *, api_key, session=None):
        method = body.get("method")
        if method == "initialize":
            self.initializes += 1
            return 200, {"Mcp-Session-Id": self.session}, initialize_reply()
        if method == "notifications/initialized":
            self.sessions.append(session)
            return 202, {}, b""
        slug = body["params"]["arguments"]["program"]
        self.asked.append(slug)
        self.sessions.append(session)
        answer = self.answers[slug]
        if callable(answer):
            answer = answer(self.asked.count(slug))
        return answer

    def sleep(self, seconds):
        self.slept.append(seconds)


def ok(document):
    return 200, {}, envelope(document)


def rows(*urls):
    return [{"url": url} for url in urls]


class Discovery(unittest.TestCase):
    """Only rows the provider's own URL shape resolves become inputs."""

    def test_current_public_corpus_yields_seventy_eight_safe_inputs(self):
        discovery = sweep.discover(sweep.load_rows(PARTITION))
        self.assertEqual(len(discovery["exact"]), 77)
        self.assertEqual(discovery["provider_proven"], ["myetherwallet"])
        self.assertEqual(len(discovery["inputs"]), 78)
        self.assertEqual(discovery["unresolved"], 17)
        self.assertEqual(len(set(discovery["inputs"])), 78)
        self.assertIn("coin98", discovery["inputs"])
        self.assertIn("impermax-finance-smart-contracts", discovery["inputs"])
        self.assertIn("myetherwallet", discovery["inputs"])

    def test_unresolved_rows_generate_no_request(self):
        discovery = sweep.discover(
            rows(
                "https://hackenproof.com/coin98/coin98",
                "https://hackenproof.com/aurora",
                "https://hackenproof.com/dexalot",
            )
        )
        self.assertEqual(discovery["inputs"], ["coin98"])
        self.assertEqual(discovery["unresolved"], 2)
        recorder = Recorder({"coin98": ok(load("coin98"))})
        sweep.run_sweep(discovery, api_key=KEY, transport=recorder.transport)
        self.assertEqual(recorder.asked, ["coin98"])
        for company in ("aurora", "dexalot"):
            self.assertNotIn(company, recorder.asked)

    def test_provider_proven_row_is_promoted_only_for_that_row(self):
        discovery = sweep.discover(
            rows(
                "https://hackenproof.com/myetherwallet",
                "https://hackenproof.com/aurora",
            )
        )
        self.assertEqual(discovery["inputs"], ["myetherwallet"])
        self.assertEqual(discovery["unresolved"], 1)
        self.assertEqual(
            set(sweep.PROVIDER_PROVEN_ROWS),
            {"https://hackenproof.com/myetherwallet"},
        )

    def test_duplicate_rows_are_deduped_before_any_request(self):
        discovery = sweep.discover(
            rows(
                "https://hackenproof.com/coin98/coin98",
                "https://hackenproof.com/other-company/coin98",
                "https://hackenproof.com/coin98/coin98/",
                "https://hackenproof.com/myetherwallet",
            )
        )
        self.assertEqual(discovery["inputs"], ["coin98", "myetherwallet"])
        recorder = Recorder(
            {"coin98": ok(load("coin98")),
             "myetherwallet": ok(load("myetherwallet"))}
        )
        sweep.run_sweep(discovery, api_key=KEY, transport=recorder.transport)
        self.assertEqual(recorder.asked, ["coin98", "myetherwallet"])
        self.assertEqual(len(recorder.asked), len(set(recorder.asked)))


class Outcomes(unittest.TestCase):
    """Three answers, recorded independently, none of them a removal."""

    def _discovery(self, *slugs):
        return {
            "exact": sorted(slugs),
            "inputs": sorted(slugs),
            "provider_proven": [],
            "unresolved": 0,
        }

    def test_one_session_serves_every_programme_call(self):
        recorder = Recorder(
            {
                "coin98": ok(load("coin98")),
                "myetherwallet": ok(load("myetherwallet")),
                "impermax-finance-smart-contracts": ok(
                    load("impermax-finance-smart-contracts")
                ),
            }
        )
        sweep.run_sweep(
            self._discovery(
                "coin98", "myetherwallet", "impermax-finance-smart-contracts"
            ),
            api_key=KEY,
            transport=recorder.transport,
        )
        self.assertEqual(recorder.initializes, 1)
        self.assertEqual(len(recorder.asked), 3)
        self.assertEqual(set(recorder.sessions), {SESSION})

    def test_each_outcome_is_recorded_independently(self):
        held = load("impermax-finance-smart-contracts")
        del held["scopes"][0]["out_of_scope"]
        recorder = Recorder(
            {
                "coin98": ok(load("coin98")),
                "impermax-finance-smart-contracts": ok(held),
                "myetherwallet": (500, {}, b""),
            }
        )
        artifact = sweep.run_sweep(
            self._discovery(
                "coin98", "impermax-finance-smart-contracts", "myetherwallet"
            ),
            api_key=KEY,
            transport=recorder.transport,
        )
        by_key = {row["provider_program_key"]: row for row in artifact["programs"]}
        self.assertEqual(by_key["coin98"]["outcome"], "CANDIDATE")
        self.assertEqual(
            by_key["impermax-finance-smart-contracts"]["outcome"], "HOLD"
        )
        self.assertEqual(
            by_key["impermax-finance-smart-contracts"]["hold_reason"],
            "scope_out_of_scope_missing",
        )
        self.assertIsNone(
            by_key["impermax-finance-smart-contracts"]["failure_reason"]
        )
        self.assertEqual(by_key["myetherwallet"]["outcome"], "FETCH_FAILED")
        self.assertEqual(
            by_key["myetherwallet"]["failure_reason"], "http_status_error"
        )
        self.assertIsNone(by_key["myetherwallet"]["hold_reason"])
        self.assertEqual(artifact["candidate"], 1)
        self.assertEqual(artifact["held"], 1)
        self.assertEqual(artifact["fetch_failed"], 1)
        self.assertEqual(artifact["attempted"], 3)
        self.assertEqual(
            artifact["hold_reason_counts"], {"scope_out_of_scope_missing": 1}
        )
        self.assertEqual(
            artifact["failure_reason_counts"], {"http_status_error": 1}
        )

    def test_a_hold_does_not_end_the_sweep(self):
        held = load("coin98")
        held["scopes"][0]["out_of_scope"] = "no"
        recorder = Recorder(
            {"coin98": ok(held), "myetherwallet": ok(load("myetherwallet"))}
        )
        artifact = sweep.run_sweep(
            self._discovery("coin98", "myetherwallet"),
            api_key=KEY,
            transport=recorder.transport,
        )
        self.assertEqual(recorder.asked, ["coin98", "myetherwallet"])
        self.assertEqual(artifact["held"], 1)
        self.assertEqual(artifact["candidate"], 1)
        self.assertEqual(artifact["targets_observed"], 6)

    def test_a_fetch_failure_is_not_a_removal(self):
        recorder = Recorder(
            {"coin98": (503, {}, b""), "myetherwallet": ok(load("myetherwallet"))}
        )
        artifact = sweep.run_sweep(
            self._discovery("coin98", "myetherwallet"),
            api_key=KEY,
            transport=recorder.transport,
        )
        by_key = {row["provider_program_key"]: row for row in artifact["programs"]}
        # The programme is still in the sweep, marked unread -- it did not
        # quietly become a programme with zero targets.
        self.assertIn("coin98", by_key)
        self.assertEqual(by_key["coin98"]["outcome"], "FETCH_FAILED")
        self.assertIsNone(by_key["coin98"]["program"])
        self.assertEqual(by_key["coin98"]["targets_observed"], 0)
        self.assertEqual(by_key["coin98"]["in_scope"], 0)
        self.assertEqual(artifact["attempted"], 2)
        self.assertEqual(len(artifact["programs"]), 2)

    def test_an_unreadable_document_is_a_failure_not_a_hold(self):
        recorder = Recorder({"coin98": ok({"program": "coin98"})})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=recorder.transport
        )
        self.assertEqual(artifact["fetch_failed"], 1)
        self.assertEqual(artifact["held"], 0)

    def test_an_answer_about_another_programme_is_refused(self):
        recorder = Recorder({"coin98": ok(load("myetherwallet"))})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=recorder.transport
        )
        self.assertEqual(artifact["fetch_failed"], 1)
        self.assertEqual(
            artifact["programs"][0]["failure_reason"], "program_mismatch"
        )

    def test_unknown_target_types_are_counted_and_still_a_candidate(self):
        document = load("coin98")
        document["scopes"].append(
            {
                "criticality": "Critical",
                "out_of_scope": False,
                "target": "0xAbCdEf0123456789",
                "target_description": "",
                "title": "Blockchain Network",
            }
        )
        recorder = Recorder({"coin98": ok(document)})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=recorder.transport
        )
        self.assertEqual(artifact["candidate"], 1)
        self.assertEqual(artifact["held"], 0)
        # coin98's own "Other" target is now a url; only the unreviewed title
        # is left unclassified.
        self.assertEqual(artifact["unknown_asset_type"], 1)
        self.assertEqual(
            artifact["normalized_asset_type_counts"]["unknown"], 1
        )
        self.assertEqual(artifact["raw_target_type_counts"]["Blockchain Network"], 1)

    def test_scope_and_criticality_totals_survive_the_sweep(self):
        recorder = Recorder({"coin98": ok(load("coin98"))})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=recorder.transport
        )
        self.assertEqual(artifact["in_scope"], 3)
        self.assertEqual(artifact["out_of_scope"], 4)
        self.assertEqual(artifact["targets_observed"], 7)
        summary = artifact["programs"][0]
        self.assertEqual(summary["criticality_counts"], {"Critical": 6, "None": 1})
        self.assertEqual(
            summary["semantic_sha256"], summary["program"]["semantic_sha256"]
        )


class FailureTaxonomy(unittest.TestCase):
    """Every reachable class is generated from its own code path."""

    def _discovery(self, *slugs):
        return {"exact": sorted(slugs), "inputs": sorted(slugs),
                "provider_proven": [], "unresolved": 0}

    def _reason(self, answer, *, sleep=None):
        recorder = Recorder({"coin98": answer})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY,
            transport=recorder.transport,
            sleep=sleep or recorder.sleep,
        )
        self.assertEqual(artifact["fetch_failed"], 1)
        return artifact["programs"][0]["failure_reason"]

    def test_http_status_error(self):
        for status in (500, 502, 404, 400):
            self.assertEqual(
                self._reason((status, {}, b"")), "http_status_error", status
            )

    def test_rate_limited(self):
        self.assertEqual(self._reason((429, {}, b"")), "rate_limited")

    def test_tool_error_from_an_error_flag(self):
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": 2,
             "result": {"content": [], "isError": True}}
        ).encode("utf-8")
        self.assertEqual(self._reason((200, {}, payload)), "tool_error")

    def test_tool_error_from_a_jsonrpc_error_member(self):
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32602}}
        ).encode("utf-8")
        self.assertEqual(self._reason((200, {}, payload)), "tool_error")

    def test_protocol_error(self):
        for payload in (
            b"not json",
            json.dumps({"jsonrpc": "2.0", "id": 2}).encode("utf-8"),
            json.dumps(
                {"jsonrpc": "2.0", "id": 2,
                 "result": {"content": [{"type": "image"}], "isError": False}}
            ).encode("utf-8"),
            json.dumps(
                {"jsonrpc": "2.0", "id": 2,
                 "result": {"content": [{"type": "text", "text": "[]"}],
                            "isError": False}}
            ).encode("utf-8"),
        ):
            self.assertEqual(self._reason((200, {}, payload)), "protocol_error")

    def test_transport_error(self):
        def transport(body, *, api_key, session=None):
            if body.get("method") in ("initialize", "notifications/initialized"):
                return (200, {"Mcp-Session-Id": SESSION},
                        initialize_reply() if body.get("id") else b"")
            raise TimeoutError("socket went away")

        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=transport
        )
        self.assertEqual(
            artifact["programs"][0]["failure_reason"], "transport_error"
        )

    def test_program_mismatch_means_a_different_document(self):
        recorder = Recorder({"coin98": ok(load("myetherwallet"))})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=recorder.transport
        )
        row = artifact["programs"][0]
        self.assertEqual(row["failure_reason"], "program_mismatch")
        self.assertEqual(row["outcome"], "FETCH_FAILED")
        # Not "absent": we learned nothing about the programme we asked for.
        self.assertIsNone(row["program"])

    def test_malformed_document(self):
        self.assertEqual(
            self._reason(ok({"program": "coin98", "title": "Coin98"})),
            "malformed_document",
        )
        broken = load("coin98")
        broken["status"] = []
        self.assertEqual(self._reason(ok(broken)), "malformed_document")

    def test_an_in_band_provider_error_is_a_tool_error(self):
        # The real shape of all sixteen unread programmes.
        payload = {
            "program": "coin98",
            "error": "404, message='Not Found', url='https://example.invalid/x'",
        }
        self.assertEqual(self._reason(ok(payload)), "tool_error")

    def test_an_in_band_error_is_never_read_as_absence(self):
        payload = {"program": "coin98", "error": "404, message='Not Found'"}
        recorder = Recorder({"coin98": ok(payload)})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY, transport=recorder.transport
        )
        row = artifact["programs"][0]
        self.assertEqual(row["outcome"], "FETCH_FAILED")
        self.assertEqual(row["failure_reason"], "tool_error")
        self.assertIsNone(row["program"])
        self.assertEqual(row["targets_observed"], 0)
        # Still present in the sweep, and nothing says the programme is gone.
        self.assertEqual(len(artifact["programs"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            sweep.write_sweep(tmp, artifact)
            text = sweep.artifact_path(tmp).read_text(encoding="utf-8")
        for leak in ("404", "Not Found", "example.invalid", "url="):
            self.assertNotIn(leak, text, leak)

    def test_structural_rejections_still_read_as_malformed_document(self):
        broken = load("coin98")
        broken["status"] = []
        self.assertEqual(self._reason(ok(broken)), "malformed_document")

    def test_an_unreviewed_failure_fails_closed_into_the_generic_class(self):
        class Novel(adapter.HackenProofSourceError):
            """A future adapter failure nobody has classified yet."""

        self.assertEqual(
            sweep.failure_reason_for(Novel("something new")), "read_failed"
        )
        self.assertEqual(
            sweep.failure_reason_for(adapter.HackenProofSourceError("bare")),
            "read_failed",
        )
        self.assertIn("read_failed", sweep.FAILURE_REASONS)

    def test_a_refused_credential_is_never_a_programme_reason(self):
        # It aborts the sweep instead, so it can never be counted against one
        # programme.  The vocabulary therefore has no auth code at all.
        self.assertNotIn("auth_error", sweep.FAILURE_REASONS)
        self.assertNotIn(
            adapter.HackenProofAuthError,
            [kind for kind, _ in sweep.FAILURE_BY_EXCEPTION],
        )

    def test_only_closed_codes_reach_a_persisted_artifact(self):
        answers = {
            "a-status": (500, {}, b""),
            "b-tool": (200, {}, json.dumps(
                {"jsonrpc": "2.0", "id": 2,
                 "result": {"content": [], "isError": True}}).encode("utf-8")),
            "c-protocol": (200, {}, b"not json"),
            "d-rate": (429, {}, b""),
            "e-mismatch": ok(load("myetherwallet")),
            "coin98": ok(load("coin98")),
        }
        recorder = Recorder(answers)
        artifact = sweep.run_sweep(
            self._discovery(*answers), api_key=KEY,
            transport=recorder.transport, sleep=recorder.sleep,
        )
        with tempfile.TemporaryDirectory() as tmp:
            sweep.write_sweep(tmp, artifact)
            text = sweep.artifact_path(tmp).read_text(encoding="utf-8")
        self.assertEqual(
            artifact["failure_reason_counts"],
            {"http_status_error": 1, "program_mismatch": 1,
             "protocol_error": 1, "rate_limited": 1, "tool_error": 1},
        )
        self.assertEqual(artifact["candidate"], 1)
        for row in artifact["programs"]:
            self.assertIn(row["failure_reason"], (None,) + sweep.FAILURE_REASONS)
        # No provider prose, status line, URL or exception text is persisted.
        for leak in ("not json", "socket", "Traceback", "500", "-32602",
                     "HackenProof", "https://mcp."):
            self.assertNotIn(leak, text, leak)


class RateLimit(unittest.TestCase):
    """Wait when asked, bounded, and give up rather than hammer."""

    def _discovery(self, *slugs):
        return {"exact": sorted(slugs), "inputs": sorted(slugs),
                "provider_proven": [], "unresolved": 0}

    def test_retry_after_is_honoured_then_the_read_succeeds(self):
        def answer(attempt):
            if attempt == 1:
                return 429, {"Retry-After": "3"}, b""
            return ok(load("coin98"))

        recorder = Recorder({"coin98": answer})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY,
            transport=recorder.transport, sleep=recorder.sleep,
        )
        self.assertEqual(artifact["candidate"], 1)
        self.assertEqual(recorder.slept, [3])
        self.assertEqual(len(recorder.asked), 2)

    def test_retries_are_bounded_and_end_in_a_named_failure(self):
        recorder = Recorder({"coin98": (429, {}, b"")})
        artifact = sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY,
            transport=recorder.transport, sleep=recorder.sleep,
        )
        self.assertEqual(artifact["fetch_failed"], 1)
        self.assertEqual(
            artifact["failure_reason_counts"], {"rate_limited": 1}
        )
        self.assertEqual(len(recorder.asked), sweep.MAX_RETRIES + 1)
        self.assertEqual(
            recorder.slept,
            [sweep.DEFAULT_RETRY_DELAY_SECONDS] * sweep.MAX_RETRIES,
        )

    def test_an_absurd_retry_after_is_clamped(self):
        recorder = Recorder({"coin98": (429, {"Retry-After": "99999"}, b"")})
        sweep.run_sweep(
            self._discovery("coin98"), api_key=KEY,
            transport=recorder.transport, sleep=recorder.sleep,
        )
        for delay in recorder.slept:
            self.assertLessEqual(delay, sweep.MAX_RETRY_DELAY_SECONDS)

    def test_a_rate_limited_programme_does_not_end_the_sweep(self):
        recorder = Recorder(
            {"coin98": (429, {}, b""),
             "myetherwallet": ok(load("myetherwallet"))}
        )
        artifact = sweep.run_sweep(
            self._discovery("coin98", "myetherwallet"), api_key=KEY,
            transport=recorder.transport, sleep=recorder.sleep,
        )
        self.assertEqual(artifact["candidate"], 1)
        self.assertEqual(artifact["fetch_failed"], 1)


class StartupStages(unittest.TestCase):
    """Exit 3 now says which stage failed, and only that."""

    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="hp-stage-", dir=os.path.expanduser("~"))
        os.chmod(self.base, 0o700)
        self.addCleanup(shutil.rmtree, self.base, True)

    def _run(self, argv):
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            code = sweep.main(argv)
        return code, stream.getvalue().strip()

    def test_every_stage_code_is_closed(self):
        self.assertEqual(
            sweep.STAGES,
            ("arguments_invalid", "discovery_unavailable", "artifact_not_persisted",
             "provider_proven_not_persisted", "secret_unreadable", "session", "sweep"),
        )
        for bad in ("something_new", "", None):
            with self.assertRaises(sweep.HackenProofSweepError):
                sweep.StageError(bad)
        with self.assertRaises(sweep.HackenProofSweepError):
            sweep.StageError("session", "not_a_reviewed_reason")

    def test_no_discovery_source_names_the_argument_stage(self):
        code, text = self._run([])
        self.assertEqual(code, 3)
        self.assertIn("arguments_invalid", text)

    def test_an_unreadable_discovery_source_names_its_stage(self):
        code, text = self._run(
            ["--store-root", os.path.join(self.base, "absent"), "--discovery-only"]
        )
        self.assertEqual(code, 3)
        self.assertIn("discovery_unavailable", text)

    def test_a_missing_secret_names_the_secret_stage(self):
        partition = os.path.join(self.base, "rows.json")
        with open(partition, "w", encoding="utf-8") as handle:
            json.dump({"programs": [
                {"url": "https://hackenproof.com/coin98/coin98"}]}, handle)
        code, text = self._run([
            "--partition", partition,
            "--state-root", self.base,
            "--api-key-file", os.path.join(self.base, "absent-key"),
        ])
        self.assertEqual(code, 3)
        self.assertIn("secret_unreadable", text)

    def test_a_stage_code_carries_no_provider_or_credential_text(self):
        # The detail half is drawn from the closed failure vocabulary and the
        # stage half from the closed stage tuple; nothing else can appear.
        for detail in sweep.FAILURE_REASONS:
            error = sweep.StageError(sweep.STAGE_SESSION, detail)
            rendered = str(error)
            # Structural rather than a word blacklist: "http_status_error" is a
            # reviewed code and contains "http", so the honest guarantee is that
            # both halves come from closed tuples and nothing else is rendered.
            stage, _, carried = rendered.partition(":")
            self.assertIn(stage, sweep.STAGES)
            self.assertIn(carried, sweep.FAILURE_REASONS)
            self.assertEqual(rendered, f"{stage}:{carried}")

    def test_the_session_stage_distinguishes_a_missing_session(self):
        self.assertIn("session_missing", sweep.FAILURE_REASONS)
        self.assertEqual(
            sweep.failure_reason_for(
                adapter.HackenProofSessionError("no session")
            ),
            "session_missing",
        )
        # Still a protocol error to anything that catches the parent type.
        self.assertTrue(
            issubclass(adapter.HackenProofSessionError,
                       adapter.HackenProofProtocolError)
        )


class FailClosed(unittest.TestCase):
    """A refused credential stops the sweep and preserves the previous view."""

    def _discovery(self, *slugs):
        return {"exact": sorted(slugs), "inputs": sorted(slugs),
                "provider_proven": [], "unresolved": 0}

    def test_refused_session_stops_rather_than_hammering(self):
        for status in (401, 403):
            recorder = Recorder({"coin98": (status, {}, b""),
                                 "myetherwallet": ok(load("myetherwallet"))})
            with self.assertRaises(adapter.HackenProofAuthError):
                sweep.run_sweep(
                    self._discovery("coin98", "myetherwallet"), api_key=KEY,
                    transport=recorder.transport,
                )
            # It stopped at the first refusal; it did not walk the rest.
            self.assertEqual(recorder.asked, ["coin98"])

    def test_refused_initialize_never_reaches_a_programme(self):
        class Refuse(Recorder):
            def transport(self, body, *, api_key, session=None):
                if body.get("method") == "initialize":
                    return 403, {}, b""
                return super().transport(body, api_key=api_key, session=session)

        recorder = Refuse({"coin98": ok(load("coin98"))})
        with self.assertRaises(adapter.HackenProofAuthError):
            sweep.run_sweep(
                self._discovery("coin98"), api_key=KEY,
                transport=recorder.transport,
            )
        self.assertEqual(recorder.asked, [])

    def test_a_failed_sweep_leaves_the_previous_artifact_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            recorder = Recorder({"coin98": ok(load("coin98"))})
            good = sweep.run_sweep(
                self._discovery("coin98"), api_key=KEY,
                transport=recorder.transport,
            )
            sweep.write_sweep(tmp, good)
            before = sweep.artifact_path(tmp).read_bytes()

            refusing = Recorder({"coin98": (401, {}, b"")})
            with self.assertRaises(adapter.HackenProofAuthError):
                artifact = sweep.run_sweep(
                    self._discovery("coin98"), api_key=KEY,
                    transport=refusing.transport,
                )
                sweep.write_sweep(tmp, artifact)
            self.assertEqual(sweep.artifact_path(tmp).read_bytes(), before)
            self.assertEqual(sweep.read_sweep(tmp)["candidate"], 1)


class Durable(unittest.TestCase):
    """Deterministic bytes, private mode, closed schema."""

    def _artifact(self):
        recorder = Recorder(
            {"coin98": ok(load("coin98")),
             "myetherwallet": ok(load("myetherwallet"))}
        )
        return sweep.run_sweep(
            {"exact": ["coin98", "myetherwallet"],
             "inputs": ["coin98", "myetherwallet"],
             "provider_proven": [], "unresolved": 17},
            api_key=KEY, transport=recorder.transport,
        )

    def test_same_results_produce_the_same_bytes_and_digest(self):
        first = self._artifact()
        second = self._artifact()
        self.assertEqual(
            sweep._canonical_bytes(first), sweep._canonical_bytes(second)
        )
        self.assertEqual(first["semantic_sha256"], second["semantic_sha256"])
        body = {k: v for k, v in first.items() if k != "semantic_sha256"}
        self.assertEqual(first["semantic_sha256"], sweep._digest(body))

    def test_a_changed_scope_changes_the_sweep_digest(self):
        before = self._artifact()["semantic_sha256"]
        changed = load("coin98")
        changed["scopes"][2]["out_of_scope"] = False
        recorder = Recorder(
            {"coin98": ok(changed), "myetherwallet": ok(load("myetherwallet"))}
        )
        after = sweep.run_sweep(
            {"exact": ["coin98", "myetherwallet"],
             "inputs": ["coin98", "myetherwallet"],
             "provider_proven": [], "unresolved": 17},
            api_key=KEY, transport=recorder.transport,
        )
        self.assertNotEqual(before, after["semantic_sha256"])

    def test_round_trip_is_private_and_schema_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = self._artifact()
            sweep.write_sweep(tmp, artifact)
            path = sweep.artifact_path(tmp)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(os.stat(path.parent).st_mode), 0o700
            )
            self.assertEqual(sweep.read_sweep(tmp), artifact)
            self.assertIsNone(sweep.read_sweep(tempfile.gettempdir() + "/absent-xyz"))

    def test_a_malformed_artifact_is_refused_on_both_sides(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(sweep.HackenProofSweepError):
                sweep.write_sweep(tmp, {"candidate": 1})
            good = self._artifact()
            sweep.write_sweep(tmp, good)
            broken = copy.deepcopy(good)
            del broken["candidate"]
            sweep.artifact_path(tmp).write_text(json.dumps(broken))
            with self.assertRaises(sweep.HackenProofSweepError):
                sweep.read_sweep(tmp)

    def test_relative_state_root_is_refused(self):
        with self.assertRaises(sweep.HackenProofSweepError):
            sweep.write_sweep("relative/path", self._artifact())


class Secret(unittest.TestCase):
    """Nothing that could be replayed reaches the artifact or an error."""

    def test_artifact_carries_no_credential_or_session_material(self):
        recorder = Recorder({"coin98": ok(load("coin98"))})
        artifact = sweep.run_sweep(
            {"exact": ["coin98"], "inputs": ["coin98"],
             "provider_proven": [], "unresolved": 0},
            api_key=KEY, transport=recorder.transport,
        )
        serialized = sweep._canonical_bytes(artifact).decode("utf-8")
        self.assertNotIn(KEY, serialized)
        self.assertNotIn(SESSION, serialized)
        lowered = serialized.lower()
        for marker in ("x-api-key", "mcp-session", "authorization", "bearer "):
            self.assertNotIn(marker, lowered)

    def test_failure_reasons_are_a_closed_vocabulary(self):
        recorder = Recorder({"coin98": (500, {}, b"")})
        artifact = sweep.run_sweep(
            {"exact": ["coin98"], "inputs": ["coin98"],
             "provider_proven": [], "unresolved": 0},
            api_key=KEY, transport=recorder.transport,
        )
        for row in artifact["programs"]:
            self.assertIn(
                row["failure_reason"], (None,) + sweep.FAILURE_REASONS
            )
        self.assertEqual(
            set(artifact["failure_reason_counts"]) - set(sweep.FAILURE_REASONS),
            set(),
        )

    def test_sweep_errors_never_quote_the_credential(self):
        def transport(body, *, api_key, session=None):
            raise RuntimeError(f"refused {api_key} on {session}")

        with self.assertRaises(adapter.HackenProofSourceError) as caught:
            sweep.run_sweep(
                {"exact": ["coin98"], "inputs": ["coin98"],
                 "provider_proven": [], "unresolved": 0},
                api_key=KEY, transport=transport,
            )
        self.assertNotIn(KEY, str(caught.exception))


class Criticality(unittest.TestCase):
    """Target identity ignores the tier; the sweep still sees it change."""

    def _run(self, document):
        recorder = Recorder({"coin98": ok(document)})
        return sweep.run_sweep(
            {"exact": ["coin98"], "inputs": ["coin98"],
             "provider_proven": [], "unresolved": 0},
            api_key=KEY, transport=recorder.transport,
        )

    def test_a_tier_change_is_visible_without_a_new_target(self):
        document = load("coin98")
        before = self._run(document)
        document["scopes"][2]["criticality"] = "Medium"
        after = self._run(document)
        before_ids = [
            r["record_id"] for r in before["programs"][0]["program"]["records"]
        ]
        after_ids = [
            r["record_id"] for r in after["programs"][0]["program"]["records"]
        ]
        self.assertEqual(before_ids, after_ids)
        self.assertNotEqual(
            before["semantic_sha256"], after["semantic_sha256"]
        )
        self.assertEqual(
            after["programs"][0]["criticality_counts"],
            {"Critical": 5, "Medium": 1, "None": 1},
        )


if __name__ == "__main__":
    unittest.main()
