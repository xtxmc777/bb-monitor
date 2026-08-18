#!/usr/bin/env python3

"""Offline tests for Bugcrowd retrieval provenance.

No test here reaches the network. Every request is served by the same curl
stub the collector suite already uses, extended to expand the `--write-out`
format it is given -- which is what makes "the content type came from *this*
request" a provable statement rather than a hopeful one: the stub serves a
content type that contradicts the URL suffix, the `Accept` header and the
body, and the artifact has to report what the transport said.

The load-bearing invariant is stronger than redaction: **no value from the
response body is persisted, for any classification**. Several tests below
check it by serving a body whose every leaf is a distinctive sentinel and
asserting that none of them appear anywhere in the artifact's bytes. A rule
that requires knowing which fields are sensitive fails exactly when the
provider adds a field nobody has reviewed, which is the case this artifact
exists to detect.
"""

import hashlib
import json
import os
from pathlib import Path
import stat
import unittest

import provider_auth_retrieval_provenance as provenance
import provider_auth_scope_collect as collector

from test_provider_auth_scope_collect import (
    CURRENT_UUID,
    CollectorTestCase,
    FETCHED_AT,
    RUN_ID,
    TOOLKIT_HEAD,
    TOOLKIT_ROOT,
    failing_brief,
    listing,
    ok_scenario,
    requested_argvs,
    requested_urls,
    watch_entry,
    write_config,
    write_curl_stub,
)


# A body whose every leaf is unique and greppable. Nothing in here may ever
# reach the artifact -- not the reviewed scope values, not the unknown ones.
SENTINEL_BRIEF = {
    "data": {
        "scope": [
            {
                "id": "SENTINEL-scope-group-id",
                "inScope": True,
                "name": "SENTINEL-group-name",
                "targets": [
                    {
                        "category": "SENTINEL-category",
                        "description": "SENTINEL-description",
                        "id": "SENTINEL-target-id",
                        "ipAddress": None,
                        "name": "SENTINEL-target-name",
                        "sortOrder": 1,
                        "uri": None,
                    }
                ],
            }
        ],
        "researcherProfile": {
            "email": "SENTINEL-researcher-email",
            "handle": "SENTINEL-researcher-handle",
            "userId": "SENTINEL-user-id",
        },
        "undocumentedContainer": {
            "nestedSecret": "SENTINEL-nested-value",
            "rulesOfEngagement": "SENTINEL-rules-text",
            "versionId": "SENTINEL-version-id",
        },
    },
    "isLoggedIn": True,
    "sessionToken": "SENTINEL-session-token",
}

SENTINEL_PREFIX = "SENTINEL-"

OBSERVED_CONTENT_TYPE = "text/html; charset=iso-8859-1"


def sentinel_scenario(*, content_type=OBSERVED_CONTENT_TYPE, num_redirects=0,
                      url_effective=None, brief=None):
    """A healthy program whose transport contradicts every available guess."""

    spec = {
        "status": 200,
        "doc": brief if brief is not None else SENTINEL_BRIEF,
        "content_type": content_type,
        "num_redirects": num_redirects,
    }
    if url_effective is not None:
        spec["url_effective"] = url_effective
    return {
        "list": {
            "status": 200,
            "doc": listing([(CURRENT_UUID, "2026-06-26T16:31:32.866Z")]),
            "content_type": "application/json",
        },
        "brief": spec,
    }


class ProvenanceCollectorTestCase(CollectorTestCase):
    """The collector harness, with the shadow artifact switched on."""

    def setUp(self):
        super().setUp()
        self.provenance_root = self.root / "retrieval-provenance"

    def collect(self, entries, *, store_root=None, toolkit_root=None,
                provenance_root=-1):
        for entry in entries:
            self.scenarios.setdefault(entry["slug"], ok_scenario())
        os.environ["BB_CURL_PATH"] = str(
            write_curl_stub(self.root, self.scenarios)
        )
        config = write_config(self.root, entries)
        return collector.collect(
            config_path=config,
            store_root=store_root or self.store_root,
            run_id=RUN_ID,
            toolkit_head=TOOLKIT_HEAD,
            toolkit_root=toolkit_root or TOOLKIT_ROOT,
            auth_root=self.auth_root,
            fetched_at=FETCHED_AT,
            provenance_root=(self.provenance_root if provenance_root == -1
                             else provenance_root),
        )

    def artifact_for(self, slug, *, alias="pilot"):
        path = provenance.artifact_path(
            self.provenance_root,
            source_key=f"bugcrowd:auth-scope:{alias}:{slug}",
            run_id=RUN_ID,
        )
        self.assertTrue(path.is_file(), f"no artifact at {path}")
        return path

    def document_for(self, slug, **kwargs):
        return json.loads(self.artifact_for(slug, **kwargs).read_text())


# --------------------------------------------------------------- one request


class RequestCountTests(ProvenanceCollectorTestCase):
    def test_provenance_adds_no_request(self):
        slug = self.scenario("one-request", sentinel_scenario()) or "one-request"
        with_provenance = self.collect([watch_entry("one-request")])
        instrumented = requested_urls(self.root)

        self.assertEqual(with_provenance["entries"][0]["status"], "OBSERVED")
        self.assertEqual(len(instrumented), 2, instrumented)
        self.assertEqual(
            sum(1 for url in instrumented if "/changelog/" in url), 1)
        self.assertEqual(
            sum(1 for url in instrumented if "/changelog.json?" in url), 1)
        del slug

    def test_request_count_matches_the_uninstrumented_run(self):
        self.scenario("count-a", sentinel_scenario())
        self.collect([watch_entry("count-a")], provenance_root=None)
        without = list(requested_urls(self.root))

        (self.root / "requests.log").unlink()
        self.collect([watch_entry("count-a")])
        with_artifact = list(requested_urls(self.root))

        self.assertEqual(without, with_artifact)

    def test_exactly_one_write_out_argument_is_passed(self):
        source = Path(collector.__file__).read_text()
        self.assertEqual(source.count('"--write-out",'), 1)
        self.assertEqual(
            collector.CURL_WRITE_OUT_PROVENANCE.count("%{"),
            collector.CURL_WRITE_OUT_FIELDS,
        )
        for variable in ("http_code", "content_type", "num_redirects",
                         "url_effective"):
            self.assertIn("%{" + variable + "}",
                          collector.CURL_WRITE_OUT_PROVENANCE)


# ------------------------------------------------------- same-request facts


class SameRequestTransportTests(ProvenanceCollectorTestCase):
    def test_content_type_is_the_observed_one_not_an_inferred_one(self):
        self.scenario("ct", sentinel_scenario())
        self.collect([watch_entry("ct")])
        observed = self.document_for("ct")["same_request_observed"]

        # The URL ends in .json, we sent `Accept: application/json`, and the
        # body parsed as JSON. All three are wrong, and the artifact says so.
        self.assertEqual(observed["content_type"], OBSERVED_CONTENT_TYPE)

    def test_an_absent_content_type_is_recorded_as_absent_not_guessed(self):
        self.scenario("no-ct", sentinel_scenario(content_type=""))
        self.collect([watch_entry("no-ct")])
        observed = self.document_for("no-ct")["same_request_observed"]

        self.assertIsNone(observed["content_type"])

    def test_http_status_comes_from_the_same_request(self):
        self.scenario("status", sentinel_scenario())
        self.collect([watch_entry("status")])
        observed = self.document_for("status")["same_request_observed"]

        self.assertEqual(observed["http_status"], 200)

    def test_final_url_comes_from_the_same_request(self):
        elsewhere = "https://bugcrowd.com/engagements/moved/changelog/x.json"
        self.scenario("final", sentinel_scenario(url_effective=elsewhere))
        self.collect([watch_entry("final")])
        observed = self.document_for("final")["same_request_observed"]

        self.assertEqual(observed["final_url"], elsewhere)
        self.assertNotEqual(
            observed["final_url"],
            self.document_for("final")["request_contract"]["source_url"],
        )

    def test_redirect_count_comes_from_the_same_request(self):
        self.scenario("redir", sentinel_scenario(num_redirects=3))
        self.collect([watch_entry("redir")])
        observed = self.document_for("redir")["same_request_observed"]

        self.assertEqual(observed["redirect_count"], 3)

    def test_the_three_provenance_classes_are_distinguishable(self):
        self.scenario("classes", sentinel_scenario())
        self.collect([watch_entry("classes")])
        document = self.document_for("classes")

        self.assertEqual(document["provenance_classes"], {
            "locally_derived_document_shape": "DERIVED-LOCALLY",
            "request_contract": "TRUE-BY-CONSTRUCTION",
            "same_request_observed": "MEASURED-SAME-REQUEST",
        })

    def test_request_contract_facts_are_labelled_as_chosen_not_observed(self):
        self.scenario("contract", sentinel_scenario())
        self.collect([watch_entry("contract")])
        document = self.document_for("contract")
        contract = document["request_contract"]

        self.assertEqual(contract["http_method"], "GET")
        self.assertEqual(contract["auth_mechanism_class"], "cookie")
        self.assertEqual(contract["current_record_id"], CURRENT_UUID)
        self.assertEqual(
            contract["source_key"], "bugcrowd:auth-scope:pilot:contract")
        self.assertEqual(
            contract["source_url"],
            f"https://bugcrowd.com/engagements/contract/changelog/{CURRENT_UUID}.json",
        )
        # The method and the credential class are ours, so they must not be
        # sitting in the section that means "the server told us".
        self.assertNotIn("http_method", document["same_request_observed"])
        self.assertNotIn(
            "auth_mechanism_class", document["same_request_observed"])


# ------------------------------------------------------------ body identity


class BodyIdentityTests(ProvenanceCollectorTestCase):
    def served_digest(self, brief):
        return hashlib.sha256(json.dumps(brief).encode("utf-8")).hexdigest()

    def test_digest_is_over_the_bytes_validation_ran_on(self):
        self.scenario("digest", sentinel_scenario())
        report = self.collect([watch_entry("digest")])
        row = report["entries"][0]
        document = self.document_for("digest")
        expected = self.served_digest(SENTINEL_BRIEF)

        self.assertEqual(row["raw_sha256"], expected)
        self.assertEqual(document["binding"]["raw_response_sha256"], expected)
        self.assertEqual(
            document["same_request_observed"]["raw_response_sha256"], expected)

    def test_decoded_byte_count_uses_those_same_bytes(self):
        self.scenario("bytes", sentinel_scenario())
        report = self.collect([watch_entry("bytes")])
        served = len(json.dumps(SENTINEL_BRIEF).encode("utf-8"))

        self.assertEqual(report["entries"][0]["byte_count"], served)
        self.assertEqual(
            self.document_for("bytes")["same_request_observed"][
                "decoded_response_bytes"],
            served,
        )

    def test_a_digest_mismatch_refuses_rather_than_guessing(self):
        with self.assertRaises(provenance.ProvenanceError):
            provenance.build(
                account_alias="pilot",
                body_bytes=b'{"data":{}}',
                current_record_id=CURRENT_UUID,
                fetched_at=FETCHED_AT,
                raw_response_sha256="0" * 64,
                run_id=RUN_ID,
                slug="x",
                source_key="bugcrowd:auth-scope:pilot:x",
                source_url="https://bugcrowd.com/engagements/x/changelog/y.json",
                transport={"http_status": 200},
            )

    def test_normalizer_input_is_byte_identical_with_and_without_provenance(self):
        self.scenario("identical", sentinel_scenario())
        plain = self.collect([watch_entry("identical")], provenance_root=None)
        shadowed = self.collect([watch_entry("identical")])

        # The receipt is derived from the normalized document, which is
        # derived from the body. Byte-identical receipts mean the normalizer
        # saw byte-identical input.
        self.assertEqual(
            plain["entries"][0]["raw_sha256"],
            shadowed["entries"][0]["raw_sha256"],
        )
        self.assertEqual(
            plain["entries"][0]["receipt_id"],
            shadowed["entries"][0]["receipt_id"],
        )


# ----------------------------------------------------------- document shape


class DocumentShapeTests(ProvenanceCollectorTestCase):
    def shape(self, slug="shape"):
        self.scenario(slug, sentinel_scenario())
        self.collect([watch_entry(slug)])
        return self.document_for(slug)["locally_derived_document_shape"]

    def test_complete_top_level_key_names_are_captured(self):
        shape = self.shape()
        self.assertEqual(
            shape["top_level_keys"], sorted(SENTINEL_BRIEF))

    def test_complete_data_level_key_names_are_captured(self):
        shape = self.shape()
        self.assertEqual(
            shape["data_keys"], sorted(SENTINEL_BRIEF["data"]))
        self.assertTrue(shape["data_scope_present"])

    def test_structural_kinds_are_recorded(self):
        shape = self.shape()
        fields = {entry["path"]: entry for entry in shape["fields"]}

        self.assertEqual(fields["data"]["structural_kinds"], ["object"])
        self.assertEqual(fields["data.scope"]["structural_kinds"], ["array"])
        self.assertEqual(fields["isLoggedIn"]["structural_kinds"], ["boolean"])
        self.assertIn("data.scope[].targets[].ipAddress", fields)
        self.assertEqual(
            fields["data.scope[].targets[].ipAddress"]["structural_kinds"],
            ["null"],
        )

    def test_classification_follows_the_reviewed_registry(self):
        shape = self.shape()
        fields = {entry["path"]: entry for entry in shape["fields"]}

        self.assertEqual(
            fields["data.scope"]["classification"],
            provenance.CLASS_REVIEWED)
        self.assertEqual(
            fields["data.scope[].targets"]["classification"],
            provenance.CLASS_REVIEWED)
        # Read by the auth probe as session evidence, never reviewed as part
        # of the brief's document contract. Reading is not reviewing.
        self.assertEqual(
            fields["isLoggedIn"]["classification"],
            provenance.CLASS_UNKNOWN)
        self.assertEqual(
            fields["data.researcherProfile"]["classification"],
            provenance.CLASS_UNKNOWN)
        self.assertEqual(
            fields["sessionToken"]["classification"],
            provenance.CLASS_UNKNOWN)

    def test_a_name_match_is_recorded_without_becoming_a_semantic_claim(self):
        shape = self.shape()
        fields = {entry["path"]: entry for entry in shape["fields"]}

        self.assertIn(
            "versioning",
            fields["data.undocumentedContainer.versionId"]["name_matches"])
        self.assertIn(
            "personal_data",
            fields["data.researcherProfile.email"]["name_matches"])
        # Matched, and still unreviewed. The match points a reviewer at a
        # location; it does not decide what lives there.
        self.assertEqual(
            fields["data.researcherProfile.email"]["classification"],
            provenance.CLASS_UNKNOWN)
        self.assertFalse(shape["name_match_basis"]["is_semantic_claim"])
        self.assertEqual(
            shape["name_match_basis"]["method"], "name_match_only")

    def test_shape_is_bounded(self):
        wide = {"data": {"scope": []}}
        wide["data"]["wide"] = {
            f"field{index:04d}": index for index in range(2000)}
        self.scenario("wide", sentinel_scenario(brief=wide))
        self.collect([watch_entry("wide")])
        shape = self.document_for("wide")["locally_derived_document_shape"]

        self.assertLessEqual(len(shape["fields"]), provenance.MAX_FIELDS)
        self.assertTrue(any(shape["truncated"].values()))

    def test_deep_nesting_is_bounded(self):
        deep = current = {}
        for _ in range(40):
            current["next"] = {}
            current = current["next"]
        body = {"data": {"scope": [], "deep": deep}}
        self.scenario("deep", sentinel_scenario(brief=body))
        self.collect([watch_entry("deep")])
        shape = self.document_for("deep")["locally_derived_document_shape"]

        self.assertTrue(shape["truncated"]["depth"])


# ------------------------------------------------------- nothing leaks out


class NoValueLeakTests(ProvenanceCollectorTestCase):
    def artifact_text(self, slug="leak"):
        self.scenario(slug, sentinel_scenario())
        self.collect([watch_entry(slug)])
        return self.artifact_for(slug).read_text()

    def test_no_body_value_of_any_classification_is_persisted(self):
        text = self.artifact_text()
        self.assertNotIn(SENTINEL_PREFIX, text)

    def test_unknown_field_values_are_absent_but_their_names_are_present(self):
        text = self.artifact_text()

        self.assertIn("undocumentedContainer", text)
        self.assertIn("nestedSecret", text)
        self.assertNotIn("SENTINEL-nested-value", text)

    def test_personal_data_values_are_absent_but_locations_are_present(self):
        text = self.artifact_text()

        self.assertIn("researcherProfile", text)
        self.assertIn("email", text)
        self.assertNotIn("SENTINEL-researcher-email", text)
        self.assertNotIn("SENTINEL-user-id", text)

    def test_token_like_values_are_absent(self):
        text = self.artifact_text()

        self.assertNotIn("SENTINEL-session-token", text)

    def test_no_credential_material_appears(self):
        text = self.artifact_text().lower()

        for forbidden in ("set-cookie", "authorization", "bearer ",
                          "_bugcrowd_session", "csrf-token"):
            self.assertNotIn(forbidden, text)

    def test_the_raw_body_is_absent(self):
        self.scenario("raw", sentinel_scenario())
        self.collect([watch_entry("raw")])
        text = self.artifact_for("raw").read_text()
        served = json.dumps(SENTINEL_BRIEF)

        self.assertNotIn(served, text)
        self.assertNotIn(served[:120], text)
        self.assertFalse(
            self.document_for("raw")["locally_derived_document_shape"][
                "values_persisted"])

    def test_the_cookie_jar_never_reaches_the_artifact(self):
        text = self.artifact_text()
        profile = (self.auth_root / "pilot.json")
        if profile.is_file():
            for line in profile.read_text().splitlines():
                token = line.strip()
                if len(token) > 12:
                    self.assertNotIn(token, text)


# ------------------------------------------------------------- no acceptance


class AcceptanceClaimTests(ProvenanceCollectorTestCase):
    def test_the_artifact_states_it_is_not_a_receipt(self):
        self.scenario("claim", sentinel_scenario())
        self.collect([watch_entry("claim")])
        document = self.document_for("claim")

        self.assertEqual(document["acceptance_claim"], "NONE")
        self.assertEqual(document["artifact_schema"],
                         "bugcrowd-retrieval-provenance-v1")
        self.assertEqual(document["platform"], "bugcrowd")
        for forbidden in ("accepted", "receipt_id", "accepted_state"):
            self.assertNotIn(forbidden, document)

    def test_an_artifact_exists_even_when_normalization_later_fails(self):
        """Retrieval happened. That is all the artifact ever claimed."""

        self.scenario("later", sentinel_scenario())

        def refuse(*args, **kwargs):
            return "normalizer_execution_failed", None, None

        original = collector.normalize_brief
        collector.normalize_brief = refuse
        self.addCleanup(setattr, collector, "normalize_brief", original)

        report = self.collect([watch_entry("later")])
        row = report["entries"][0]

        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["reason_code"], "normalizer_execution_failed")
        self.assertEqual(row["receipt"], "NONE")
        self.assertEqual(row["provenance"], "WRITTEN")
        self.assertEqual(self.document_for("later")["acceptance_claim"], "NONE")


# ------------------------------------------------ existing semantics unmoved


class ExistingSemanticsTests(ProvenanceCollectorTestCase):
    def test_reason_codes_are_unchanged_with_provenance_enabled(self):
        cases = {
            "auth": (failing_brief(401), "auth_required", 401),
            "forbid": (failing_brief(403), "forbidden", 403),
            "missing": (failing_brief(404), "not_found", 404),
            "moved": (failing_brief(302), "redirect_not_followed", 302),
            "broken": (failing_brief(200, raw="{"), "invalid_json", 200),
        }
        for slug, (spec, expected, status) in cases.items():
            with self.subTest(slug=slug):
                self.scenarios = {}
                (self.root / "requests.log").unlink(missing_ok=True)
                self.scenario(slug, spec)
                row = self.collect([watch_entry(slug)])["entries"][0]

                self.assertEqual(row["reason_code"], expected)
                self.assertEqual(row["http_code"], status)
                self.assertEqual(row["status"], "SOURCE_FAILED")
                # Nothing was validated, so nothing was described.
                self.assertEqual(row["provenance"], "NOT_REQUESTED")

    def test_the_observation_receipt_is_byte_identical_with_and_without(self):
        self.scenario("receipt", sentinel_scenario())

        plain_store = self.root / "store-plain"
        self.collect([watch_entry("receipt")],
                     store_root=plain_store, provenance_root=None)
        shadow_store = self.root / "store-shadow"
        self.collect([watch_entry("receipt")], store_root=shadow_store)

        plain = sorted(plain_store.rglob("*.json"))
        shadow = sorted(shadow_store.rglob("*.json"))
        self.assertTrue(plain)
        self.assertEqual(
            [path.relative_to(plain_store) for path in plain],
            [path.relative_to(shadow_store) for path in shadow],
        )
        for left, right in zip(plain, shadow):
            self.assertEqual(left.read_bytes(), right.read_bytes(),
                             f"receipt differs: {left.name}")

    def test_no_provenance_root_means_no_artifact_and_no_directory(self):
        self.scenario("off", sentinel_scenario())
        row = self.collect([watch_entry("off")],
                           provenance_root=None)["entries"][0]

        self.assertEqual(row["status"], "OBSERVED")
        self.assertEqual(row["provenance"], "NOT_REQUESTED")
        self.assertFalse(self.provenance_root.exists())

    def test_the_store_root_never_contains_the_artifact(self):
        self.scenario("apart", sentinel_scenario())
        self.collect([watch_entry("apart")])

        found = [path for path in self.store_root.rglob("*")
                 if "provenance" in path.name]
        self.assertEqual(found, [])


# ------------------------------------------------------- failure isolation


class FailureIsolationTests(ProvenanceCollectorTestCase):
    def test_a_provenance_write_failure_leaves_the_observation_intact(self):
        self.scenario("isolated", sentinel_scenario())

        def explode(*args, **kwargs):
            raise OSError("disk is gone")

        # The collector loads its own private instance of the module, so the
        # thing to restore is *its* attribute, not the test module's import.
        # Restoring the wrong object silently swaps the exception classes the
        # collector matches against, and every later test inherits it.
        original = collector._provenance.write
        collector._provenance.write = explode
        self.addCleanup(setattr, collector._provenance, "write", original)

        row = self.collect([watch_entry("isolated")])["entries"][0]

        self.assertEqual(row["status"], "OBSERVED")
        self.assertEqual(row["reason_code"], None)
        self.assertEqual(row["receipt"], "WRITTEN")
        self.assertRegex(row["receipt_id"], r"^[0-9a-f]{64}$")
        self.assertEqual(row["provenance"], "FAILED")

    def test_a_provenance_build_failure_is_isolated_too(self):
        self.scenario("build-fail", sentinel_scenario())

        def explode(*args, **kwargs):
            raise ValueError("unexpected shape")

        original = collector._provenance.build
        collector._provenance.build = explode
        self.addCleanup(setattr, collector._provenance, "build", original)

        row = self.collect([watch_entry("build-fail")])["entries"][0]

        self.assertEqual(row["status"], "OBSERVED")
        self.assertEqual(row["receipt"], "WRITTEN")
        self.assertEqual(row["provenance"], "FAILED")

    def test_the_telemetry_signal_is_a_closed_set(self):
        self.scenario("closed", sentinel_scenario())
        row = self.collect([watch_entry("closed")])["entries"][0]

        self.assertIn(row["provenance"], collector.PROVENANCE_STATES)


# ------------------------------------------------------------- persistence


class PersistenceTests(ProvenanceCollectorTestCase):
    def test_path_is_deterministic_and_carries_no_slug_or_url(self):
        self.scenario("path-shape", sentinel_scenario())
        self.collect([watch_entry("path-shape")])
        path = self.artifact_for("path-shape")
        relative = path.relative_to(self.provenance_root)

        self.assertEqual(relative.parts[0], "v1")
        self.assertRegex(relative.parts[1], r"^[0-9a-f]{64}$")
        self.assertEqual(relative.parts[2], f"{RUN_ID}.json")
        self.assertNotIn("path-shape", str(relative))
        self.assertNotIn("bugcrowd.com", str(relative))

    def test_the_same_source_and_run_always_land_in_the_same_place(self):
        first = provenance.source_key_component("bugcrowd:auth-scope:pilot:x")
        second = provenance.source_key_component("bugcrowd:auth-scope:pilot:x")
        other = provenance.source_key_component("bugcrowd:auth-scope:pilot:y")

        self.assertEqual(first, second)
        self.assertNotEqual(first, other)

    def test_directory_and_file_modes_are_pinned(self):
        self.scenario("modes", sentinel_scenario())
        self.collect([watch_entry("modes")])
        path = self.artifact_for("modes")

        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        for directory in (path.parent, path.parent.parent,
                          self.provenance_root):
            self.assertEqual(
                stat.S_IMODE(directory.stat().st_mode), 0o700,
                f"{directory} is not 0700")

    def test_no_temporary_file_survives_a_successful_write(self):
        self.scenario("clean", sentinel_scenario())
        self.collect([watch_entry("clean")])
        leftovers = [path for path in self.provenance_root.rglob("*")
                     if path.name.startswith(".") or ".tmp." in path.name]

        self.assertEqual(leftovers, [])

    def test_a_failed_rename_leaves_no_partial_artifact(self):
        target = self.provenance_root / "v1" / provenance.source_key_component(
            "bugcrowd:auth-scope:pilot:atomic") / f"{RUN_ID}.json"

        def failing_replace(*args, **kwargs):
            raise OSError("rename failed")

        original = os.replace
        os.replace = failing_replace
        try:
            with self.assertRaises(OSError):
                provenance.write(
                    self.provenance_root,
                    {"artifact_schema": provenance.PROVENANCE_SCHEMA},
                    source_key="bugcrowd:auth-scope:pilot:atomic",
                    run_id=RUN_ID,
                )
        finally:
            os.replace = original

        self.assertFalse(target.exists())
        leftovers = list(target.parent.glob(".*"))
        self.assertEqual(leftovers, [])

    def test_the_first_write_creates(self):
        source_key = "bugcrowd:auth-scope:pilot:create"
        outcome, path = provenance.write(
            self.provenance_root,
            {"artifact_schema": provenance.PROVENANCE_SCHEMA, "marker": "one"},
            source_key=source_key, run_id=RUN_ID,
        )

        self.assertEqual(outcome, provenance.WRITE_CREATED)
        self.assertTrue(path.is_file())

    def test_a_symlinked_artifact_path_is_refused(self):
        source_key = "bugcrowd:auth-scope:pilot:symlink"
        path = provenance.artifact_path(
            self.provenance_root, source_key=source_key, run_id=RUN_ID)
        path.parent.mkdir(mode=0o700, parents=True)
        elsewhere = self.root / "elsewhere.json"
        elsewhere.write_text("{}")
        path.symlink_to(elsewhere)

        with self.assertRaises(provenance.ProvenanceError):
            provenance.write(
                self.provenance_root,
                {"artifact_schema": provenance.PROVENANCE_SCHEMA},
                source_key=source_key, run_id=RUN_ID,
            )
        self.assertEqual(elsewhere.read_text(), "{}")

    def test_a_traversing_run_id_is_refused(self):
        for hostile in ("../escape", "a/b", ".hidden", "", "x\x00y"):
            with self.subTest(run_id=hostile):
                with self.assertRaises(provenance.ProvenanceError):
                    provenance.artifact_path(
                        self.provenance_root,
                        source_key="bugcrowd:auth-scope:pilot:x",
                        run_id=hostile,
                    )

    def test_an_oversized_artifact_is_refused(self):
        with self.assertRaises(provenance.ProvenanceError):
            provenance.write(
                self.provenance_root,
                {"artifact_schema": provenance.PROVENANCE_SCHEMA,
                 "padding": "x" * (provenance.MAX_ARTIFACT_BYTES + 1)},
                source_key="bugcrowd:auth-scope:pilot:big", run_id=RUN_ID,
            )


class TransportReportBoundTests(ProvenanceCollectorTestCase):
    """The one behaviour this change can move, pinned so it cannot drift.

    The transfer report grew from three bytes to roughly a hundred and eighty,
    against a bound raised to 8 KiB. Only the Content-Type is chosen by the
    server, so only a Content-Type header thousands of characters long can
    reach the bound -- and when it does the result is a fail-closed reason
    code that already exists, never a wrong observation. Enforcing the bound
    per-line instead would mean changing the shared bounded-process runner,
    which is outside this slice.
    """

    def test_a_legitimate_report_sits_far_below_the_bound(self):
        self.scenario("headroom", sentinel_scenario())
        self.collect([watch_entry("headroom")])
        report = (3 + 1 + len(OBSERVED_CONTENT_TYPE) + 1 + 1 + 1
                  + len(self.document_for("headroom")["request_contract"][
                      "source_url"]) + 1)

        self.assertLess(report * 8,
                        collector.MAX_CURL_PROVENANCE_STDOUT_BYTES)

    def test_an_absurd_content_type_fails_closed_with_a_known_reason(self):
        self.scenarios = {}
        self.scenario("absurd", sentinel_scenario(
            content_type="x" * (
                collector.MAX_CURL_PROVENANCE_STDOUT_BYTES + 100)))
        row = self.collect([watch_entry("absurd")])["entries"][0]

        self.assertEqual(row["status"], "SOURCE_FAILED")
        self.assertEqual(row["reason_code"], "transport_output_too_large")
        self.assertIn(row["reason_code"], collector.REASON_CODES)
        self.assertEqual(row["receipt"], "NONE")
        self.assertEqual(row["provenance"], "NOT_REQUESTED")


class ImmutabilityTests(ProvenanceCollectorTestCase):
    """One key, one answer.

    The artifact is keyed by (source_key, run_id) and carries
    ``raw_response_sha256``, so a second, *different* document at the same key
    means two answers about one retrieval. Evidence that quietly overwrites
    itself is not evidence, and the second record would look exactly as
    authoritative as the first.
    """

    KEY = "bugcrowd:auth-scope:pilot:immutable"

    def document(self, marker="one"):
        return {"artifact_schema": provenance.PROVENANCE_SCHEMA,
                "marker": marker}

    def path(self):
        return provenance.artifact_path(
            self.provenance_root, source_key=self.KEY, run_id=RUN_ID)

    def write(self, marker="one"):
        return provenance.write(
            self.provenance_root, self.document(marker),
            source_key=self.KEY, run_id=RUN_ID)

    def test_an_identical_rewrite_is_idempotent_and_moves_nothing(self):
        created, path = self.write()
        before = path.read_bytes()
        inode = path.stat().st_ino
        mtime = path.stat().st_mtime_ns

        outcome, again = self.write()

        self.assertEqual(created, provenance.WRITE_CREATED)
        self.assertEqual(outcome, provenance.WRITE_IDEMPOTENT)
        self.assertEqual(again, path)
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(path.stat().st_ino, inode)
        self.assertEqual(path.stat().st_mtime_ns, mtime)

    def test_a_differing_rewrite_is_refused(self):
        self.write("one")
        before = self.path().read_bytes()
        inode = self.path().stat().st_ino

        with self.assertRaises(provenance.ProvenanceCollision):
            self.write("two")

        self.assertEqual(self.path().read_bytes(), before)
        self.assertEqual(self.path().stat().st_ino, inode)
        self.assertEqual(json.loads(before)["marker"], "one")

    def test_a_collision_is_its_own_type(self):
        self.write("one")

        with self.assertRaises(provenance.ProvenanceError):
            self.write("two")
        try:
            self.write("two")
        except provenance.ProvenanceCollision:
            pass
        else:  # pragma: no cover - the assertion above already failed
            self.fail("collision was not raised")

    def test_a_refused_collision_leaves_no_temporary_file(self):
        self.write("one")
        with self.assertRaises(provenance.ProvenanceCollision):
            self.write("two")

        leftovers = [entry for entry in self.path().parent.iterdir()
                     if entry.name != self.path().name]
        self.assertEqual(leftovers, [])

    def test_a_collision_cannot_alter_the_observation_result(self):
        """The evidence disagrees; the observation is decided without it."""

        self.scenario("collide", sentinel_scenario())
        # Separate stores, because the Observation Store legitimately refuses a
        # second receipt for one (source, run) pair. That refusal is its own,
        # pre-existing behaviour and would mask what this test is about.
        first = self.collect([watch_entry("collide")],
                             store_root=self.root / "store-1")["entries"][0]
        artifact = self.artifact_for("collide")
        before = artifact.read_bytes()

        # A genuinely different document at the same key. The change stays
        # inside the reviewed shape on purpose: an unreviewed container would
        # be refused by the normalizer, and this is about the provenance axis.
        other = json.loads(json.dumps(SENTINEL_BRIEF))
        other["data"]["scope"][0]["targets"][0]["name"] = (
            "SENTINEL-target-name-changed")
        self.scenarios = {}
        self.scenario("collide", sentinel_scenario(brief=other))
        second = self.collect([watch_entry("collide")],
                              store_root=self.root / "store-2")["entries"][0]

        self.assertEqual(first["provenance"], "WRITTEN")
        self.assertEqual(second["provenance"], "COLLISION")
        # The observation ran to completion regardless.
        self.assertEqual(second["status"], "OBSERVED")
        self.assertEqual(second["reason_code"], None)
        self.assertEqual(second["receipt"], "WRITTEN")
        self.assertRegex(second["receipt_id"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(second["raw_sha256"], first["raw_sha256"])
        # And the original evidence is exactly as it was.
        self.assertEqual(artifact.read_bytes(), before)
        self.assertEqual(len(list(self.provenance_root.rglob("*.json"))), 1)

    def test_a_collision_never_borrows_an_observation_reason_code(self):
        """When the store refuses too, the two axes stay separate."""

        self.scenario("both-fail", sentinel_scenario())
        self.collect([watch_entry("both-fail")])
        other = json.loads(json.dumps(SENTINEL_BRIEF))
        other["data"]["scope"][0]["targets"][0]["name"] = "SENTINEL-other"
        self.scenarios = {}
        self.scenario("both-fail", sentinel_scenario(brief=other))
        # Same store root and same run id, so the store refuses as it always
        # has -- with its own code, which this slice did not add or change.
        second = self.collect([watch_entry("both-fail")])["entries"][0]

        self.assertEqual(second["provenance"], "COLLISION")
        self.assertEqual(second["reason_code"], "persistence_failed")
        self.assertIn(second["reason_code"], collector.REASON_CODES)

    def test_a_repeated_identical_cycle_reports_idempotent(self):
        self.scenario("repeat", sentinel_scenario())
        first = self.collect([watch_entry("repeat")])["entries"][0]
        before = self.artifact_for("repeat").read_bytes()
        second = self.collect([watch_entry("repeat")])["entries"][0]

        self.assertEqual(first["provenance"], "WRITTEN")
        self.assertEqual(second["provenance"], "IDEMPOTENT")
        self.assertEqual(second["status"], "OBSERVED")
        self.assertEqual(self.artifact_for("repeat").read_bytes(), before)

    def test_no_observation_reason_code_was_added_for_collisions(self):
        self.assertNotIn("provenance_collision", collector.REASON_CODES)
        for code in collector.REASON_CODES:
            self.assertNotIn("provenance", code)


# ----------------------------------------------------- baseline fetch argv


class FetchArgvTests(ProvenanceCollectorTestCase):
    """The request must be the same request in both modes.

    Only curl's local reporting may differ. That is checked by comparing the
    two complete argument lists rather than by reasoning about them: a test
    that reads the argv cannot be fooled by a change nobody noticed.
    """

    # The pre-slice fetch, reconstructed exactly. Anything the gate adds to
    # this list in the default-off mode is a regression.
    BASELINE_TAIL = ["--write-out", "%{http_code}"]

    def brief_argv(self, *, provenance_root):
        self.scenarios = {}
        self.scenario("argv", sentinel_scenario())
        (self.root / "argv.log").unlink(missing_ok=True)
        (self.root / "requests.log").unlink(missing_ok=True)
        self.collect([watch_entry("argv")], provenance_root=provenance_root)
        briefs = [argv for argv in requested_argvs(self.root)
                  if "/changelog/" in argv[-1]]
        self.assertEqual(len(briefs), 1)
        argv = list(briefs[0])
        # The spool is a fresh temporary directory per run, so the body
        # destination is not comparable between runs. Its *presence* and
        # position still are.
        argv[argv.index("--output") + 1] = "<spool>/brief.json"
        argv[argv.index("--cookie") + 1] = "<spool>/cookies.txt"
        return argv

    def test_default_off_write_out_is_the_baseline(self):
        argv = self.brief_argv(provenance_root=None)
        index = argv.index("--write-out")

        self.assertEqual(argv[index:index + 2], self.BASELINE_TAIL)
        self.assertEqual(argv.count("--write-out"), 1)
        for variable in ("content_type", "num_redirects", "url_effective"):
            self.assertNotIn(variable, " ".join(argv))

    def test_default_off_stdout_bound_is_the_baseline(self):
        self.assertEqual(collector.MAX_CURL_STDOUT_BYTES, 32)
        self.assertGreater(collector.MAX_CURL_PROVENANCE_STDOUT_BYTES,
                           collector.MAX_CURL_STDOUT_BYTES)

    def test_the_two_modes_differ_at_exactly_one_position(self):
        off = self.brief_argv(provenance_root=None)
        on = self.brief_argv(provenance_root=self.provenance_root)

        self.assertEqual(len(off), len(on))
        differing = [index for index, (left, right) in enumerate(zip(off, on))
                     if left != right]
        self.assertEqual(len(differing), 1, f"differs at {differing}")
        self.assertEqual(off[differing[0] - 1], "--write-out")
        self.assertEqual(off[differing[0]], collector.CURL_WRITE_OUT_BASELINE)
        self.assertEqual(on[differing[0]],
                         collector.CURL_WRITE_OUT_PROVENANCE)

    def test_the_http_request_itself_is_identical_in_both_modes(self):
        off = self.brief_argv(provenance_root=None)
        on = self.brief_argv(provenance_root=self.provenance_root)

        def without_report(argv):
            index = argv.index("--write-out")
            return argv[:index] + argv[index + 2:]

        self.assertEqual(without_report(off), without_report(on))
        # And spelled out, so a future reader sees what "identical" covered.
        for flag in ("--request", "--header", "--cookie", "--output",
                     "--max-redirs", "--connect-timeout", "--max-time",
                     "--max-filesize", "--proto"):
            self.assertEqual(
                off[off.index(flag) + 1], on[on.index(flag) + 1], flag)
        self.assertEqual(off[-1], on[-1])

    def test_the_changelog_list_request_is_never_instrumented(self):
        self.scenarios = {}
        self.scenario("listargv", sentinel_scenario())
        (self.root / "argv.log").unlink(missing_ok=True)
        self.collect([watch_entry("listargv")])
        lists = [argv for argv in requested_argvs(self.root)
                 if "/changelog.json?" in argv[-1]]

        self.assertEqual(len(lists), 1)
        index = lists[0].index("--write-out")
        self.assertEqual(lists[0][index + 1], collector.CURL_WRITE_OUT_BASELINE)

    def test_request_count_is_two_in_both_modes(self):
        self.brief_argv(provenance_root=None)
        self.assertEqual(len(requested_argvs(self.root)), 2)
        self.brief_argv(provenance_root=self.provenance_root)
        self.assertEqual(len(requested_argvs(self.root)), 2)


# ---------------------------------------------------------- transport parse


class TransportReportParseTests(unittest.TestCase):
    def parse(self, text):
        return collector._parse_transport_report(
            text, requested_url="https://bugcrowd.com/x.json")

    def test_a_well_formed_report_parses(self):
        parsed = self.parse(
            "200\napplication/json; charset=utf-8\n0\nhttps://a/b.json\n")

        self.assertEqual(parsed, {
            "content_type": "application/json; charset=utf-8",
            "final_url": "https://a/b.json",
            "http_status": 200,
            "redirect_count": 0,
        })

    def test_a_truncated_report_yields_nothing_rather_than_a_guess(self):
        self.assertIsNone(self.parse("200\n"))
        self.assertIsNone(self.parse(""))

    def test_a_malformed_status_yields_nothing(self):
        self.assertIsNone(self.parse("2xx\napplication/json\n0\nhttps://a\n"))

    def test_a_malformed_redirect_count_yields_nothing(self):
        self.assertIsNone(self.parse("200\napplication/json\nmany\nhttps://a\n"))

    def test_an_empty_content_type_becomes_absent_not_empty_text(self):
        parsed = self.parse("200\n\n0\nhttps://a\n")

        self.assertIsNone(parsed["content_type"])

    def test_the_requested_url_stands_in_for_an_empty_effective_url(self):
        parsed = self.parse("200\napplication/json\n0\n\n")

        self.assertEqual(parsed["final_url"], "https://bugcrowd.com/x.json")


# ------------------------------------------------- activation at the cycle


import provider_auth_cycle as cycle  # noqa: E402
from test_provider_auth_cycle import (  # noqa: E402
    ALIAS,
    CatalogStub,
    CollectorStub,
    CycleTestCase,
    catalog_document,
)


class GateRecordingCollector(CollectorStub):
    """Records the gate decision the cycle made for every program."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.provenance_roots = []

    def collect_entry(self, entry, **kwargs):
        self.provenance_roots.append(kwargs.get("provenance_root"))
        return super().collect_entry(entry, **kwargs)


class CycleActivationTests(CycleTestCase):
    """The gate lives at the normal scheduled boundary, and defaults to off.

    Retrieval provenance writes one immutable file per source per run and this
    slice ships no retention, so always-on would grow files and inodes without
    bound on a 24/7 monitor. The cycle therefore has to be *asked*.
    """

    def run_cycle(self, *, retrieval_provenance=False, batch_size=2,
                  account=ALIAS, observed_at=None, completed_at=None):
        """The harness's own runner, plus the one flag it predates."""

        return cycle.run_cycle(
            config_path=self.config,
            account_alias=account,
            shadow_root=self.shadow,
            batch_size=batch_size,
            toolkit_root=self.directory / "toolkit",
            auth_root=self.directory / "auth",
            retrieval_provenance=retrieval_provenance,
            observed_at=observed_at or "2026-08-12T10:00:00.000Z",
            completed_at=completed_at,
        )

    def install_gate_spy(self, slugs=("alpha", "beta")):
        collector = GateRecordingCollector()
        self.install(
            CatalogStub([catalog_document(list(slugs)),
                         catalog_document(list(slugs))]),
            collector,
        )
        return collector

    def account_root(self):
        return self.shadow / ALIAS

    def test_the_default_is_off(self):
        collector = self.install_gate_spy()
        self.run_cycle(batch_size=2)

        self.assertTrue(collector.provenance_roots)
        self.assertEqual(set(collector.provenance_roots), {None})

    def test_no_provenance_directory_is_created_by_default(self):
        self.install_gate_spy()
        self.run_cycle(batch_size=2)

        self.assertFalse((self.account_root() / "retrieval-provenance").exists())
        self.assertEqual(
            list(self.shadow.rglob("retrieval-provenance")), [])

    def test_no_artifacts_exist_by_default(self):
        self.install_gate_spy()
        self.run_cycle(batch_size=2)

        artifacts = [path for path in self.shadow.rglob("*.json")
                     if "retrieval-provenance" in str(path)]
        self.assertEqual(artifacts, [])

    def test_explicit_enablement_passes_the_account_scoped_root(self):
        collector = self.install_gate_spy()
        self.run_cycle(batch_size=2, retrieval_provenance=True)

        expected = self.account_root() / "retrieval-provenance"
        self.assertTrue(collector.provenance_roots)
        self.assertEqual(set(collector.provenance_roots), {expected})

    def test_disabling_again_stops_the_writes(self):
        # One program per cycle, so the second cycle still has work to do.
        collector = self.install_gate_spy()
        self.run_cycle(batch_size=1, retrieval_provenance=True,
                       observed_at="2026-08-12T10:00:00.000Z")
        enabled = list(collector.provenance_roots)
        collector.provenance_roots.clear()
        self.run_cycle(batch_size=1,
                       observed_at="2026-08-12T11:00:00.000Z")
        disabled = list(collector.provenance_roots)

        self.assertTrue(enabled)
        self.assertNotIn(None, enabled)
        self.assertTrue(disabled, "second cycle collected nothing")
        self.assertEqual(set(disabled), {None})

    def test_the_flag_is_the_only_thing_that_turns_it_on(self):
        parser = cycle.build_parser()
        base = ["--config", "c.json", "--account", ALIAS,
                "--shadow-root", "s", "--batch-size", "2"]

        self.assertFalse(parser.parse_args(base).retrieval_provenance)
        self.assertTrue(
            parser.parse_args(base + ["--retrieval-provenance"])
            .retrieval_provenance)

    def test_the_deployed_execstart_would_leave_it_off(self):
        """The production unit's argument list, verbatim in shape."""

        parser = cycle.build_parser()
        deployed = parser.parse_args([
            "--config", "/etc/bb-toolkit/bugcrowd-auth/bugcrowd-auth-cycle.json",
            "--account", "bugcrowd-a",
            "--shadow-root", "/var/lib/bb-source-intelligence/auth-shadow-state",
            "--auth-root", "/etc/bb-toolkit/bugcrowd-auth",
            "--batch-size", "24",
        ])

        self.assertFalse(deployed.retrieval_provenance)


class CollectorLevelActivationTests(ProvenanceCollectorTestCase):
    """The same on/off decision, observed through real artifacts and store."""

    def test_disabled_writes_nothing_and_leaves_the_store_identical(self):
        self.scenario("gate-off", sentinel_scenario())

        enabled_store = self.root / "store-on"
        self.collect([watch_entry("gate-off")], store_root=enabled_store)
        disabled_store = self.root / "store-off"
        self.collect([watch_entry("gate-off")],
                     store_root=disabled_store, provenance_root=None)

        on = sorted(enabled_store.rglob("*.json"))
        off = sorted(disabled_store.rglob("*.json"))
        self.assertTrue(on)
        self.assertEqual(len(on), len(off))
        for left, right in zip(on, off):
            self.assertEqual(left.read_bytes(), right.read_bytes())

    def test_enable_then_disable_leaves_the_first_artifact_and_adds_none(self):
        self.scenario("toggle", sentinel_scenario())
        self.collect([watch_entry("toggle")])
        after_enable = sorted(self.provenance_root.rglob("*.json"))

        self.collect([watch_entry("toggle")], provenance_root=None)
        after_disable = sorted(self.provenance_root.rglob("*.json"))

        self.assertEqual(len(after_enable), 1)
        self.assertEqual(after_enable, after_disable)

    def test_request_count_is_the_same_in_both_modes(self):
        self.scenario("both", sentinel_scenario())
        self.collect([watch_entry("both")], provenance_root=None)
        disabled = list(requested_urls(self.root))

        (self.root / "requests.log").unlink()
        self.collect([watch_entry("both")])
        enabled = list(requested_urls(self.root))

        self.assertEqual(disabled, enabled)
        self.assertEqual(len(enabled), 2)


if __name__ == "__main__":
    unittest.main()
