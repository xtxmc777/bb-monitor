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
    ROOT,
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

    def test_the_summary_lists_obey_the_same_containment(self):
        """They are the same key names by another route, not a bypass."""

        shape = self.shape()

        self.assertEqual(shape["top_level_keys"], ["<dynamic>", "data"])
        self.assertEqual(shape["data_keys"], ["<dynamic>", "scope"])
        self.assertTrue(shape["data_scope_present"])
        self.assertTrue(shape["data_present"])

    def test_the_reviewed_names_present_in_the_document_are_named(self):
        shape = self.shape()
        fields = {entry["path"] for entry in shape["fields"]}

        for path in ("data", "data.scope", "data.scope[].id",
                     "data.scope[].inScope", "data.scope[].name",
                     "data.scope[].targets",
                     "data.scope[].targets[].category",
                     "data.scope[].targets[].uri"):
            self.assertIn(path, fields)

    def test_structural_kinds_are_recorded(self):
        shape = self.shape()
        fields = {entry["path"]: entry for entry in shape["fields"]}

        self.assertEqual(fields["data"]["structural_kinds"], ["object"])
        self.assertEqual(fields["data.scope"]["structural_kinds"], ["array"])
        # `isLoggedIn` is unreviewed at the pin, so its *kind* survives under
        # the placeholder while its name does not.
        self.assertIn("boolean", fields["<dynamic>"]["structural_kinds"])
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
        # Everything the pin does not read is unreviewed, and now collapsed:
        # `isLoggedIn`, `sessionToken` and `researcherProfile` all land here.
        self.assertEqual(
            fields["<dynamic>"]["classification"], provenance.CLASS_UNKNOWN)
        self.assertEqual(
            fields["data.<dynamic>"]["classification"], provenance.CLASS_UNKNOWN)

    def test_a_name_match_is_recorded_without_becoming_a_semantic_claim(self):
        shape = self.shape()
        fields = {entry["path"]: entry for entry in shape["fields"]}

        # A reviewed name may still be matched: `name` is read by the pinned
        # adapter, so recording that it matches the identity group costs
        # nothing that is not already recorded.
        self.assertIn(
            "identity", fields["data.scope[].id"]["name_matches"])
        self.assertEqual(
            fields["data.scope[].id"]["classification"],
            provenance.CLASS_REVIEWED)
        # A collapsed key is not matched at all: reporting that a suppressed
        # name looked like personal data would leak the bit the suppression
        # exists to withhold. `data.researcherProfile` collapses here.
        self.assertEqual(fields["data.<dynamic>"]["name_matches"], [])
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

    def test_unknown_field_names_are_not_kept_at_any_level(self):
        text = self.artifact_text()

        # Sitting inside a reviewed container earns a key nothing. Only the
        # (container, key) pair does, and none of these are reviewed.
        self.assertNotIn("undocumentedContainer", text)
        self.assertNotIn("nestedSecret", text)
        self.assertNotIn("SENTINEL-nested-value", text)

    def test_personal_data_locations_are_present_without_values_or_keys(self):
        text = self.artifact_text()

        # Not even the container name: `researcherProfile` is unreviewed.
        self.assertNotIn("researcherProfile", text)
        self.assertNotIn("SENTINEL-researcher-email", text)
        self.assertNotIn("SENTINEL-user-id", text)
        self.assertNotIn("SENTINEL-researcher-handle", text)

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

    def test_a_failed_publication_leaves_no_partial_artifact(self):
        target = self.provenance_root / "v1" / provenance.source_key_component(
            "bugcrowd:auth-scope:pilot:atomic") / f"{RUN_ID}.json"

        def failing_link(*args, **kwargs):
            raise OSError("link failed")

        original = os.link
        os.link = failing_link
        try:
            with self.assertRaises(provenance.ProvenanceError):
                provenance.write(
                    self.provenance_root,
                    {"artifact_schema": provenance.PROVENANCE_SCHEMA},
                    source_key="bugcrowd:auth-scope:pilot:atomic",
                    run_id=RUN_ID,
                )
        finally:
            os.link = original

        self.assertFalse(target.exists())
        leftovers = list(target.parent.glob(".*"))
        self.assertEqual(leftovers, [])

    def test_publication_never_uses_an_overwriting_rename(self):
        """The no-clobber guarantee must be the syscall, not a prior check."""

        source = (ROOT / "provider_auth_retrieval_provenance.py").read_text()

        self.assertNotIn("os.replace(", source)
        self.assertIn("os.link(temporary, path)", source)

    def test_a_replace_that_would_clobber_is_never_reached(self):
        """Even with os.replace sabotaged, a published artifact survives."""

        source_key = "bugcrowd:auth-scope:pilot:noreplace"
        provenance.write(
            self.provenance_root,
            {"artifact_schema": provenance.PROVENANCE_SCHEMA, "marker": "first"},
            source_key=source_key, run_id=RUN_ID,
        )

        def forbidden_replace(*args, **kwargs):
            raise AssertionError("os.replace must never publish an artifact")

        original = os.replace
        os.replace = forbidden_replace
        try:
            with self.assertRaises(provenance.ProvenanceCollision):
                provenance.write(
                    self.provenance_root,
                    {"artifact_schema": provenance.PROVENANCE_SCHEMA,
                     "marker": "second"},
                    source_key=source_key, run_id=RUN_ID,
                )
        finally:
            os.replace = original

        target = provenance.artifact_path(
            self.provenance_root, source_key=source_key, run_id=RUN_ID)
        self.assertIn(b"first", target.read_bytes())
        self.assertNotIn(b"second", target.read_bytes())

    def test_a_writer_that_loses_the_race_never_overwrites(self):
        """The pre-check passes, then someone else publishes first."""

        source_key = "bugcrowd:auth-scope:pilot:race"
        target = provenance.artifact_path(
            self.provenance_root, source_key=source_key, run_id=RUN_ID)
        original = os.link
        published = {}

        def racing_link(source, destination, **kwargs):
            # Stand in for a second writer that won between our pre-check and
            # our own publication: the destination appears underneath us.
            if not published:
                published["done"] = True
                original(source, destination, **kwargs)
                Path(destination).chmod(0o600)
                Path(destination).write_bytes(b'{"marker":"winner"}')
            return original(source, destination, **kwargs)

        os.link = racing_link
        try:
            with self.assertRaises(provenance.ProvenanceCollision):
                provenance.write(
                    self.provenance_root,
                    {"artifact_schema": provenance.PROVENANCE_SCHEMA,
                     "marker": "loser"},
                    source_key=source_key, run_id=RUN_ID,
                )
        finally:
            os.link = original

        self.assertEqual(target.read_bytes(), b'{"marker":"winner"}')
        self.assertEqual(list(target.parent.glob(".*")), [])

    def test_a_racing_writer_with_identical_bytes_is_idempotent(self):
        source_key = "bugcrowd:auth-scope:pilot:race-same"
        document = {"artifact_schema": provenance.PROVENANCE_SCHEMA,
                    "marker": "same"}
        original = os.link
        state = {}

        def racing_link(source, destination, **kwargs):
            if not state:
                state["done"] = True
                original(source, destination, **kwargs)
            return original(source, destination, **kwargs)

        os.link = racing_link
        try:
            outcome, _path = provenance.write(
                self.provenance_root, document,
                source_key=source_key, run_id=RUN_ID,
            )
        finally:
            os.link = original

        self.assertEqual(outcome, provenance.WRITE_IDEMPOTENT)

    def test_a_symlink_at_the_artifact_path_is_refused_not_followed(self):
        source_key = "bugcrowd:auth-scope:pilot:symlink"
        target = provenance.artifact_path(
            self.provenance_root, source_key=source_key, run_id=RUN_ID)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        elsewhere = self.root / "elsewhere.json"
        elsewhere.write_text("{}", encoding="utf-8")
        target.symlink_to(elsewhere)

        with self.assertRaises(provenance.ProvenanceError):
            provenance.write(
                self.provenance_root,
                {"artifact_schema": provenance.PROVENANCE_SCHEMA},
                source_key=source_key, run_id=RUN_ID,
            )

        self.assertEqual(elsewhere.read_text(encoding="utf-8"), "{}")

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


class ProvenanceStateCollector(CollectorStub):
    """Returns a chosen provenance state per program, leaving the rest alone."""

    def __init__(self, states, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.states = dict(states)

    def collect_entry(self, entry, **kwargs):
        row = super().collect_entry(entry, **kwargs)
        state = self.states.get(entry["slug"])
        if state is not None:
            row["provenance"] = state
        return row


class ProvenanceTelemetryTests(CycleTestCase):
    """The bounded shadow state has to reach the operator.

    A provenance write that fails silently is a write that stops working
    silently: the observation still succeeds, so nothing else in the report
    moves. This histogram is the only place that difference is visible.
    """

    def cycle_with(self, states, *, outcomes=None, batch_size=4):
        slugs = sorted(states) or ["alpha"]
        collector = ProvenanceStateCollector(states, outcomes=outcomes)
        self.install(CatalogStub([catalog_document(list(slugs))]), collector)
        return self.run_cycle(batch_size=batch_size)

    def test_every_written_state_is_counted(self):
        report = self.cycle_with({"alpha": "WRITTEN", "beta": "WRITTEN"})

        self.assertEqual(report["provenance_state_counts"], {"WRITTEN": 2})
        self.assertEqual(report["observed_count"], 2)

    def test_idempotent_is_its_own_bucket(self):
        report = self.cycle_with(
            {"alpha": "WRITTEN", "beta": "IDEMPOTENT", "gamma": "IDEMPOTENT"})

        self.assertEqual(
            report["provenance_state_counts"],
            {"WRITTEN": 1, "IDEMPOTENT": 2},
        )

    def test_collision_and_failed_are_reported_and_kept_apart(self):
        report = self.cycle_with(
            {"alpha": "COLLISION", "beta": "FAILED", "gamma": "WRITTEN"})

        self.assertEqual(
            report["provenance_state_counts"],
            {"COLLISION": 1, "FAILED": 1, "WRITTEN": 1},
        )

    def test_a_provenance_failure_is_still_an_observation(self):
        """Fail-open, proven at the level that decides the cycle verdict."""

        report = self.cycle_with({"alpha": "FAILED", "beta": "COLLISION"})

        self.assertEqual(report["status"], cycle.STATUS_COMPLETE)
        self.assertEqual(report["observed_count"], 2)
        self.assertEqual(report["source_failed_count"], 0)
        self.assertEqual(report["source_failed_reason_counts"], {})

    def test_a_provenance_failure_mints_no_reason_code(self):
        report = self.cycle_with({"alpha": "FAILED"})

        for state in collector.PROVENANCE_STATES:
            self.assertNotIn(state, collector.REASON_CODES)
        self.assertNotIn(
            "FAILED", report["source_failed_reason_counts"])

    def test_the_default_is_the_not_requested_state(self):
        """The gate off: the collector never sets the key at all."""

        stub = CollectorStub()
        self.install(CatalogStub([catalog_document(["alpha", "beta"])]), stub)
        report = self.run_cycle(batch_size=2)

        self.assertEqual(
            report["provenance_state_counts"], {"NOT_REQUESTED": 2})

    def test_a_failing_program_still_reports_its_provenance_state(self):
        report = self.cycle_with(
            {"alpha": "WRITTEN", "beta": "FAILED"},
            outcomes={"beta": "SOURCE_FAILED"},
        )

        self.assertEqual(report["observed_count"], 1)
        self.assertEqual(report["source_failed_count"], 1)
        self.assertEqual(
            report["provenance_state_counts"], {"WRITTEN": 1, "FAILED": 1})

    def test_an_unreviewed_state_is_refused_rather_than_reported(self):
        stub = ProvenanceStateCollector({"alpha": "PROBABLY_FINE"})
        self.install(CatalogStub([catalog_document(["alpha"])]), stub)

        report = self.run_cycle(batch_size=1)

        # The cycle's own bounded failure, not a new string in a report an
        # operator reads as closed.
        self.assertEqual(report["reason_code"], "batch_aborted")
        self.assertNotIn("PROBABLY_FINE", json.dumps(report))

    def test_the_histogram_carries_no_program_identity(self):
        report = self.cycle_with({"alpha": "WRITTEN", "beta": "COLLISION"})
        rendered = json.dumps(report)

        self.assertNotIn("alpha", rendered)
        self.assertNotIn("beta", rendered)
        for key in report["provenance_state_counts"]:
            self.assertIn(key, collector.PROVENANCE_STATES)

    def test_the_states_reported_are_exactly_the_closed_set(self):
        self.assertEqual(
            collector.PROVENANCE_STATES,
            frozenset({"NOT_REQUESTED", "WRITTEN", "IDEMPOTENT",
                       "COLLISION", "FAILED"}),
        )


class TransportParseDistinctionTests(ProvenanceCollectorTestCase):
    """`null` has to say which question it is answering."""

    def observed(self, slug, scenario):
        self.scenario(slug, scenario)
        self.collect([watch_entry(slug)])
        return self.document_for(slug)["same_request_observed"]

    def test_a_parsed_report_says_so(self):
        observed = self.observed("parsed", sentinel_scenario())

        self.assertTrue(observed["transport_report_parsed"])
        self.assertEqual(observed["content_type"], OBSERVED_CONTENT_TYPE)
        self.assertEqual(observed["http_status"], 200)

    def test_an_absent_content_type_is_a_parsed_report_with_no_header(self):
        observed = self.observed(
            "absent", sentinel_scenario(content_type=""))

        # The measurement happened; the header was not there.
        self.assertTrue(observed["transport_report_parsed"])
        self.assertIsNone(observed["content_type"])
        self.assertEqual(observed["http_status"], 200)
        self.assertEqual(observed["redirect_count"], 0)

    def test_an_unreadable_report_says_nothing_was_measured(self):
        scenario = sentinel_scenario()
        # A status line curl could read, followed by a transfer report that
        # does not parse: the observation still succeeds, the measurement
        # does not.
        scenario["brief"]["write_out_override"] = "200\nnot-a-report\n"
        observed = self.observed("unreadable", scenario)

        self.assertFalse(observed["transport_report_parsed"])
        self.assertIsNone(observed["content_type"])
        self.assertIsNone(observed["http_status"])
        self.assertIsNone(observed["redirect_count"])
        self.assertIsNone(observed["final_url"])

    def test_the_two_nulls_are_distinguishable(self):
        absent = self.observed("d-absent", sentinel_scenario(content_type=""))
        broken = sentinel_scenario()
        broken["brief"]["write_out_override"] = "200\nx\n"
        unreadable = self.observed("d-broken", broken)

        self.assertIsNone(absent["content_type"])
        self.assertIsNone(unreadable["content_type"])
        self.assertNotEqual(absent["transport_report_parsed"],
                            unreadable["transport_report_parsed"])

    def test_the_flag_cannot_be_set_from_the_response_side(self):
        """A body claiming the field is parsed does not make it parsed."""

        brief = json.loads(json.dumps(SENTINEL_BRIEF))
        brief["report_parsed"] = True
        brief["transport_report_parsed"] = True
        scenario = sentinel_scenario(brief=brief)
        scenario["brief"]["write_out_override"] = "200\nnope\n"
        observed = self.observed("forged", scenario)

        self.assertFalse(observed["transport_report_parsed"])

    def test_build_defaults_to_not_parsed_when_the_flag_is_missing(self):
        body = json.dumps(SENTINEL_BRIEF).encode("utf-8")
        document = provenance.build(
            account_alias="pilot",
            body_bytes=body,
            current_record_id=CURRENT_UUID,
            fetched_at=FETCHED_AT,
            raw_response_sha256=hashlib.sha256(body).hexdigest(),
            run_id=RUN_ID,
            slug="defaults",
            source_key="bugcrowd:auth-scope:pilot:defaults",
            source_url="https://bugcrowd.com/engagements/defaults.json",
            transport={"http_status": 200},
        )

        self.assertFalse(
            document["same_request_observed"]["transport_report_parsed"])


# Every kind of value a provider could put where a schema name belongs.
HOSTILE_KEYS = (
    "alice@example.com",
    "api.internal.example.net",
    "3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "Some User Supplied String!",
    "1",
)


def poisoned(mapping):
    """The same object, plus one hostile key of every shape."""

    for key in HOSTILE_KEYS:
        mapping[key] = "SENTINEL-hostile-value"
    return mapping


def hostile_brief():
    """Hostile keys directly inside EVERY reviewed container, not below one.

    That placement is the point. A container-level allowlist survives hostile
    keys buried under an unreviewed child map and leaks them the moment they
    sit beside a reviewed field -- which is exactly where a provider would put
    a new map. The real `rewardRangeData` "1".."5" is kept alongside so the
    observed case never stops being covered.
    """

    nested = poisoned({"id": "SENTINEL-nested-id", "sortOrder": 1})
    target = poisoned({
        "category": "SENTINEL-category",
        "description": "SENTINEL-description",
        "engagementBriefTargetGroupTarget": nested,
        "id": "SENTINEL-target-id",
        "ipAddress": None,
        "name": "SENTINEL-target-name",
        "sortOrder": 1,
        "uri": None,
    })
    group = poisoned({
        "id": "SENTINEL-group-id",
        "inScope": True,
        "name": "SENTINEL-group-name",
        "targets": [target],
        # The real observed data-keyed map.
        "rewardRangeData": {
            level: {"min": 100} for level in ("1", "2", "3", "4", "5")
        },
    })
    return poisoned({
        "isLoggedIn": True,
        "data": poisoned({"scope": [group]}),
    })


REVIEWED_CONTAINER_LEVELS = (
    "",
    "data",
    "data.scope[]",
    "data.scope[].targets[]",
    "data.scope[].targets[].engagementBriefTargetGroupTarget",
)


class DynamicKeyContainmentTests(ProvenanceCollectorTestCase):
    """A provider-controlled mapping key is a value wearing a name.

    Two things this rule is deliberately not. It is not a judgement about how
    a key is spelled -- the observed brief defeats that on its own, since
    `rewardRangeData` is keyed "1".."5". And it is not a judgement about the
    neighbourhood a key sits in: being a sibling of a reviewed field earns a
    key nothing, because the provider chooses the siblings.
    """

    def shape(self, slug="hostile"):
        self.scenario(slug, sentinel_scenario(brief=hostile_brief()))
        self.collect([watch_entry(slug)])
        return self.document_for(slug)["locally_derived_document_shape"]

    def artifact_text(self, slug="hostile-text"):
        self.scenario(slug, sentinel_scenario(brief=hostile_brief()))
        self.collect([watch_entry(slug)])
        return self.artifact_for(slug).read_text()

    # ---------------------------------------------------------------- leaks

    def test_no_hostile_key_appears_literally_anywhere(self):
        text = self.artifact_text()

        for key in HOSTILE_KEYS:
            self.assertNotIn(f'"{key}"', text, f"literal key leaked: {key}")

    def test_the_fixture_really_reaches_every_reviewed_level(self):
        """Guards the guard: a mis-shaped fixture would prove nothing."""

        brief = hostile_brief()
        containers = {
            "": brief,
            "data": brief["data"],
            "data.scope[]": brief["data"]["scope"][0],
            "data.scope[].targets[]":
                brief["data"]["scope"][0]["targets"][0],
            "data.scope[].targets[].engagementBriefTargetGroupTarget":
                brief["data"]["scope"][0]["targets"][0][
                    "engagementBriefTargetGroupTarget"],
        }
        self.assertEqual(sorted(containers), sorted(REVIEWED_CONTAINER_LEVELS))
        for path, container in containers.items():
            for key in HOSTILE_KEYS:
                self.assertIn(key, container, f"{path} missing {key}")

    def test_an_email_like_key_is_collapsed_at_every_level(self):
        self.assertNotIn("alice@example.com", self.artifact_text())

    def test_a_hostname_like_key_is_collapsed_at_every_level(self):
        self.assertNotIn("api.internal.example.net", self.artifact_text())

    def test_a_uuid_like_key_is_collapsed_at_every_level(self):
        self.assertNotIn(
            "3f2504e0-4f89-11d3-9a0c-0305e82c3301", self.artifact_text())

    def test_an_arbitrary_user_string_key_is_collapsed_at_every_level(self):
        self.assertNotIn("Some User Supplied String!", self.artifact_text())

    def test_a_hostile_key_beside_a_reviewed_field_still_collapses(self):
        """The defect this pass exists to fix, stated as one assertion."""

        paths = {entry["path"] for entry in self.shape()["fields"]}

        self.assertIn("data.scope", paths)            # reviewed sibling kept
        self.assertIn("data.<dynamic>", paths)        # hostile sibling not
        self.assertNotIn("data.alice@example.com", paths)

    def test_the_summary_lists_leak_nothing_either(self):
        shape = self.shape()

        self.assertEqual(shape["top_level_keys"], ["<dynamic>", "data"])
        self.assertEqual(shape["data_keys"], ["<dynamic>", "scope"])

    # ------------------------------------------------- observed regression

    def test_the_reward_map_keys_are_collapsed(self):
        paths = {entry["path"] for entry in self.shape()["fields"]}

        for level in ("1", "2", "3", "4", "5"):
            self.assertNotIn(f"data.scope[].rewardRangeData.{level}", paths)

    def test_the_reward_container_name_is_unreviewed_at_the_pin(self):
        """It is read by nothing at 26400ba, so it is not a reviewed name."""

        paths = {entry["path"] for entry in self.shape()["fields"]}

        self.assertNotIn("data.scope[].rewardRangeData", paths)
        self.assertIn("data.scope[].<dynamic>", paths)

    # ------------------------------------------------ what is kept instead

    def test_reviewed_pairs_survive_at_every_level(self):
        paths = {entry["path"] for entry in self.shape()["fields"]}

        for path in (
            "data",
            "data.scope",
            "data.scope[].id",
            "data.scope[].inScope",
            "data.scope[].name",
            "data.scope[].targets",
            "data.scope[].targets[].category",
            "data.scope[].targets[].engagementBriefTargetGroupTarget",
            "data.scope[].targets[].engagementBriefTargetGroupTarget.id",
            "data.scope[].targets[].engagementBriefTargetGroupTarget.sortOrder",
            "data.scope[].targets[].ipAddress",
            "data.scope[].targets[].uri",
        ):
            self.assertIn(path, paths)

    def test_the_count_of_collapsed_keys_survives_at_every_level(self):
        fields = {entry["path"]: entry for entry in self.shape()["fields"]}

        # Root: five hostile keys plus `isLoggedIn`, which the pinned adapter
        # never reads. Under `data`: the five, since `scope` is reviewed. The
        # group also carries the real `rewardRangeData`, so six there too.
        self.assertEqual(fields["<dynamic>"]["dynamic_key_count"], 6)
        self.assertEqual(fields["data.<dynamic>"]["dynamic_key_count"], 5)
        self.assertEqual(
            fields["data.scope[].<dynamic>"]["dynamic_key_count"], 6)
        self.assertEqual(
            fields["data.scope[].targets[].<dynamic>"]["dynamic_key_count"], 5)
        self.assertEqual(
            fields["data.scope[].targets[]."
                   "engagementBriefTargetGroupTarget.<dynamic>"][
                       "dynamic_key_count"], 5)

    def test_a_kept_name_reports_no_dynamic_keys(self):
        fields = {entry["path"]: entry for entry in self.shape()["fields"]}

        self.assertEqual(fields["data"]["dynamic_key_count"], 0)
        self.assertEqual(fields["data.scope[].name"]["dynamic_key_count"], 0)

    def test_the_structural_kind_of_collapsed_entries_survives(self):
        fields = {entry["path"]: entry for entry in self.shape()["fields"]}

        self.assertEqual(
            fields["data.scope[].<dynamic>"]["structural_kinds"],
            ["object", "string"])

    def test_a_collapsed_entry_is_never_lexically_matched(self):
        fields = {entry["path"]: entry for entry in self.shape()["fields"]}

        for path, entry in fields.items():
            if "<dynamic>" in path:
                self.assertEqual(entry["name_matches"], [], path)

    # ------------------------------------------------------ the rule itself

    def test_the_artifact_declares_the_reviewed_pairs(self):
        containment = self.shape()["dynamic_key_containment"]

        self.assertEqual(containment["placeholder"], "<dynamic>")
        self.assertEqual(
            containment["rule"],
            "literal_iff_container_and_key_are_both_reviewed")
        self.assertEqual(
            containment["reviewed_keys"],
            {container: sorted(names) for container, names
             in provenance.REVIEWED_STRUCTURAL_KEYS.items()},
        )

    def test_the_allowlist_is_keyed_by_container_and_key(self):
        self.assertEqual(
            sorted(provenance.REVIEWED_STRUCTURAL_KEYS),
            sorted(REVIEWED_CONTAINER_LEVELS))
        for names in provenance.REVIEWED_STRUCTURAL_KEYS.values():
            self.assertNotIn(provenance.DYNAMIC_KEY_NAME, names)

    def test_every_reviewed_name_is_read_by_the_pinned_adapter(self):
        """The allowlist may not outgrow the pin it claims to come from."""

        adapter = (
            TOOLKIT_ROOT / "program-intelligence" / "bbprogram" / "providers"
            / "bugcrowd_auth.py"
        )
        source = adapter.read_text(encoding="utf-8")
        for names in provenance.REVIEWED_STRUCTURAL_KEYS.values():
            for name in names:
                self.assertIn(f'"{name}"', source, f"not named at the pin: {name}")

    def test_containment_is_a_registry_not_a_spelling_rule(self):
        source = (ROOT / "provider_auth_retrieval_provenance.py").read_text()

        # If a future edit reaches for a lexical test, this is the tripwire.
        for banned in ("isidentifier", "isdigit", "isalnum", "str.isalpha"):
            self.assertNotIn(banned, source)

    def test_a_key_spelling_the_placeholder_is_treated_as_dynamic(self):
        brief = json.loads(json.dumps(SENTINEL_BRIEF))
        brief["<dynamic>"] = {"x": 1}
        self.scenario("placeholder", sentinel_scenario(brief=brief))
        self.collect([watch_entry("placeholder")])
        fields = {
            entry["path"]: entry
            for entry in self.document_for("placeholder")[
                "locally_derived_document_shape"]["fields"]
        }

        # It is not in any allowlist, so it collapses like anything else and
        # one recorded name never means two things.
        self.assertGreaterEqual(fields["<dynamic>"]["dynamic_key_count"], 1)

    def test_the_no_values_claim_still_holds_on_a_hostile_document(self):
        text = self.artifact_text()

        self.assertNotIn(SENTINEL_PREFIX, text)
        self.assertIn('"values_persisted":false', text.replace(", ", ","))


class DocumentShapeContractTests(ProvenanceCollectorTestCase):
    """Two artifacts whose key names mean different things must say so."""

    def test_the_shape_declares_its_contract(self):
        self.scenario("declared", sentinel_scenario())
        self.collect([watch_entry("declared")])
        shape = self.document_for("declared")["locally_derived_document_shape"]

        self.assertEqual(shape["contract"], "bugcrowd-document-shape-v2")
        self.assertEqual(
            shape["contract"], provenance.DOCUMENT_SHAPE_CONTRACT)

    def test_the_envelope_version_is_unchanged(self):
        """The envelope's field meanings did not change, so its name did not."""

        self.assertEqual(
            provenance.PROVENANCE_SCHEMA, "bugcrowd-retrieval-provenance-v1")

    def test_the_path_generation_is_unchanged(self):
        """Splitting the path would allow two artifacts for one retrieval."""

        path = provenance.artifact_path(
            "/tmp/x", source_key="bugcrowd:auth-scope:pilot:p", run_id=RUN_ID)

        self.assertEqual(Path(path).parts[-3], "v1")

    def test_the_declaration_is_positive_not_an_absence(self):
        """A reader must not have to notice a missing field to date this."""

        self.scenario("positive", sentinel_scenario())
        self.collect([watch_entry("positive")])
        document = self.document_for("positive")

        # One key, present, naming the semantics -- readable without knowing
        # which fields a previous revision happened to omit.
        self.assertIn(
            "contract", document["locally_derived_document_shape"])
        self.assertTrue(
            document["locally_derived_document_shape"]["contract"])


class ByteBoundaryTests(ProvenanceCollectorTestCase):
    """One definition of B, three independent computations of SHA256(B)."""

    def test_the_three_digests_agree_for_one_run(self):
        self.scenario("bytes", sentinel_scenario())
        row = self.collect([watch_entry("bytes")])["entries"][0]
        self.assertEqual(row["status"], "OBSERVED")

        artifact = self.document_for("bytes")
        provenance_digest = artifact["binding"]["raw_response_sha256"]

        # 1. the collector's own validation digest, reported per entry
        self.assertEqual(row["raw_sha256"], provenance_digest)

        # 2. the Observation Store receipt, written by the toolkit helper
        receipts = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in self.store_root.rglob("*.json")
        ]
        bindings = [
            document["observation_binding"]["raw_sha256"]
            for document in receipts
            if isinstance(document, dict) and "observation_binding" in document
        ]
        self.assertTrue(bindings, "no receipt carried an observation binding")
        for binding in bindings:
            self.assertEqual(binding, provenance_digest)

        # 3. and all of them equal SHA256 of the bytes as delivered
        body = json.dumps(SENTINEL_BRIEF).encode("utf-8")
        self.assertEqual(hashlib.sha256(body).hexdigest(), provenance_digest)

    def test_the_byte_count_is_taken_from_the_same_bytes(self):
        self.scenario("bytecount", sentinel_scenario())
        row = self.collect([watch_entry("bytecount")])["entries"][0]
        artifact = self.document_for("bytecount")

        self.assertEqual(
            artifact["same_request_observed"]["decoded_response_bytes"],
            row["byte_count"],
        )

    def test_the_fetch_never_negotiates_a_content_encoding(self):
        """`B` is not claimed to be decompressed, because nothing compresses."""

        self.scenario("encoding", sentinel_scenario())
        self.collect([watch_entry("encoding")])

        for argv in requested_argvs(self.root):
            self.assertNotIn("--compressed", argv)
            self.assertNotIn("Accept-Encoding", " ".join(argv))


if __name__ == "__main__":
    unittest.main()
