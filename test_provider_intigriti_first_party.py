#!/usr/bin/env python3

"""Offline tests for the first-party Intigriti shadow source (2A-2e.1).

Zero network: every response is a fixture and the transport is injected.
"""

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import provider_intigriti_first_party as source  # noqa: E402


UUID_A = "0083a5bf-e54f-4f79-a972-12a795272c8b"
UUID_B = "11111111-2222-3333-4444-555555555555"


def hit(program_id=UUID_A, handle="acme", company="Acme", updated=1781000000,
        status=3, confidentiality=4, tac=False, mfa=False):
    return {
        "companyHandle": company,
        "companyName": "Acme Inc",
        "confidentialityLevel": confidentiality,
        "createdAt": 1700000000,
        "handle": handle,
        "lastSubmissionAt": 1781000000,
        "lastUpdatedAt": updated,
        "maxBounty": {"value": 5000},
        "minBounty": {"value": 50},
        "name": "Acme Program",
        "objectID": program_id,
        "programId": program_id,
        "programType": "Bug bounty program",
        "status": status,
        "tacRequired": tac,
        "twoFactorRequired": mfa,
    }


def catalog_body(hits=None, pages=1, index=source.CATALOG_INDEX):
    hits = [hit()] if hits is None else hits
    return {
        "results": [
            {
                "hits": hits,
                "hitsPerPage": 1000,
                "index": index,
                "nbHits": len(hits),
                "nbPages": pages,
                "page": 0,
            }
        ]
    }


def asset(name="https://a.example.com", type_id=1, tier_id=2):
    return {
        "bountyTierId": tier_id,
        "companyAssetId": "c1",
        "description": "",
        "discriminator": "asset",
        "id": "a1",
        "name": name,
        "typeId": type_id,
    }


def scope_body(assets=None, revisions=None, created=1781543359):
    assets = [asset()] if assets is None else assets
    collection = revisions if revisions is not None else [
        {"content": {"assetsAndGroups": assets}, "createdAt": created}
    ]
    return {"assetsCollection": collection, "companyHandle": "Acme",
            "handle": "acme", "name": "Acme Program"}


class Transport:
    def __init__(self, status=200, payload=None, raises=None):
        self.status = status
        self.payload = payload
        self.raises = raises
        self.calls = []

    def __call__(self, url, *, body=None, timeout=None, maximum=None):
        self.calls.append({"url": url, "body": body, "maximum": maximum})
        if self.raises is not None:
            raise self.raises
        return self.status, self.payload


def transport_for(document, status=200):
    return Transport(status=status, payload=json.dumps(document).encode("utf-8"))


class CatalogTestCase(unittest.TestCase):
    def test_a_valid_catalog_becomes_a_bounded_artifact(self):
        artifact = source.fetch_catalog(transport=transport_for(catalog_body()))
        self.assertEqual(sorted(artifact), sorted(source.CATALOG_FIELDS))
        self.assertEqual(artifact["total_program_count"], 1)
        row = artifact["programs"][0]
        self.assertEqual(sorted(row), sorted(source.CATALOG_PROGRAM_FIELDS))
        self.assertEqual(row["status"], "open")
        self.assertEqual(row["confidentiality_level"], "public")
        self.assertEqual(row["program_id"], UUID_A)
        self.assertEqual(row["last_updated_at"], 1781000000)

    def test_an_http_failure_is_a_failure_not_an_empty_catalog(self):
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(transport=transport_for(catalog_body(), status=503))
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(transport=Transport(raises=OSError("down")))

    def test_malformed_catalog_json_is_refused(self):
        for payload in (b"{not json", b"[]", b"null", b'{"results": []}',
                        b'{"results": [1]}', b'{"results": [{}, {}]}'):
            with self.subTest(payload=payload):
                with self.assertRaises(source.IntigritiSourceError):
                    source.fetch_catalog(transport=Transport(payload=payload))

    def test_schema_drift_is_refused_rather_than_guessed(self):
        drifted = catalog_body([{k: v for k, v in hit().items()
                                 if k != "programId"}])
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(transport=transport_for(drifted))
        no_stamp = catalog_body([{k: v for k, v in hit().items()
                                  if k != "lastUpdatedAt"}])
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(transport=transport_for(no_stamp))
        wrong_index = catalog_body(index="programs_staging")
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(transport=transport_for(wrong_index))

    def test_an_out_of_range_enumeration_is_refused(self):
        for field, value in (("status", 99), ("confidentialityLevel", 99)):
            with self.subTest(field=field):
                bad = hit()
                bad[field] = value
                with self.assertRaises(source.IntigritiSourceError):
                    source.fetch_catalog(transport=transport_for(catalog_body([bad])))

    def test_a_duplicate_program_identity_is_refused(self):
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(
                transport=transport_for(catalog_body([hit(), hit()]))
            )

    def test_a_partial_catalog_is_refused(self):
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(
                transport=transport_for(catalog_body(pages=4))
            )

    def test_the_digest_is_deterministic_and_order_independent(self):
        one = source.build_catalog(
            catalog_body([hit(UUID_A), hit(UUID_B, handle="beta")])
        )
        two = source.build_catalog(
            catalog_body([hit(UUID_B, handle="beta"), hit(UUID_A)])
        )
        self.assertEqual(one["semantic_sha256"], two["semantic_sha256"])
        self.assertEqual(
            [row["program_id"] for row in one["programs"]], sorted([UUID_A, UUID_B])
        )

    def test_the_digest_moves_when_the_provider_moves(self):
        before = source.build_catalog(catalog_body([hit(updated=1)]))
        after = source.build_catalog(catalog_body([hit(updated=2)]))
        self.assertNotEqual(before["semantic_sha256"], after["semantic_sha256"])

    def test_the_artifact_carries_no_wall_clock_of_ours(self):
        blob = json.dumps(source.build_catalog(catalog_body()))
        for forbidden in ("fetched_at", "observed_at", "collected_at",
                          "checked_at", "generated_at"):
            self.assertNotIn(forbidden, blob)

    def test_a_program_identity_that_is_not_a_uuid_is_refused(self):
        with self.assertRaises(source.IntigritiSourceError):
            source.build_catalog(catalog_body([hit("not-a-uuid")]))


class ScopeTestCase(unittest.TestCase):
    def build(self, document):
        return source.build_scope(
            document, program_id=UUID_A, company_handle="Acme", handle="acme"
        )

    def test_a_valid_scope_becomes_a_bounded_artifact(self):
        artifact = self.build(scope_body())
        self.assertEqual(sorted(artifact), sorted(source.SCOPE_FIELDS))
        self.assertEqual(len(artifact["assets"]), 1)
        self.assertEqual(sorted(artifact["assets"][0]),
                         sorted(source.SCOPE_ASSET_FIELDS))
        self.assertEqual(artifact["assets"][0]["provider_asset_type"], "url")
        self.assertEqual(artifact["assets"][0]["scope_status"], "in_scope")
        self.assertEqual(artifact["rejected_asset_counts"], {})
        self.assertEqual(artifact["revision_created_at"], 1781543359)

    def test_the_out_of_scope_tier_is_the_provider_s_own(self):
        artifact = self.build(scope_body([asset(tier_id=5)]))
        self.assertEqual(artifact["assets"][0]["scope_status"], "out_of_scope")

    def test_in_and_out_of_scope_are_both_preserved(self):
        artifact = self.build(scope_body([
            asset("https://in.example.com", tier_id=2),
            asset("https://out.example.com", tier_id=5),
        ]))
        statuses = {a["raw_value"]: a["scope_status"] for a in artifact["assets"]}
        self.assertEqual(statuses["https://in.example.com"], "in_scope")
        self.assertEqual(statuses["https://out.example.com"], "out_of_scope")

    def test_a_status_change_alone_moves_the_digest(self):
        """The public event layer loses this; the shadow artifact must not."""

        before = self.build(scope_body([asset(tier_id=2)]))
        after = self.build(scope_body([asset(tier_id=5)]))
        self.assertNotEqual(before["semantic_sha256"], after["semantic_sha256"])
        self.assertEqual(
            [a["raw_value"] for a in before["assets"]],
            [a["raw_value"] for a in after["assets"]],
        )

    def test_an_empty_but_valid_scope_is_a_success(self):
        artifact = self.build(scope_body([]))
        self.assertEqual(artifact["assets"], [])
        self.assertEqual(artifact["rejected_asset_counts"], {})

    def test_an_empty_scope_differs_from_a_failure(self):
        empty = self.build(scope_body([]))
        self.assertIsInstance(empty, dict)
        with self.assertRaises(source.IntigritiSourceError):
            self.build({"assetsCollection": []})
        with self.assertRaises(source.IntigritiSourceError):
            self.build({})

    def test_one_malformed_target_is_dropped_and_counted_not_repaired(self):
        artifact = self.build(scope_body([
            asset("https://good.example.com"),
            asset("bad\x00value"),
            asset(name=None),
            asset("https://x.example.com", type_id=99),
            asset("https://y.example.com", tier_id=99),
        ]))
        self.assertEqual(len(artifact["assets"]), 1)
        self.assertEqual(
            artifact["rejected_asset_counts"],
            {
                source.REJECT_CONTROL_CHARACTERS: 1,
                source.REJECT_MISSING_FIELD: 1,
                source.REJECT_UNKNOWN_TIER: 1,
                source.REJECT_UNKNOWN_TYPE: 1,
            },
        )
        blob = json.dumps(artifact)
        self.assertNotIn("badvalue", blob)
        self.assertNotIn("bad value", blob)
        self.assertNotIn("\\u0000", blob)

    def test_every_rejection_reason_is_from_the_closed_set(self):
        artifact = self.build(scope_body([asset(name=""), asset("x" * 2000)]))
        for reason in artifact["rejected_asset_counts"]:
            self.assertIn(reason, source.REJECT_REASONS)

    def test_a_malformed_document_fails_the_whole_program(self):
        for document in (
            {"assetsCollection": [{"createdAt": 1}]},
            {"assetsCollection": [{"content": {}, "createdAt": 1}]},
            {"assetsCollection": [{"content": {"assetsAndGroups": {}},
                                   "createdAt": 1}]},
            {"assetsCollection": [{"content": {"assetsAndGroups": [asset()]},
                                   "createdAt": "yesterday"}]},
        ):
            with self.subTest(document=document):
                with self.assertRaises(source.IntigritiSourceError):
                    self.build(document)

    def test_a_duplicate_target_is_collapsed_when_it_agrees(self):
        artifact = self.build(scope_body([asset(), asset()]))
        self.assertEqual(len(artifact["assets"]), 1)

    def test_a_target_claimed_both_in_and_out_fails_the_program(self):
        with self.assertRaises(source.IntigritiSourceError):
            self.build(scope_body([asset(tier_id=2), asset(tier_id=5)]))

    def test_the_newest_revision_wins_and_the_history_is_counted(self):
        artifact = self.build(scope_body(revisions=[
            {"content": {"assetsAndGroups": [asset("https://old.example.com")]},
             "createdAt": 100},
            {"content": {"assetsAndGroups": [asset("https://new.example.com")]},
             "createdAt": 900},
            {"content": {"assetsAndGroups": [asset("https://mid.example.com")]},
             "createdAt": 500},
        ]))
        self.assertEqual(
            [a["raw_value"] for a in artifact["assets"]],
            ["https://new.example.com"],
        )
        self.assertEqual(artifact["revision_count"], 3)
        self.assertEqual(artifact["revision_created_at"], 900)

    def test_grouped_assets_are_flattened(self):
        grouped = {"assets": [asset("https://one.example.com"),
                              asset("https://two.example.com")]}
        artifact = self.build(scope_body([grouped, asset("https://three.example.com")]))
        self.assertEqual(len(artifact["assets"]), 3)

    def test_scope_ordering_is_deterministic(self):
        rows = [asset("https://b.example.com"), asset("https://a.example.com"),
                asset("*.c.example.com", type_id=7)]
        one = self.build(scope_body(rows))
        two = self.build(scope_body(list(reversed(rows))))
        self.assertEqual(one["semantic_sha256"], two["semantic_sha256"])


class TransportSafetyTestCase(unittest.TestCase):
    def test_the_host_allowlist_is_static_and_closed(self):
        self.assertEqual(
            sorted(source.ALLOWED_HOSTS),
            ["aazuksyar4-dsn.algolia.net", "app.intigriti.com"],
        )
        for url in ("https://evil.example.com/x", "http://app.intigriti.com/x",
                    "https://app.intigriti.com.evil.example.com/x"):
            with self.subTest(url=url):
                with self.assertRaises(source.IntigritiSourceError):
                    source._assert_allowed(url)
        source._assert_allowed(source.CATALOG_URL)
        source._assert_allowed(source.program_url("Acme", "acme"))

    def test_a_handle_cannot_introduce_a_path_or_a_host(self):
        for company, handle in (("Acme/../..", "acme"), ("Acme", "acme/../x"),
                                ("Acme", "acme?x=1"), ("", "acme"),
                                ("Acme", "a" * 200), (None, "acme")):
            with self.subTest(company=company, handle=handle):
                with self.assertRaises(source.IntigritiSourceError):
                    source.program_url(company, handle)

    def test_asset_values_are_data_and_are_never_fetched(self):
        artifact = source.build_scope(
            scope_body([asset("https://attacker.example.com/pwn")]),
            program_id=UUID_A, company_handle="Acme", handle="acme",
        )
        self.assertEqual(
            artifact["assets"][0]["raw_value"], "https://attacker.example.com/pwn"
        )
        text = (ROOT / "provider_intigriti_first_party.py").read_text(
            encoding="utf-8"
        )
        # Exactly one place opens a connection, and it checks the host first.
        self.assertEqual(text.count("opener.open("), 1)
        self.assertIn("_assert_allowed(url)", text)

    def test_a_redirect_is_refused(self):
        self.assertIsNone(
            source._NoRedirect().redirect_request(None, None, 302, "Found", {}, "x")
        )

    def test_response_size_bounds_are_enforced(self):
        big = b"x" * (source.MAX_CATALOG_BYTES + 1)
        with self.assertRaises(source.IntigritiSourceError):
            source._read_json(200, big, maximum=source.MAX_CATALOG_BYTES,
                              label="catalog")
        with self.assertRaises(source.IntigritiSourceError):
            source.fetch_catalog(
                transport=Transport(payload=json.dumps(catalog_body()).encode()
                                    + b" " * source.MAX_CATALOG_BYTES)
            )

    def test_no_credential_of_any_kind_is_used(self):
        text = (ROOT / "provider_intigriti_first_party.py").read_text(
            encoding="utf-8"
        )
        # Credential *mechanisms*, not the English word: the docstring says the
        # registered class is invisible "without a session", which is the point.
        for forbidden in ("Authorization", "Cookie", "cookie", "Bearer",
                          "password", "api_key", "CookieJar", "HTTPCookie",
                          "Researcher API"):
            self.assertNotIn(forbidden, text)
        self.assertNotIn("http.cookiejar", text)

    def test_the_transport_asks_for_exactly_one_catalog_page(self):
        transport = transport_for(catalog_body())
        source.fetch_catalog(transport=transport)
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(transport.calls[0]["body"]["requests"][0]["page"], 0)
        self.assertEqual(
            transport.calls[0]["body"]["requests"][0]["indexName"],
            source.CATALOG_INDEX,
        )


class RefreshCandidateTestCase(unittest.TestCase):
    """A prioritization signal, deliberately not a correctness boundary."""

    def catalog(self, rows):
        return source.build_catalog(catalog_body(rows))

    def test_the_stamp_is_documented_as_a_candidate_not_an_oracle(self):
        text = (ROOT / "provider_intigriti_first_party.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("not yet an oracle", text)
        self.assertIn("prioritize", text)
        self.assertTrue(hasattr(source, "refresh_candidates"))
        self.assertFalse(hasattr(source, "changed_programs"))

    def test_only_moved_programs_are_prioritized(self):
        before = self.catalog([hit(UUID_A, updated=1), hit(UUID_B, handle="b", updated=1)])
        after = self.catalog([hit(UUID_A, updated=1), hit(UUID_B, handle="b", updated=2)])
        verdict = source.refresh_candidates(before, after)
        self.assertEqual(verdict["updated"], [UUID_B])
        self.assertEqual(verdict["refresh_required"], [UUID_B])
        self.assertEqual(verdict["appeared"], [])
        self.assertEqual(verdict["disappeared"], [])

    def test_an_unchanged_catalog_needs_no_fetches_at_all(self):
        catalog = self.catalog([hit(UUID_A), hit(UUID_B, handle="b")])
        self.assertEqual(
            source.refresh_candidates(catalog, catalog)["refresh_required"], []
        )

    def test_a_new_program_needs_a_fetch_and_a_gone_one_does_not(self):
        before = self.catalog([hit(UUID_A)])
        after = self.catalog([hit(UUID_B, handle="b")])
        verdict = source.refresh_candidates(before, after)
        self.assertEqual(verdict["appeared"], [UUID_B])
        self.assertEqual(verdict["disappeared"], [UUID_A])
        self.assertEqual(verdict["refresh_required"], [UUID_B])

    def test_the_first_catalog_asks_for_everything(self):
        catalog = self.catalog([hit(UUID_A), hit(UUID_B, handle="b")])
        self.assertEqual(
            source.refresh_candidates(None, catalog)["refresh_required"],
            sorted([UUID_A, UUID_B]),
        )


class ShadowBoundaryTestCase(unittest.TestCase):
    def test_the_module_cannot_accept_publish_or_send_anything(self):
        text = (ROOT / "provider_intigriti_first_party.py").read_text(
            encoding="utf-8"
        )
        for forbidden in ("telegram", "Telegram", "send_message", "accept_receipt",
                          "accepted_root", "provider_observation", "provider_shadow",
                          "PROGRAM_REMOVED"):
            self.assertNotIn(forbidden, text)
        # The mirror is named in prose as context; it is never a data source.
        for forbidden in ("bounty-targets", "githubusercontent", "raw.github"):
            self.assertNotIn(forbidden, text)

    def test_the_source_identity_is_first_party_and_named_as_such(self):
        artifact = source.build_catalog(catalog_body())
        self.assertEqual(artifact["provider"], "intigriti")
        self.assertEqual(artifact["source"], "intigriti-anonymous")


class ContextIdentityTestCase(unittest.TestCase):
    """One provider, two observation contexts, one program identity."""

    def test_the_program_key_is_the_providers_uuid_and_carries_no_context(self):
        self.assertEqual(
            source.canonical_program_key(UUID_A), f"intigriti:{UUID_A}"
        )
        for bad in ("not-a-uuid", "", None, UUID_A.upper()):
            with self.subTest(bad=bad):
                with self.assertRaises(source.IntigritiSourceError):
                    source.canonical_program_key(bad)

    def test_the_key_matches_the_identity_the_mirror_already_uses(self):
        self.assertTrue(source.canonical_program_key(UUID_A).startswith("intigriti:"))
        self.assertEqual(
            source.canonical_program_key(UUID_A).split(":", 1)[1], UUID_A
        )

    def test_source_identity_names_the_context_not_a_provider_class(self):
        self.assertEqual(
            source.source_id(source.CONTEXT_ANONYMOUS), "intigriti:anonymous"
        )
        self.assertEqual(
            source.source_id(source.CONTEXT_ACCOUNT, account_alias="acme"),
            "intigriti:account:acme",
        )
        for name in (source.SOURCE, source.CONTEXT_ANONYMOUS,
                     source.CONTEXT_ACCOUNT):
            for provider_class in source.CONFIDENTIALITY[1:]:
                self.assertNotEqual(name, provider_class)

    def test_a_context_cannot_borrow_the_others_shape(self):
        with self.assertRaises(source.IntigritiSourceError):
            source.source_id(source.CONTEXT_ANONYMOUS, account_alias="acme")
        with self.assertRaises(source.IntigritiSourceError):
            source.source_id(source.CONTEXT_ACCOUNT)
        with self.assertRaises(source.IntigritiSourceError):
            source.source_id("public")

    def test_the_account_never_enters_the_program_identity(self):
        key = source.canonical_program_key(UUID_A)
        for forbidden in ("account", "anonymous", "acme", "registered"):
            self.assertNotIn(forbidden, key)


class TwoAxesTestCase(unittest.TestCase):
    """Observation context and confidentiality level are independent."""

    def test_the_anonymous_catalog_is_not_a_public_class_catalog(self):
        artifact = source.build_catalog(catalog_body([
            hit(UUID_A, confidentiality=4),
            hit(UUID_B, handle="beta", confidentiality=2),
        ]))
        levels = {row["confidentiality_level"] for row in artifact["programs"]}
        self.assertEqual(levels, {"public", "application"})
        # ...and the source is named after the context, not either class.
        self.assertEqual(artifact["source"], "intigriti-anonymous")

    def test_every_provider_class_can_be_carried_without_inference(self):
        for index, name in enumerate(source.CONFIDENTIALITY):
            if index == 0:
                continue
            with self.subTest(level=name):
                artifact = source.build_catalog(
                    catalog_body([hit(confidentiality=index)])
                )
                self.assertEqual(
                    artifact["programs"][0]["confidentiality_level"], name
                )

    def test_presence_and_confidentiality_never_touch_each_other(self):
        text = (ROOT / "provider_intigriti_first_party.py").read_text(
            encoding="utf-8"
        )
        for name in source.PRESENCES:
            for provider_class in ("PUBLIC", "APPLICATION", "REGISTERED",
                                   "INVITEONLY"):
                self.assertNotIn(provider_class, name)
        self.assertNotIn("confidentiality", text[text.index("def classify_presence"):])


class PresenceTestCase(unittest.TestCase):
    def classify(self, key, anonymous, account,
                 anonymous_health=source.HEALTH_OK,
                 account_health=source.HEALTH_OK):
        return source.classify_presence(
            key, anonymous_keys=set(anonymous), account_keys=set(account),
            anonymous_health=anonymous_health, account_health=account_health,
        )

    def test_both_contexts_holding_it_needs_no_health_argument(self):
        self.assertEqual(
            self.classify("k", ["k"], ["k"],
                          anonymous_health=source.HEALTH_UNUSABLE),
            source.PRESENCE_BOTH,
        )

    def test_a_failed_anonymous_view_yields_no_account_only_inference(self):
        self.assertEqual(
            self.classify("k", [], ["k"]), source.PRESENCE_ACCOUNT_ONLY
        )
        self.assertEqual(
            self.classify("k", [], ["k"],
                          anonymous_health=source.HEALTH_UNUSABLE),
            source.PRESENCE_UNRESOLVED,
        )

    def test_a_failed_account_view_yields_no_anon_only_inference(self):
        self.assertEqual(
            self.classify("k", ["k"], []), source.PRESENCE_ANON_ONLY
        )
        self.assertEqual(
            self.classify("k", ["k"], [], account_health=source.HEALTH_UNUSABLE),
            source.PRESENCE_UNRESOLVED,
        )

    def test_account_only_does_not_imply_the_registered_class(self):
        """The two axes answer different questions and must not be swapped."""

        key = source.canonical_program_key(UUID_A)
        presence = self.classify(key, [], [key])
        self.assertEqual(presence, source.PRESENCE_ACCOUNT_ONLY)
        # An ACCOUNT_ONLY programme may carry any class the provider assigned.
        for index in range(1, len(source.CONFIDENTIALITY)):
            artifact = source.build_catalog(
                catalog_body([hit(confidentiality=index)])
            )
            self.assertIn(
                artifact["programs"][0]["confidentiality_level"],
                source.CONFIDENTIALITY,
            )

    def test_the_registered_class_does_not_imply_account_only(self):
        key = source.canonical_program_key(UUID_A)
        artifact = source.build_catalog(catalog_body([hit(confidentiality=3)]))
        self.assertEqual(
            artifact["programs"][0]["confidentiality_level"],
            source.REGISTERED_CONFIDENTIALITY,
        )
        # Seen by both contexts, it is ANON_AND_ACCOUNT regardless of class.
        self.assertEqual(
            self.classify(key, [key], [key]), source.PRESENCE_BOTH
        )

    def test_presence_never_says_private_or_invite_only(self):
        text = (ROOT / "provider_intigriti_first_party.py").read_text(
            encoding="utf-8"
        )
        for name in source.PRESENCES:
            for forbidden in ("PRIVATE", "INVITE", "CONFIDENTIAL"):
                self.assertNotIn(forbidden, name)
        self.assertNotIn("invite_only", text)
        self.assertNotIn("PRIVATE_PROGRAM", text)

    def test_the_evidence_claim_about_registered_stays_narrow(self):
        """Declared class, absent from this view.  Nothing further."""

        self.assertIn("registered", source.CONFIDENTIALITY)
        artifact = source.build_catalog(catalog_body([hit(confidentiality=4)]))
        self.assertNotIn(
            source.REGISTERED_CONFIDENTIALITY,
            {row["confidentiality_level"] for row in artifact["programs"]},
        )


if __name__ == "__main__":
    unittest.main()
