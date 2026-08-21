#!/usr/bin/env python3

"""Proofs for the HackenProof authenticated first-party adapter (slice 1).

The load-bearing distinction is between an unknown asset and an unknown scope.
The first must cost one target's classification; the second must cost the whole
programme.  Most of what follows exists to pin that line down.
"""

import copy
import json
import os
import pathlib
import re
import stat
import tempfile
import unittest

import provider_hackenproof_first_party as source

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures" / "hackenproof"

# Written as an escape, never as a literal, so this file stays readable text.
CONTROL = "\x01"


def load(slug):
    with open(FIXTURES / f"{slug}.json", "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def by_target(program):
    return {record["raw_target"]: record for record in program["records"]}


class CapturedScope(unittest.TestCase):
    """The three authenticated responses captured in the bounded proof."""

    def test_coin98_in_and_out_of_scope_are_explicit(self):
        program = source.build_program(load("coin98"))
        records = by_target(program)
        self.assertEqual(program["provider"], "hackenproof")
        self.assertEqual(program["provider_program_key"], "coin98")
        self.assertEqual(len(records), 7)
        for target in (
            "https://apps.apple.com/us/app/coin98-wallet/id1561969966",
            "https://play.google.com/store/apps/details"
            "?id=coin98.crypto.finance.media&pli=1",
            "https://chrome.coin98.com",
        ):
            self.assertEqual(records[target]["scope_status"], "in_scope", target)
        for target in (
            "*.coin98.com",
            "search.coin98.com",
            "blog.coin98.com",
            "campaign.coin98.com",
        ):
            self.assertEqual(records[target]["scope_status"], "out_of_scope", target)

    def test_wildcard_keeps_its_own_type(self):
        records = by_target(source.build_program(load("coin98")))
        self.assertEqual(records["*.coin98.com"]["asset_type"], "wildcard")
        self.assertEqual(records["search.coin98.com"]["asset_type"], "host")

    def test_url_shapes_do_not_become_hosts(self):
        records = by_target(source.build_program(load("myetherwallet")))
        self.assertEqual(
            records["https://github.com/MyEtherWallet/MyEtherWallet/tree/feat/v7"][
                "asset_type"
            ],
            "url",
        )
        self.assertEqual(records["app.myetherwallet.com"]["asset_type"], "host")
        # Scheme-less: URL-shaped, but the reviewed URL canonicalization refuses
        # it and prepending https would invent a fact the provider never stated.
        self.assertEqual(
            records["www.myetherwallet.com/wallet/access"]["asset_type"], "unknown"
        )
        self.assertEqual(
            records["www.myetherwallet.com/wallet/access"]["raw_target"],
            "www.myetherwallet.com/wallet/access",
        )

    def test_store_locators_become_mobile_apps(self):
        records = by_target(source.build_program(load("coin98")))
        self.assertEqual(
            records["https://apps.apple.com/us/app/coin98-wallet/id1561969966"][
                "asset_type"
            ],
            "mobile_app",
        )
        self.assertEqual(
            records[
                "https://play.google.com/store/apps/details"
                "?id=coin98.crypto.finance.media&pli=1"
            ]["asset_type"],
            "mobile_app",
        )

    def test_smart_contract_subtrees_stay_urls_not_repositories(self):
        # Corrected after inspecting the toolkit's repository canonicalization:
        # it keeps <owner>/<repo> and nothing deeper, so calling a /tree/ target
        # a repository would drop the very path that separates the in-scope
        # directory from the out-of-scope one inside the same repository.
        program = source.build_program(load("impermax-finance-smart-contracts"))
        records = by_target(program)
        self.assertEqual(len(records), 2)
        for record in records.values():
            self.assertEqual(record["asset_type"], "url")
        self.assertNotIn(
            "smart_contract", {r["asset_type"] for r in program["records"]}
        )
        self.assertEqual(
            source.classify_target(
                "Smart Contract", "https://github.com/Impermax-Finance/lending-vault"
            ),
            "repository",
        )
        self.assertEqual(
            records["https://github.com/Impermax-Finance/lending-vault/tree/main"][
                "scope_status"
            ],
            "in_scope",
        )
        self.assertEqual(
            records[
                "https://github.com/Impermax-Finance/lending-vault/tree/main/"
                "contracts/test"
            ]["scope_status"],
            "out_of_scope",
        )

    def test_free_prose_target_is_unknown_and_never_a_host(self):
        records = by_target(source.build_program(load("myetherwallet")))
        for target in ("IOS App MEW wallet", "Android App MEW wallet"):
            self.assertEqual(records[target]["asset_type"], "unknown", target)
            self.assertNotEqual(records[target]["asset_type"], "host")
            self.assertEqual(records[target]["raw_target"], target)

    def test_description_is_preserved_but_never_promoted(self):
        records = by_target(source.build_program(load("myetherwallet")))
        prose = records["IOS App MEW wallet"]
        # The description holds a real store URL.  It is kept, and it does not
        # turn the prose target into a mobile app.
        self.assertEqual(
            prose["raw_target_description"],
            "https://apps.apple.com/app/id1464614025",
        )
        self.assertEqual(prose["asset_type"], "unknown")
        self.assertEqual(
            records["app.myetherwallet.com"]["raw_target_description"],
            "https://app.myetherwallet.com/",
        )
        self.assertEqual(
            records["https://github.com/MyEtherWallet/MyEtherWallet/tree/feat/v7"][
                "raw_target_description"
            ],
            "",
        )

    def test_lifecycle_metadata_is_preserved(self):
        program = source.build_program(load("impermax-finance-smart-contracts"))
        self.assertEqual(program["lifecycle_state"], "published")
        self.assertEqual(program["status_name"], "Completed")
        self.assertEqual(program["start_date"], "19 Jan 2024")
        self.assertEqual(program["end_date"], "09 Mar 2026")
        self.assertEqual(program["published_date"], "19 Jan 2024")
        self.assertIs(program["unending_program"], False)
        self.assertIsNotNone(program["status_downtime"])
        active = source.build_program(load("coin98"))
        self.assertEqual(active["status_name"], "Active")
        self.assertIsNone(active["end_date"])
        self.assertIsNone(active["status_downtime"])
        self.assertIs(active["unending_program"], True)

    def test_raw_scopes_travel_with_the_artifact(self):
        document = load("coin98")
        program = source.build_program(document)
        self.assertEqual(program["raw_scopes"], document["scopes"])
        self.assertEqual(program["raw_document_sha256"], source._digest(document))


class OpenTitleTaxonomy(unittest.TestCase):
    """A label we have not reviewed must not cost us the programme."""

    def test_unknown_future_title_yields_unknown_and_no_hold(self):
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
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "CANDIDATE")
        self.assertIsNone(outcome["hold_reason"])
        records = by_target(outcome["program"])
        self.assertEqual(len(records), 8)
        self.assertEqual(records["0xAbCdEf0123456789"]["asset_type"], "unknown")
        self.assertEqual(records["0xAbCdEf0123456789"]["scope_status"], "in_scope")
        # The programme's other seven targets are untouched.
        self.assertEqual(records["*.coin98.com"]["asset_type"], "wildcard")

    def test_unmappable_locator_under_a_reviewed_title_is_unknown(self):
        self.assertEqual(
            source.classify_target("Web", "not a hostname at all"), "unknown"
        )
        self.assertEqual(source.classify_target("iOS", "MEW wallet"), "unknown")
        self.assertEqual(
            source.classify_target("Smart Contract", "0x1234567890abcdef"),
            "unknown",
        )
        self.assertEqual(
            source.classify_target("Web", "chainstack.dev and all subdomains"),
            "unknown",
        )
        self.assertEqual(source.classify_target("API", "APIs"), "unknown")
        # A reviewed title with a real locator is classified by the locator.
        self.assertEqual(
            source.classify_target("Other", "https://chrome.example.com"), "url"
        )

    def test_reviewed_titles_are_the_only_claimed_mappings(self):
        # The ten titles the 62-programme sweep actually returned, and no more.
        self.assertEqual(
            source.REVIEWED_TITLES,
            ("API", "Android", "Code", "Infrastructure", "Other", "Protocol",
             "Smart Contract", "Web", "Web3", "iOS"),
        )
        self.assertNotIn("smart_contract", source.ASSET_TYPES)
        self.assertNotIn("blockchain_address", source.ASSET_TYPES)
        for unreviewed in ("IoT Device", "Hardware", "", "Blockchain Network"):
            self.assertEqual(
                source.classify_target(unreviewed, "example.com"), "unknown",
                unreviewed,
            )


class TargetTaxonomy(unittest.TestCase):
    """Every rule is pinned by a target the provider actually returned."""

    @classmethod
    def setUpClass(cls):
        with open(FIXTURES / "target-taxonomy.json", "rb") as handle:
            cls.fixture = json.loads(handle.read().decode("utf-8"))
        cls.cases = cls.fixture["cases"]

    def test_every_recorded_case_classifies_as_reviewed(self):
        self.assertEqual(len(self.cases), 65)
        for case in self.cases:
            self.assertEqual(
                source.classify_target(case["title"], case["target"]),
                case["expected_asset_type"],
                f'{case["program"]} {case["title"]!r} {case["target"][:60]!r}',
            )

    def test_the_fixture_covers_every_observed_title(self):
        titles = {case["title"] for case in self.cases}
        self.assertEqual(titles, set(source.REVIEWED_TITLES))
        types = {case["expected_asset_type"] for case in self.cases}
        self.assertEqual(
            types,
            {"host", "mobile_app", "repository", "unknown", "url", "wildcard"},
        )

    def test_explorer_addresses_stay_unknown_under_every_title(self):
        # The identity is (chain, address).  The same address string appears on
        # two explorers naming two different contracts, so the explorer host
        # cannot be folded into the identity by calling this a url.
        address = "https://bscscan.com/address/0x41A00e3FbE7F479A99bA6822704d9c5dEB611F22"
        arbitrum = "https://arbiscan.io/address/0x41A00e3FbE7F479A99bA6822704d9c5dEB611F22"
        for title in source.REVIEWED_TITLES:
            self.assertEqual(
                source.classify_target(title, address), "unknown", title
            )
            self.assertEqual(
                source.classify_target(title, arbitrum), "unknown", title
            )
        self.assertEqual(
            source.classify_target(
                "Smart Contract",
                "https://etherscan.io/address/"
                "0xdc71affc862fceb6ad32be58e098423a7727bebd#code",
            ),
            "unknown",
        )
        self.assertNotIn("blockchain_address", source.ASSET_TYPES)
        self.assertNotIn("smart_contract", source.ASSET_TYPES)

    def test_repository_is_only_an_exact_owner_and_repo(self):
        self.assertEqual(
            source.classify_target("API", "https://github.com/Bitrue/bitrue-official-api-docs"),
            "repository",
        )
        self.assertEqual(
            source.classify_target("Other", "http://github.com/AssetMantle/node"),
            "repository",
        )
        # Deeper than <owner>/<repo>: the subtree is the target, so it stays a
        # URL where the path survives.
        self.assertEqual(
            source.classify_target(
                "Protocol",
                "https://github.com/MystenLabs/sui/tree/main/crates/sui-bridge",
            ),
            "url",
        )
        # An organisation page names no repository.
        self.assertEqual(
            source.classify_target("Other", "https://github.com/okx/"), "url"
        )
        # A forge we have no reviewed canonicalization for is not a repository.
        self.assertEqual(
            source.classify_target("API", "https://example.com/owner/repo"), "url"
        )

    def test_non_http_schemes_never_become_urls(self):
        for value in (
            "wss://ws.coinstore.com/s/ws",
            "wss://ws-futures.coinstore.com/socket.io/",
            "ftp://files.example.com/pub",
        ):
            self.assertEqual(source.classify_target("API", value), "unknown", value)

    def test_prose_never_becomes_a_locator(self):
        for title, value in (
            ("Web", "chainstack.dev and all subdomains"),
            ("Web", "staging*.chainstack.com and all subdomains"),
            ("Web", "Main website"),
            ("Infrastructure", "int.chainstack.com and all subdomains"),
            ("API", "API"),
            ("iOS", "iOS App"),
            ("Android", "Android App"),
            ("Other", "OKX Wallet Chrome Extension"),
            ("Protocol", "Shido Network - Beta Testnet"),
        ):
            self.assertEqual(
                source.classify_target(title, value), "unknown", f"{title} {value}"
            )

    def test_surrounding_whitespace_is_ignored_for_classification_only(self):
        padded = "https://github.com/CITEX-Global/CITEX-API "
        self.assertEqual(source.classify_target("API", padded), "repository")
        document = load("coin98")
        document["scopes"][2]["target"] = " *.coin98.com "
        record = by_target(source.build_program(document))[" *.coin98.com "]
        self.assertEqual(record["asset_type"], "wildcard")
        # The raw value is kept exactly as the provider wrote it.
        self.assertEqual(record["raw_target"], " *.coin98.com ")


class StructuralReasons(unittest.TestCase):
    """Every structural rejection names its field, from a closed set."""

    def _reason(self, mutate):
        document = load("coin98")
        mutate(document)
        with self.assertRaises(source.HackenProofDocumentError) as caught:
            source.build_program(document)
        reason = caught.exception.structural_reason
        self.assertIn(reason, source.STRUCTURAL_REASONS)
        return reason

    def test_each_field_has_its_own_code(self):
        cases = (
            (lambda d: d.update(program=None), "program_invalid"),
            (lambda d: d.update(program="Not A Slug"), "program_invalid"),
            (lambda d: d.update(program="a" * 300), "program_invalid"),
            (lambda d: d.update(title=None), "title_invalid"),
            (lambda d: d.update(title=""), "title_invalid"),
            (lambda d: d.update(title="t" * 300), "title_invalid"),
            (lambda d: d.pop("scopes"), "scopes_invalid"),
            (lambda d: d.update(scopes={}), "scopes_invalid"),
            (lambda d: d.update(scopes=[["not", "an", "object"]]), "scopes_invalid"),
            (lambda d: d.update(status=[]), "status_invalid"),
            (lambda d: d.__setitem__("status", {"name": "", "downtime": None}),
             "status_name_invalid"),
            (lambda d: d.__setitem__("status", {"name": "Active", "downtime": "x"}),
             "downtime_invalid"),
            (lambda d: d.update(unending_program="yes"),
             "unending_program_invalid"),
            (lambda d: d.update(state=""), "lifecycle_state_invalid"),
            (lambda d: d.update(start_date=""), "start_date_invalid"),
            (lambda d: d.update(end_date=""), "end_date_invalid"),
            (lambda d: d.update(published_date=""), "published_date_invalid"),
        )
        seen = set()
        for mutate, expected in cases:
            reason = self._reason(mutate)
            self.assertEqual(reason, expected)
            seen.add(reason)
        self.assertEqual(len(seen), 11)

    def test_an_empty_optional_string_still_rejects(self):
        # Pinned to evidence, not to a hunch.  The sixteen refused documents
        # turned out to be in-band provider errors, so nothing in them shows
        # what "" means for an optional field -- and a rule is not relaxed on a
        # guess.  If this ever fires in production the structural code names the
        # field on the first sweep, at no extra request.
        for field, reason in (
            ("state", "lifecycle_state_invalid"),
            ("start_date", "start_date_invalid"),
            ("end_date", "end_date_invalid"),
            ("published_date", "published_date_invalid"),
        ):
            document = load("coin98")
            document[field] = ""
            with self.assertRaises(source.HackenProofDocumentError) as caught:
                source.build_program(document)
            self.assertEqual(caught.exception.structural_reason, reason)
            # null is absent and always was.
            document[field] = None
            source.build_program(document)

    def test_a_structural_failure_is_still_a_source_failure(self):
        self.assertTrue(
            issubclass(
                source.HackenProofDocumentError, source.HackenProofSourceError
            )
        )
        with self.assertRaises(source.HackenProofSourceError):
            source.build_program({"program": "coin98"})

    def test_an_unreviewed_structural_code_is_refused(self):
        with self.assertRaises(source.HackenProofSourceError):
            source.HackenProofDocumentError("something_new")

    def test_no_provider_prose_travels_with_the_code(self):
        # The reason is a fixed token; whatever the provider wrote stays out.
        document = load("coin98")
        document["title"] = "\u0001secret-looking-provider-text"
        with self.assertRaises(source.HackenProofDocumentError) as caught:
            source.build_program(document)
        self.assertEqual(caught.exception.structural_reason, "title_invalid")
        self.assertNotIn("secret-looking", caught.exception.structural_reason)

    def test_an_in_band_error_payload_is_a_tool_error_not_a_document(self):
        # What the sixteen refused programmes actually are: the tool answers
        # 200 with isError unset and an error string in the body.  It is the
        # provider declining, not a document we failed to parse -- and the
        # string carries an upstream URL, so it must never travel.
        payload = {
            "program": "okcoin",
            "error": "404, message='Not Found', url='https://example.invalid/x'",
        }
        envelope = json.dumps(
            {"jsonrpc": "2.0", "id": 2,
             "result": {"content": [{"type": "text", "text": json.dumps(payload)}],
                        "isError": False}}
        ).encode("utf-8")

        def transport(body, *, api_key, session=None):
            return 200, {}, envelope

        with self.assertRaises(source.HackenProofToolError) as caught:
            source.fetch_program_document(
                "okcoin", api_key="k" * 64, session="session-x",
                transport=transport,
            )
        message = str(caught.exception)
        self.assertNotIn("404", message)
        self.assertNotIn("example.invalid", message)
        self.assertNotIn("Not Found", message)

    def test_a_real_document_named_error_is_not_hijacked(self):
        document = load("coin98")
        document["error"] = "a programme field that happens to be called error"
        program = source.build_program(document)
        self.assertEqual(len(program["records"]), 7)


class MobileAppContract(unittest.TestCase):
    """mobile_app is claimed only when the toolkit's form can be produced."""

    def test_store_urls_convert_to_platform_and_identifier(self):
        self.assertEqual(
            source.store_identifier(
                "https://apps.apple.com/us/app/coin98-wallet/id1561969966"
            ),
            "ios:1561969966",
        )
        self.assertEqual(
            source.store_identifier(
                "https://apps.apple.com/us/app/bingbon-global/id1500217666?ls=1"
            ),
            "ios:1500217666",
        )
        self.assertEqual(
            source.store_identifier(
                "https://play.google.com/store/apps/details"
                "?id=coin98.crypto.finance.media&pli=1"
            ),
            "android:coin98.crypto.finance.media",
        )
        self.assertEqual(
            source.store_identifier(
                "https://play.google.com/store/apps/details?id=one.big"
            ),
            "android:one.big",
        )

    def test_every_captured_store_target_is_derivable(self):
        cases = [
            case for case in json.loads(
                (FIXTURES / "target-taxonomy.json").read_text(encoding="utf-8")
            )["cases"]
            if case["expected_asset_type"] == "mobile_app"
        ]
        self.assertTrue(cases)
        for case in cases:
            identifier = source.store_identifier(case["target"].strip())
            self.assertIsNotNone(identifier, case["target"])
            platform, _, value = identifier.partition(":")
            self.assertIn(platform, ("android", "ios"))
            # Exactly the toolkit's two accepted identifier forms.
            self.assertTrue(
                re.fullmatch(r"[0-9]{4,12}", value)
                or (
                    len(value.split(".")) >= 2
                    and all(
                        re.fullmatch(r"[A-Za-z0-9_]+", label)
                        for label in value.split(".")
                    )
                ),
                identifier,
            )

    def test_an_underivable_locator_stays_unknown(self):
        for value in (
            "https://apps.apple.com/th/app/bitkub-buy-sell-bitcoin",
            "https://play.google.com/store/apps/details",
            "https://play.google.com/store/apps/details?id=single",
            "https://example.com/app/id1234567890",
            "iOS App",
            "https://m.bitforex.com/en/download",
        ):
            self.assertIsNone(source.store_identifier(value), value)
            self.assertEqual(source.classify_target("iOS", value), "unknown", value)
            self.assertEqual(
                source.classify_target("Android", value), "unknown", value
            )


class UrlEdgeCases(unittest.TestCase):
    """A url is claimed only where the reviewed canonicalization accepts it."""

    def test_scheme_less_values_never_get_an_invented_scheme(self):
        for value in (
            "www.myetherwallet.com/wallet/access",
            "github.com/MystenLabs/sui/tree/bella-ciao",
            "tickets.kz/my",
        ):
            self.assertFalse(source._canonicalizable_url(value), value)
            self.assertEqual(source.classify_target("Web", value), "unknown", value)
            self.assertEqual(source.classify_target("API", value), "unknown", value)

    def test_a_fragment_is_never_silently_stripped(self):
        for value in (
            "https://coinstore-openapi.github.io/en/#45fa4e00db",
            "https://github.com/identity-com/on-chain-identity-gateway/blob/main/"
            "ethereum/gatekeeper-cli/src/utils/oclif/flags.ts#L10",
        ):
            self.assertFalse(source._canonicalizable_url(value), value)
            self.assertEqual(source.classify_target("API", value), "unknown", value)
            self.assertEqual(
                source.classify_target("Smart Contract", value), "unknown", value
            )
        # The same URL without the fragment is a perfectly good url.
        self.assertEqual(
            source.classify_target("API", "https://coinstore-openapi.github.io/en/"),
            "url",
        )

    def test_credentials_and_hostless_urls_are_refused(self):
        for value in (
            "https://user:pass@example.com/x",
            "https:///nohost",
            "http://",
        ):
            self.assertFalse(source._canonicalizable_url(value), value)

    def test_ordinary_urls_are_still_urls(self):
        for value in (
            "https://api.big.one/",
            "http://pro-api.coingecko.com/api/v3/x402/*",
            "https://github.com/MystenLabs/sui/tree/main/crates/sui-bridge",
        ):
            self.assertTrue(source._canonicalizable_url(value), value)
            self.assertEqual(source.classify_target("API", value), "url", value)


class ScopeContract(unittest.TestCase):
    """An unreadable scope is not an empty scope and not a dropped target."""

    def test_missing_out_of_scope_holds_the_program(self):
        document = load("coin98")
        del document["scopes"][0]["out_of_scope"]
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "HOLD")
        self.assertEqual(outcome["hold_reason"], "scope_out_of_scope_missing")
        self.assertIsNone(outcome["program"])
        with self.assertRaises(source.HackenProofScopeContractError):
            source.build_program(document)

    def test_null_out_of_scope_holds_the_program(self):
        document = load("coin98")
        document["scopes"][0]["out_of_scope"] = None
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "HOLD")
        self.assertEqual(outcome["hold_reason"], "scope_out_of_scope_not_boolean")

    def test_non_boolean_out_of_scope_holds_the_program(self):
        for bad in ("false", "true", 0, 1, [], {}, 1.0):
            document = load("coin98")
            document["scopes"][2]["out_of_scope"] = bad
            outcome = source.normalize_program(document)
            self.assertEqual(outcome["decision"], "HOLD", repr(bad))
            self.assertEqual(
                outcome["hold_reason"], "scope_out_of_scope_not_boolean", repr(bad)
            )

    def test_scope_contract_is_checked_before_a_target_is_dropped(self):
        # A target bad enough to be dropped must not be able to hide a scope
        # field that is already broken.
        document = load("coin98")
        document["scopes"][0]["out_of_scope"] = "no"
        document["scopes"][0]["target"] = None
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "HOLD")
        self.assertEqual(outcome["hold_reason"], "scope_out_of_scope_not_boolean")

    def test_contradictory_scope_status_holds_the_program(self):
        document = load("coin98")
        clone = copy.deepcopy(document["scopes"][2])
        clone["out_of_scope"] = not clone["out_of_scope"]
        document["scopes"].append(clone)
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "HOLD")
        self.assertEqual(outcome["hold_reason"], "scope_status_conflict")

    def test_conflicting_scope_survives_a_differing_description(self):
        document = load("coin98")
        clone = copy.deepcopy(document["scopes"][2])
        clone["out_of_scope"] = not clone["out_of_scope"]
        clone["target_description"] = "a note that does not change the target"
        clone["title"] = "Other"
        document["scopes"].append(clone)
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "HOLD")
        self.assertEqual(outcome["hold_reason"], "scope_status_conflict")

    def test_identical_repeated_target_is_collapsed_not_held(self):
        document = load("coin98")
        document["scopes"].append(copy.deepcopy(document["scopes"][2]))
        outcome = source.normalize_program(document)
        self.assertEqual(outcome["decision"], "CANDIDATE")
        self.assertEqual(len(outcome["program"]["records"]), 7)

    def test_a_hold_is_not_a_source_failure(self):
        self.assertFalse(
            issubclass(
                source.HackenProofScopeContractError, source.HackenProofSourceError
            )
        )


class FailClosed(unittest.TestCase):
    """Malformed targets are dropped and counted, never repaired."""

    def test_control_characters_reject_the_target(self):
        document = load("coin98")
        document["scopes"][2]["target"] = "*" + CONTROL + ".coin98.com"
        program = source.build_program(document)
        self.assertEqual(len(program["records"]), 6)
        self.assertEqual(
            program["rejected_target_counts"],
            {"target_value_control_characters": 1},
        )
        # Never repaired into the value the provider did not say.
        self.assertNotIn(
            "*.coin98.com", {r["raw_target"] for r in program["records"]}
        )

    def test_control_characters_in_the_description_reject_the_target(self):
        document = load("myetherwallet")
        document["scopes"][0]["target_description"] = (
            "https://app.myetherwallet.com/" + CONTROL
        )
        program = source.build_program(document)
        self.assertEqual(
            program["rejected_target_counts"],
            {"target_description_control_characters": 1},
        )

    def test_oversize_values_reject_the_target(self):
        document = load("coin98")
        document["scopes"][2]["target"] = "a" * (source.MAX_VALUE_CHARS + 1)
        document["scopes"][3]["target_description"] = "b" * (
            source.MAX_VALUE_CHARS + 1
        )
        program = source.build_program(document)
        self.assertEqual(
            program["rejected_target_counts"],
            {
                "target_description_exceeds_bound": 1,
                "target_value_exceeds_bound": 1,
            },
        )
        self.assertEqual(len(program["records"]), 5)

    def test_missing_or_unusable_labels_reject_the_target(self):
        document = load("coin98")
        document["scopes"][0]["target"] = None
        document["scopes"][1]["title"] = ""
        document["scopes"][2]["criticality"] = None
        program = source.build_program(document)
        self.assertEqual(
            program["rejected_target_counts"],
            {
                "target_criticality_unusable": 1,
                "target_title_unusable": 1,
                "target_value_missing": 1,
            },
        )

    def test_non_text_description_is_named_for_what_it_is(self):
        document = load("coin98")
        document["scopes"][2]["target_description"] = 17
        program = source.build_program(document)
        self.assertEqual(
            program["rejected_target_counts"],
            {"target_description_unusable": 1},
        )

    def test_unreadable_documents_fail_rather_than_hold(self):
        for mutate in (
            lambda d: d.pop("scopes"),
            lambda d: d.update(scopes={}),
            lambda d: d.update(program="Not A Slug"),
            lambda d: d.update(program=None),
            lambda d: d.update(title=""),
            lambda d: d.update(status=[]),
            lambda d: d.update(unending_program="yes"),
            lambda d: d.update(scopes=[["not", "an", "object"]]),
        ):
            document = load("coin98")
            mutate(document)
            with self.assertRaises(source.HackenProofSourceError):
                source.normalize_program(document)

    def test_scope_bound_is_enforced(self):
        document = load("coin98")
        document["scopes"] = [
            copy.deepcopy(document["scopes"][0])
            for _ in range(source.MAX_SCOPES_PER_PROGRAM + 1)
        ]
        with self.assertRaises(source.HackenProofSourceError):
            source.build_program(document)


class Identity(unittest.TestCase):
    """Deterministic identity and byte-stable replay."""

    def test_record_id_is_deterministic_and_target_specific(self):
        first = by_target(source.build_program(load("coin98")))
        second = by_target(source.build_program(load("coin98")))
        self.assertEqual(
            {t: r["record_id"] for t, r in first.items()},
            {t: r["record_id"] for t, r in second.items()},
        )
        self.assertEqual(len({r["record_id"] for r in first.values()}), len(first))
        self.assertEqual(
            first["*.coin98.com"]["record_id"],
            source.record_id_for(
                "coin98", "wildcard", "out_of_scope", "*.coin98.com", ""
            ),
        )

    def test_record_id_ignores_reward_tier_but_follows_scope(self):
        document = load("coin98")
        before = by_target(source.build_program(document))["*.coin98.com"]
        document["scopes"][2]["criticality"] = "Medium"
        after = by_target(source.build_program(document))["*.coin98.com"]
        self.assertEqual(before["record_id"], after["record_id"])
        self.assertEqual(after["criticality"], "Medium")
        document["scopes"][2]["out_of_scope"] = False
        moved = by_target(source.build_program(document))["*.coin98.com"]
        self.assertNotEqual(before["record_id"], moved["record_id"])

    def test_criticality_change_is_observable_without_a_new_target(self):
        # record_id must stay target identity, so a tier edit cannot look like
        # an added and a removed asset.  The change still has to be visible
        # somewhere, or a provider-side reward change would be invisible.
        document = load("coin98")
        before = source.build_program(document)
        document["scopes"][2]["criticality"] = "Medium"
        after = source.build_program(document)
        self.assertEqual(
            [r["record_id"] for r in before["records"]],
            [r["record_id"] for r in after["records"]],
        )
        self.assertNotEqual(before["semantic_sha256"], after["semantic_sha256"])
        self.assertIn(
            "Medium", {r["criticality"] for r in after["records"]}
        )

    def test_replay_is_byte_and_digest_stable(self):
        for slug in ("coin98", "impermax-finance-smart-contracts", "myetherwallet"):
            first = source.build_program(load(slug))
            second = source.build_program(load(slug))
            self.assertEqual(
                source._canonical_bytes(first),
                source._canonical_bytes(second),
                slug,
            )
            self.assertEqual(first["semantic_sha256"], second["semantic_sha256"], slug)
            body = {
                k: v
                for k, v in first.items()
                if k not in source.SEMANTIC_EXCLUDED_FIELDS
            }
            self.assertEqual(first["semantic_sha256"], source._digest(body), slug)

    def test_the_clock_is_not_a_change_signal(self):
        # status.downtime was observed moving between two reads of the same
        # completed programme.  It is evidence, not meaning.
        document = load("impermax-finance-smart-contracts")
        before = source.build_program(document)
        document["status"]["downtime"] = document["status"]["downtime"] + 41964.8
        after = source.build_program(document)
        self.assertNotEqual(before["status_downtime"], after["status_downtime"])
        self.assertEqual(before["semantic_sha256"], after["semantic_sha256"])
        self.assertNotEqual(
            before["raw_document_sha256"], after["raw_document_sha256"]
        )

    def test_scope_order_does_not_change_the_digest(self):
        document = load("coin98")
        shuffled = copy.deepcopy(document)
        shuffled["scopes"] = list(reversed(shuffled["scopes"]))
        self.assertEqual(
            [r["record_id"] for r in source.build_program(document)["records"]],
            [r["record_id"] for r in source.build_program(shuffled)["records"]],
        )

    def test_a_scope_change_changes_the_digest(self):
        document = load("coin98")
        before = source.build_program(document)["semantic_sha256"]
        document["scopes"][2]["out_of_scope"] = False
        self.assertNotEqual(before, source.build_program(document)["semantic_sha256"])

    def test_artifact_schema_is_closed(self):
        program = source.build_program(load("coin98"))
        self.assertEqual(set(program), set(source.PROGRAM_FIELDS))
        for record in program["records"]:
            self.assertEqual(set(record), set(source.RECORD_FIELDS))
            self.assertIn(record["asset_type"], source.ASSET_TYPES)
            self.assertIn(record["scope_status"], source.SCOPE_STATUSES)


class Transport(unittest.TestCase):
    """Read-only, session-aware, and silent about credentials."""

    KEY = "k" * 64
    SESSION = "session-abcdef0123456789"

    def _envelope(self, document):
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

    def test_session_setup_then_one_read_only_call(self):
        seen = []

        def transport(body, *, api_key, session=None):
            seen.append((body.get("method"), session, body.get("params")))
            if body.get("method") == "initialize":
                return (
                    200,
                    {"Mcp-Session-Id": self.SESSION},
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {}}}
                    ).encode("utf-8"),
                )
            if body.get("method") == "notifications/initialized":
                return 202, {}, b""
            return 200, {}, self._envelope(load("coin98"))

        session = source.open_session(api_key=self.KEY, transport=transport)
        self.assertEqual(session, self.SESSION)
        document = source.fetch_program_document(
            "coin98", api_key=self.KEY, session=session, transport=transport
        )
        self.assertEqual(document["program"], "coin98")
        self.assertEqual(
            [method for method, _, _ in seen],
            ["initialize", "notifications/initialized", "tools/call"],
        )
        self.assertEqual(seen[1][1], self.SESSION)
        self.assertEqual(seen[2][1], self.SESSION)
        self.assertEqual(seen[2][2]["name"], "get_program_info")
        self.assertEqual(seen[2][2]["arguments"], {"program": "coin98"})

    def test_a_failed_handshake_is_not_a_session(self):
        def transport(body, *, api_key, session=None):
            if body.get("method") == "initialize":
                return (
                    200,
                    {"Mcp-Session-Id": self.SESSION},
                    json.dumps(
                        {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {}}}
                    ).encode("utf-8"),
                )
            return 400, {}, b""

        with self.assertRaises(source.HackenProofSourceError):
            source.open_session(api_key=self.KEY, transport=transport)

    def test_initialize_without_a_session_header_fails(self):
        def transport(body, *, api_key, session=None):
            return (
                200,
                {},
                json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {}}}
                ).encode("utf-8"),
            )

        with self.assertRaises(source.HackenProofSourceError):
            source.open_session(api_key=self.KEY, transport=transport)

    def test_only_read_only_tools_are_reachable(self):
        self.assertEqual(source.READ_ONLY_TOOLS, frozenset({"get_program_info"}))
        for forbidden in (
            "change_state",
            "add_comment",
            "change_severity",
            "add_labels",
            "triage_report",
            "delete_comment",
        ):
            self.assertNotIn(forbidden, source.READ_ONLY_TOOLS)

    def test_sse_framing_is_read(self):
        def transport(body, *, api_key, session=None):
            payload = self._envelope(load("myetherwallet")).decode("utf-8")
            return 200, {}, f"event: message\ndata: {payload}\n\n".encode("utf-8")

        document = source.fetch_program_document(
            "myetherwallet",
            api_key=self.KEY,
            session=self.SESSION,
            transport=transport,
        )
        self.assertEqual(document["program"], "myetherwallet")

    def test_tool_errors_and_bad_shapes_fail_closed(self):
        cases = (
            (
                200,
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "result": {"content": [], "isError": True},
                    }
                ).encode("utf-8"),
            ),
            (
                200,
                json.dumps(
                    {"jsonrpc": "2.0", "id": 2, "error": {"code": -32602}}
                ).encode("utf-8"),
            ),
            (403, self._envelope(load("coin98"))),
            (200, b"not json"),
            (200, json.dumps({"jsonrpc": "2.0", "id": 2}).encode("utf-8")),
        )
        for status, payload in cases:

            def transport(body, *, api_key, session=None, _s=status, _p=payload):
                return _s, {}, _p

            with self.assertRaises(source.HackenProofSourceError):
                source.fetch_program_document(
                    "coin98",
                    api_key=self.KEY,
                    session=self.SESSION,
                    transport=transport,
                )

    def test_bad_slug_never_reaches_the_transport(self):
        def transport(body, *, api_key, session=None):
            raise AssertionError("transport must not be reached")

        for slug in ("Coin98", "../coin98", "coin 98", "", None, "a" * 200):
            with self.assertRaises(source.HackenProofSourceError):
                source.fetch_program_document(
                    slug,
                    api_key=self.KEY,
                    session=self.SESSION,
                    transport=transport,
                )

    def test_rate_limit_is_its_own_answer_with_a_bounded_hint(self):
        def transport(body, *, api_key, session=None):
            return 429, {"Retry-After": "7"}, b""

        with self.assertRaises(source.HackenProofRateLimitError) as caught:
            source.fetch_program_document(
                "coin98", api_key=self.KEY, session=self.SESSION,
                transport=transport,
            )
        self.assertEqual(caught.exception.retry_after, 7)

    def test_unparseable_or_absurd_retry_after_is_bounded(self):
        self.assertIsNone(source.retry_after_seconds({}))
        self.assertIsNone(source.retry_after_seconds({"Retry-After": "Wed, 21 Oct"}))
        self.assertIsNone(source.retry_after_seconds(None))
        self.assertEqual(
            source.retry_after_seconds({"Retry-After": "99999"}),
            source.MAX_RETRY_AFTER_SECONDS,
        )

    def test_refused_credential_is_its_own_answer(self):
        for status in (401, 403):
            def transport(body, *, api_key, session=None, _s=status):
                return _s, {}, b""

            with self.assertRaises(source.HackenProofAuthError):
                source.fetch_program_document(
                    "coin98", api_key=self.KEY, session=self.SESSION,
                    transport=transport,
                )
            with self.assertRaises(source.HackenProofAuthError):
                source.open_session(api_key=self.KEY, transport=transport)

    def test_transport_failures_never_quote_the_credential(self):
        def transport(body, *, api_key, session=None):
            raise RuntimeError(
                f"upstream said {api_key} with session {session} was rejected"
            )

        with self.assertRaises(source.HackenProofSourceError) as caught:
            source.fetch_program_document(
                "coin98",
                api_key=self.KEY,
                session=self.SESSION,
                transport=transport,
            )
        message = str(caught.exception)
        self.assertNotIn(self.KEY, message)
        self.assertNotIn(self.SESSION, message)
        self.assertIn("RuntimeError", message)


class Secret(unittest.TestCase):
    """The key is read late, bounded, and never lands in an artifact."""

    def _write(self, tmp, value, mode=0o600):
        path = os.path.join(tmp, "key")
        with open(path, "w", encoding="ascii") as handle:
            handle.write(value)
        os.chmod(path, mode)
        return path

    def test_key_is_read_from_its_private_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "k" * 64 + "\n")
            self.assertEqual(source.load_api_key(path), "k" * 64)

    def test_group_or_world_readable_key_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(tmp, "k" * 64, mode=0o640)
            with self.assertRaises(source.HackenProofSourceError):
                source.load_api_key(path)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)

    def test_implausible_keys_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            for value in ("short", "k" * 20, "k" * 40 + " space", "k" * 40 + CONTROL):
                path = self._write(tmp, value)
                with self.assertRaises(source.HackenProofSourceError):
                    source.load_api_key(path)

    def test_default_path_is_the_approved_secret_location(self):
        self.assertTrue(
            source.DEFAULT_API_KEY_PATH.endswith(
                ".config/bb-monitor/secrets/hackenproof-researcher-api-key"
            )
        )

    def test_artifacts_carry_no_credential_or_session_material(self):
        for slug in ("coin98", "impermax-finance-smart-contracts", "myetherwallet"):
            serialized = source._canonical_bytes(
                source.build_program(load(slug))
            ).decode("utf-8")
            lowered = serialized.lower()
            for marker in ("x-api-key", "authorization", "mcp-session", "bearer "):
                self.assertNotIn(marker, lowered, f"{slug}:{marker}")

    def test_fixtures_carry_no_credential_or_session_material(self):
        seen = 0
        for path in sorted(FIXTURES.glob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            seen += 1
            if "programs" in document and "scopes" not in document:
                # The accepted-catalogue partition: programme URLs and nothing
                # else. Public data, no provider document, no scope.
                for entry in document["programs"]:
                    self.assertEqual(set(entry), {"program"})
                    self.assertEqual(set(entry["program"]), {"program_url"})
            elif "cases" in document:
                # The taxonomy fixture: (title, target) pairs and nothing else.
                for case in document["cases"]:
                    self.assertEqual(
                        set(case),
                        {"expected_asset_type", "program", "target",
                         "target_description", "title"},
                    )
            else:
                # Scope evidence only: the credential and the session id live in
                # request headers and never in a programme document.
                for key in ("scopes", "program", "title", "state", "status"):
                    self.assertIn(key, document, path.name)
            serialized = json.dumps(document)
            for marker in ("X-Api-Key", "Mcp-Session-Id", "Authorization: "):
                self.assertNotIn(marker, serialized, f"{path.name}:{marker}")
        self.assertEqual(seen, 5)


class PublicDiscovery(unittest.TestCase):
    """Which public catalogue rows are evidence of a programme slug."""

    def test_two_segment_url_is_an_exact_slug(self):
        state, slug = source.classify_public_url(
            "https://hackenproof.com/coin98/coin98"
        )
        self.assertEqual(state, "EXACT_PROGRAM_SLUG")
        self.assertEqual(slug, "coin98")
        state, slug = source.classify_public_url(
            "https://hackenproof.com/impermax-finance/"
            "impermax-finance-smart-contracts"
        )
        self.assertEqual(state, "EXACT_PROGRAM_SLUG")
        self.assertEqual(slug, "impermax-finance-smart-contracts")

    def test_one_segment_url_is_unresolved_not_a_guess(self):
        state, slug = source.classify_public_url(
            "https://hackenproof.com/myetherwallet"
        )
        self.assertEqual(state, "UNRESOLVED_PROGRAM_SLUG")
        self.assertIsNone(slug)

    def test_foreign_or_malformed_rows_are_unresolved(self):
        for url in (
            "https://example.com/a/b",
            "https://hackenproof.com/",
            "",
            None,
            "https://hackenproof.com/a/b/c",
        ):
            state, slug = source.classify_public_url(url)
            self.assertEqual(state, "UNRESOLVED_PROGRAM_SLUG", repr(url))
            self.assertIsNone(slug)


if __name__ == "__main__":
    unittest.main()
