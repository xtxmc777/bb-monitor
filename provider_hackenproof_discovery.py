#!/usr/bin/env python3

"""Where HackenProof's authenticated sweep gets its list of programmes.

The sweep used to read a ProjectDiscovery snapshot bundled inside a deployed
checkout.  That was accurate the day it was deployed and frozen for ever after:
a daily sweep whose discovery set can never change, saying nothing about it.  So
this reads the accepted ProjectDiscovery view out of the Observation Store
instead -- the same artifact the rest of the system already treats as
authoritative, refreshed by the provider shadow cycle, reached through the store
contracts rather than by parsing a file off disk.

Nothing here fetches anything.  It selects the HackenProof rows out of a view
that already exists and asks the reviewed URL classifier what each row proves.

There is no fallback.  If the accepted source is missing, or the view will not
verify, or the rows do not have the shape the contract promises, discovery
fails and the sweep does not start.  An empty discovery set and a broken
discovery source look identical from downstream, and only one of them means
"the provider has no programmes" -- so the broken one is never allowed to
present itself as the quiet one.

The second half is memory.  Public discovery lists a programme as
``/<company>/<program>`` or as ``/<company>`` alone, and only the first form
names a slug we may ask about.  When the provider itself has answered for a
slug -- returning a readable document whose own ``program`` field equals the
slug we asked for -- that is first-party proof the slug exists, and it does not
stop being true because a third-party catalogue reshuffled its rows.  Those keys
are remembered, and they keep entering the authenticated input set after the
public row that introduced them is gone.

Only a successful, matching, readable response promotes a key.  A tool error
does not, a malformed document does not, and an answer about a different
programme certainly does not -- that one is evidence about neither slug.  A
guess never enters at all: the one-segment rows are not tried.

Nothing expires here.  A programme vanishing from a public catalogue is a fact
about the catalogue; whether the programme is gone is the provider's to say, and
if it answers with an error the existing programme-unavailable carry-forward
already protects the accepted state.  A time-based deletion rule would be
guessing on a timer, so there isn't one.
"""

import argparse
import importlib.util
import json
import os
import stat
import sys
from pathlib import Path

import provider_hackenproof_first_party as adapter

REPOSITORY_ROOT = Path(__file__).resolve().parent
STORE_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_store.py"
ACCEPT_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_accept.py"

# The accepted source that already carries the public catalogue, named exactly.
DISCOVERY_SOURCE = {
    "partition": "catalog",
    "provider": "projectdiscovery/public-bugbounty-programs",
    "source_id": "projectdiscovery:public-bugbounty-programs:catalog",
}
PROVIDER_HOST = "hackenproof.com"

SLUG_PUBLIC_EXACT = "PUBLIC_EXACT"
SLUG_PUBLIC_UNRESOLVED = "PUBLIC_UNRESOLVED"
SLUG_RETAINED_PROVIDER_PROVEN = "RETAINED_PROVIDER_PROVEN"
SLUG_STATES = (
    SLUG_PUBLIC_EXACT,
    SLUG_PUBLIC_UNRESOLVED,
    SLUG_RETAINED_PROVIDER_PROVEN,
)

PROVEN_KIND = "hackenproof_provider_proven_v1"
PROVEN_SCHEMA_VERSION = 1
PROVEN_DIRECTORY = "hackenproof-proven"
PROVEN_NAMESPACE = "v1"
PROVEN_FILE = "slugs.json"
PROVEN_FIELDS = ("proven_kind", "provider_proven_schema_version", "slugs")

# One key, seeded from evidence already on the record: during the accepted
# authenticated proof, get_program_info("myetherwallet") answered with
# program == "myetherwallet".  Its public row is one-segment, so public
# discovery alone would never name it.  Nothing else about the other seventeen
# one-segment rows is inferred from this.
PROVEN_SEED = ("myetherwallet",)

DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_PROVEN_SLUGS = 20000
MAX_VIEW_PROGRAMS = 200000


class HackenProofDiscoveryError(ValueError):
    """One closed failure type.  A discovery failure is never an empty set."""


def _load(path, private_name):
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise HackenProofDiscoveryError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise HackenProofDiscoveryError("repository module import failed") from exc
    return module


def _modules():
    store = _load(STORE_MODULE_PATH, "provider_observation_store_discovery_private")
    accept = _load(ACCEPT_MODULE_PATH, "provider_observation_accept_discovery_private")
    return store, accept


# ------------------------------------------------------------------ discovery


def read_accepted_catalog(store_root, *, modules=None):
    """The current accepted ProjectDiscovery view, or a closed failure.

    No generation and no object path is written down here: the current root is
    whatever the store says it is, reached through the same reader the rest of
    acceptance uses.
    """

    store_module, accept = modules if modules is not None else _modules()
    try:
        store = store_module.FilesystemObservationStore(store_root)
    except Exception as exc:
        raise HackenProofDiscoveryError("observation store is unusable") from exc
    source_key = store_module._source_key(DISCOVERY_SOURCE)
    try:
        roots = accept.read_accepted_roots(store)
        current = accept.current_accepted_root(roots, source_key)
    except Exception as exc:
        raise HackenProofDiscoveryError("accepted roots are unreadable") from exc
    if current is None:
        raise HackenProofDiscoveryError("discovery source has no accepted root")
    try:
        view = accept.read_accepted_view(store, current["view"])
    except Exception as exc:
        raise HackenProofDiscoveryError("accepted discovery view is unreadable") from exc
    if view.get("source") != DISCOVERY_SOURCE:
        raise HackenProofDiscoveryError("accepted view is of another source")
    programs = view.get("programs")
    if not isinstance(programs, list) or len(programs) > MAX_VIEW_PROGRAMS:
        raise HackenProofDiscoveryError("accepted view programs are malformed")
    return view


def catalog_rows(view):
    """The HackenProof rows of an accepted catalogue view, as URLs.

    A row whose programme URL is missing or not a bounded string is a contract
    break, not a row to skip: the view promised a catalogue and did not deliver
    one, and quietly dropping rows is how a discovery set shrinks unnoticed.
    """

    rows = []
    for entry in view["programs"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("program"), dict):
            raise HackenProofDiscoveryError("accepted view entry is malformed")
        url = entry["program"].get("program_url")
        if url is None:
            continue
        if not isinstance(url, str) or not url or len(url) > adapter.MAX_VALUE_CHARS:
            raise HackenProofDiscoveryError("accepted view program url is malformed")
        if PROVIDER_HOST not in url:
            continue
        rows.append(url)
    return sorted(rows)


def classify_rows(rows):
    """Split catalogue rows into the slug states the sweep may act on."""

    exact = set()
    unresolved = 0
    for url in rows:
        state, slug = adapter.classify_public_url(url)
        if state == adapter.SLUG_EXACT:
            exact.add(slug)
            continue
        unresolved += 1
    return sorted(exact), unresolved


def build_discovery(view, proven_slugs):
    """The sweep's input set: public exact slugs, plus what the provider proved.

    ``unresolved`` counts the public rows this run still cannot act on, which is
    every one-segment row except those a retained key already covers -- so the
    number keeps meaning "coverage we do not have".
    """

    rows = catalog_rows(view)
    exact, public_unresolved = classify_rows(rows)
    proven = sorted(set(proven_slugs))
    for slug in proven:
        if not adapter.SLUG_RE.match(slug or ""):
            raise HackenProofDiscoveryError("provider proven slug is invalid")
    retained = sorted(set(proven) - set(exact))
    inputs = sorted(set(exact) | set(proven))
    covered = 0
    for url in rows:
        state, _slug = adapter.classify_public_url(url)
        if state == adapter.SLUG_EXACT:
            continue
        segment = url.rstrip("/").rsplit("/", 1)[-1]
        if segment in set(retained):
            covered += 1
    return {
        "exact": exact,
        "inputs": inputs,
        "provider_proven": retained,
        "public_rows": len(rows),
        "public_unresolved": public_unresolved,
        "unresolved": public_unresolved - covered,
    }


def discover(store_root, *, proven_root=None, modules=None):
    """Live discovery.  Raises rather than returning an empty set."""

    view = read_accepted_catalog(store_root, modules=modules)
    return build_discovery(view, proven_slugs(proven_root))


# --------------------------------------------------------------- proven state


def _secure_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise HackenProofDiscoveryError("provider proven root must be absolute")
    if path.is_symlink():
        raise HackenProofDiscoveryError("provider proven path traverses a symlink")
    path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
    status = path.lstat()
    if not stat.S_ISDIR(status.st_mode):
        raise HackenProofDiscoveryError("provider proven path is not a directory")
    if stat.S_IMODE(status.st_mode) != DIR_MODE:
        path.chmod(DIR_MODE)
    return path


def proven_path(root, *, create=False):
    path = Path(root) / PROVEN_DIRECTORY / PROVEN_NAMESPACE
    if create:
        path = _secure_directory(path)
    return path / PROVEN_FILE


def validate_proven(document):
    if not isinstance(document, dict) or set(document) != set(PROVEN_FIELDS):
        raise HackenProofDiscoveryError("provider proven state schema mismatch")
    if document["proven_kind"] != PROVEN_KIND:
        raise HackenProofDiscoveryError("provider proven state kind is unsupported")
    if document["provider_proven_schema_version"] != PROVEN_SCHEMA_VERSION:
        raise HackenProofDiscoveryError("provider proven state version mismatch")
    slugs = document["slugs"]
    if not isinstance(slugs, list) or len(slugs) > MAX_PROVEN_SLUGS:
        raise HackenProofDiscoveryError("provider proven slugs are malformed")
    for slug in slugs:
        if not isinstance(slug, str) or not adapter.SLUG_RE.match(slug or ""):
            raise HackenProofDiscoveryError("provider proven slug is invalid")
    if slugs != sorted(set(slugs)):
        raise HackenProofDiscoveryError("provider proven slugs are not sorted and unique")
    return document


def read_proven(root):
    """The durable keys, or None.  A corrupt state is never None."""

    if root is None:
        return None
    path = proven_path(root)
    if path.is_symlink():
        raise HackenProofDiscoveryError("provider proven state is a symlink")
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise HackenProofDiscoveryError("provider proven state is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise HackenProofDiscoveryError("provider proven state exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise HackenProofDiscoveryError("provider proven state is not strict JSON") from exc
    return validate_proven(document)


def proven_slugs(root):
    """Seed plus whatever has been durably proven since."""

    document = read_proven(root)
    stored = () if document is None else document["slugs"]
    return sorted(set(PROVEN_SEED) | set(stored))


def promoted_by(sweep):
    """Slugs this sweep proved: a readable document that named itself.

    read_one already refuses a document whose ``program`` differs from the slug
    that was asked for, so a CANDIDATE is exactly the successful, matching,
    readable case.  Nothing else promotes.
    """

    promoted = set()
    for row in sweep["programs"]:
        if row["outcome"] != "CANDIDATE":
            continue
        program = row["program"]
        if not isinstance(program, dict):
            continue
        slug = program["provider_program_key"]
        if slug != row["provider_program_key"]:
            continue
        if adapter.SLUG_RE.match(slug or ""):
            promoted.add(slug)
    return sorted(promoted)


def write_proven(root, slugs):
    """Union, sorted, atomic.  Nothing is ever removed here."""

    existing = read_proven(root)
    merged = set() if existing is None else set(existing["slugs"])
    for slug in slugs:
        if not isinstance(slug, str) or not adapter.SLUG_RE.match(slug or ""):
            raise HackenProofDiscoveryError("provider proven slug is invalid")
        merged.add(slug)
    if len(merged) > MAX_PROVEN_SLUGS:
        raise HackenProofDiscoveryError("provider proven state exceeds its bound")
    document = {
        "proven_kind": PROVEN_KIND,
        "provider_proven_schema_version": PROVEN_SCHEMA_VERSION,
        "slugs": sorted(merged),
    }
    validate_proven(document)
    payload = json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    path = proven_path(root, create=True)
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return document


def record_from_sweep(root, sweep):
    """Remember every slug this sweep proved.  Idempotent."""

    return write_proven(root, promoted_by(sweep))


# ------------------------------------------------------------------------ CLI


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise HackenProofDiscoveryError("hackenproof discovery arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--store-root", required=True)
    parser.add_argument("--proven-root")
    return parser


def main(argv=None):
    """Report the live discovery set.  Reads only; fetches nothing."""

    try:
        args = build_parser().parse_args(argv)
        discovery = discover(args.store_root, proven_root=args.proven_root)
    except (HackenProofDiscoveryError, OSError, ValueError) as exc:
        print(f"HACKENPROOF_DISCOVERY: FAILED ({type(exc).__name__})", file=sys.stderr)
        return 3
    print(
        json.dumps(
            {
                "inputs": len(discovery["inputs"]),
                "provider_proven_only": len(discovery["provider_proven"]),
                "public_exact": len(discovery["exact"]),
                "public_rows": discovery["public_rows"],
                "public_unresolved": discovery["public_unresolved"],
                "unresolved_not_proven": discovery["unresolved"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
