#!/usr/bin/env python3

"""Intigriti adapter: committed handoff -> provider-neutral gate submissions.

The gate owns delivery; this owns interpretation.  By the time a record
reaches here, Intigriti's own layers have already decided that a targeting
change is real, that a tier whose meaning the provider never published stays
undetermined, and that a type or value replacement is one subject leaving and
a different one arriving.  This translates those decisions into the shared
durable shape and nothing more.

One upstream transition is not one occurrence.  A value replacement yields two
durable facts on two different subjects, so acknowledgement has to be counted
per fact: a handoff becomes gate-acknowledged only when *every* fact derived
from it has been durably accepted, and a partial acceptance must never look
like a whole one.  That is the boundary the Intigriti producer has been missing
-- until now nothing could tell it a transition was safely somebody else's
problem, which is why its records were never eligible for collection.

Deterministic identity is what makes this safe without a transaction.  Retrying
a partly-accepted transition re-derives the same subjects and signatures, so
the facts already accepted come back as repeats and only the missing ones
open.  Telegram is irrelevant here: once the gate has durably accepted an
occurrence, delivery and its retries belong to the gate, and waiting for a
message to be sent would make the producer responsible for something it does
not own.
"""

import json
import os
import stat
from pathlib import Path

import provider_delivery_gate as gate
import provider_intigriti_alert as alert


ADAPTER_SCHEMA_VERSION = 1

ACK_DIRECTORY = "gate-acknowledged"
DIR_MODE = 0o700
FILE_MODE = 0o600
MAX_STATE_BYTES = 256 * 1024

# The alert layer's fact names are its own; the gate's are shared.  Mapping
# them here keeps the translation in one place instead of letting either side
# quietly adopt the other's vocabulary.
FACT_MAPPING = {
    alert.FACT_ASSET_ADDED: gate.FACT_ASSET_ADDED,
    alert.FACT_ASSET_REMOVED: gate.FACT_ASSET_REMOVED,
    alert.FACT_ASSET_STATUS_CHANGED: gate.FACT_ASSET_STATUS_CHANGED,
    alert.FACT_ASSET_TIER_CHANGED: gate.FACT_ASSET_TIER_CHANGED,
}

ACK_FIELDS = (
    "accepted_fact_keys",
    "adapter_schema_version",
    "complete",
    "expected_fact_keys",
    "provider",
    "transition_id",
)


class AdapterError(ValueError):
    """One closed failure type.  A partial acceptance is never a whole one."""


def _canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def fact_key(subject_id, signature):
    """What identifies a durable fact before the gate assigns a sequence.

    Occurrence ids cannot be used for acknowledgement bookkeeping: the sequence
    is the gate's to decide at submit time, so the adapter would have to guess
    it.  Subject plus signature is exactly the fact, and is knowable here.
    """

    return f"{subject_id}:{signature}"


def derive(record):
    """Every gate submission implied by one committed handoff.

    A type or value replacement produces two, deliberately: the subject *is*
    (type, value), so moving either half means one subject left and a different
    one arrived.  The alert text may still summarise the pair as "changed".
    """

    if not isinstance(record, dict) or "transitions" not in record:
        raise AdapterError("handoff record is malformed")
    if record.get("targeting_change_count", 0) <= 0:
        raise AdapterError("handoff carries no targeting change")
    program_key = record["program_key"]
    submissions = []
    for transition in record["transitions"]:
        mapped = FACT_MAPPING.get(transition["fact_type"])
        if mapped is None:
            raise AdapterError("transition fact type has no gate equivalent")
        built = gate.fact(
            provider=gate.PROVIDER_INTIGRITI,
            canonical_program_key=program_key,
            asset_type=transition["asset_type"],
            canonical_value=transition["value"],
            fact_type=mapped,
            old_state=transition["old_status"],
            new_state=transition["new_status"],
        )
        subject_id = gate.semantic_subject_id(built)
        signature = gate.transition_signature(built)
        submissions.append({
            "fact": built,
            "fact_key": fact_key(subject_id, signature),
            "semantic_subject_id": subject_id,
            "transition_signature": signature,
            "upstream_transition_id": record["transition_id"],
        })
    return submissions


def expected_fact_keys(record):
    return sorted({item["fact_key"] for item in derive(record)})


# ---------------------------------------------------------------- ack state


def _directory(state_root, *, create=False):
    path = Path(state_root) / ACK_DIRECTORY
    if create:
        path.mkdir(mode=DIR_MODE, parents=True, exist_ok=True)
        if stat.S_IMODE(path.stat().st_mode) != DIR_MODE:
            path.chmod(DIR_MODE)
    return path


def read_ack(state_root, transition_id):
    path = _directory(state_root) / f"{transition_id}.json"
    try:
        payload = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise AdapterError("acknowledgement is unreadable") from exc
    if len(payload) > MAX_STATE_BYTES:
        raise AdapterError("acknowledgement exceeds its bound")
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise AdapterError("acknowledgement is not strict JSON") from exc
    if not isinstance(document, dict) or set(document) != set(ACK_FIELDS):
        raise AdapterError("acknowledgement schema mismatch")
    return document


def _write(path, document):
    temporary = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    data = _canonical(document)
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    os.replace(temporary, path)


def record_acceptance(state_root, record, accepted_fact_keys):
    """Note which derived facts the gate has durably accepted.

    Accumulative on purpose: a retry after a crash mid-transition adds the
    facts that were missing rather than replacing what was already known, so a
    transition accepted in two attempts still completes exactly once.
    """

    expected = expected_fact_keys(record)
    known = read_ack(state_root, record["transition_id"])
    accepted = set(known["accepted_fact_keys"]) if known else set()
    accepted |= {key for key in accepted_fact_keys if key in set(expected)}
    document = {
        "accepted_fact_keys": sorted(accepted),
        "adapter_schema_version": ADAPTER_SCHEMA_VERSION,
        "complete": set(expected) <= accepted,
        "expected_fact_keys": expected,
        "provider": gate.PROVIDER_INTIGRITI,
        "transition_id": record["transition_id"],
    }
    path = _directory(state_root, create=True) / f"{record['transition_id']}.json"
    _write(path, document)
    return document


def gate_acknowledged(state_root, transition_id):
    """Whether every fact of this transition is durably somebody else's."""

    document = read_ack(state_root, transition_id)
    return bool(document and document["complete"])


def acknowledged_transitions(state_root):
    """The set a producer may safely pass to handoff pruning.

    Deliberately only the complete ones.  A transition whose second fact never
    landed is not finished, and freeing it would discard the evidence needed to
    finish it.
    """

    path = _directory(state_root)
    if not path.is_dir():
        return set()
    complete = set()
    for entry in path.glob("*.json"):
        try:
            document = json.loads(entry.read_bytes().decode("utf-8"))
        except (OSError, UnicodeError, ValueError):
            continue
        if document.get("complete"):
            complete.add(document.get("transition_id"))
    complete.discard(None)
    return complete
