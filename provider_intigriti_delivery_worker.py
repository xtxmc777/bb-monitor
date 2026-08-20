#!/usr/bin/env python3

"""Hand accepted Intigriti targeting facts to the durable delivery ledger.

Everything this needs already exists and none of it was talking to the rest:
the producer records an accepted transition, the adapter knows which durable
facts that transition implies, the ledger knows how to owe one to a human, and
the handoff knows how to be released.  This is the wire between them, and it is
the first thing in the Intigriti path that can honestly say a change is
somebody else's problem now.

The ordering is the whole correctness argument and it runs in one direction
only.  A fact becomes durable PENDING in the ledger *before* it is recorded as
accepted, and a handoff is released *only* after every fact it could express is
accepted -- so the failure modes cost a repeat, never a silence.  Reading a
handoff releases nothing.  Deriving from it releases nothing.  Rendering it
releases nothing.  Attempting a submission that failed releases nothing.  Only
a durable PENDING does, because from that moment the retry belongs to the
delivery layer and the producer's copy is no longer the only evidence.

Telegram is deliberately not in that chain.  Waiting for SENT would make the
producer responsible for a transport it does not own, and would hold the
evidence hostage to an outage somewhere else entirely.

Nothing here reaches the network, and nothing here decides what a fact means:
the adapter decides what is representable, the ledger decides what is durable,
and this counts.
"""

import argparse
import json
import stat
import sys
from pathlib import Path

import provider_intigriti_delivery as ledger
import provider_intigriti_gate_adapter as adapter
import provider_intigriti_handoff as handoff


WORKER_SCHEMA_VERSION = 1

# There is no sender yet.  The word is chosen so nothing downstream can read
# this state as a delivery that happened.
LIVE_DELIVERY = "BLOCKED_NO_SENDER"

# Schema version 1 predates every part of this path: those records were derived
# under the Intigriti-local identity, consumed by the dry-run path, and were
# never candidates for delivery.  Nothing here can turn one into a fact -- the
# adapter refuses a transition carrying neither a deliverable flag nor a
# reviewed reason, which is correct and fails closed, but it fails the whole
# pass and so a single historical record would hide every later one behind it.
#
# So they are recognised for what they are and stepped over.  Stepped over, not
# handled: no fact, no acceptance, no prune, and the record is left exactly as
# it is.  That is safe for one reason only -- version 1 is provably pre-live
# state and the producer writes nothing but version 2 -- and it is deliberately
# not a migration, a generation, or a second opinion about the old dry run's
# acknowledgements, which live in another root this worker never reads.
HISTORICAL_HANDOFF_SCHEMA_VERSION = 1

DIR_MODE = 0o700


class DeliveryWorkerError(ValueError):
    """A local precondition failed.  Nothing ambiguous releases evidence."""


def verify_root(path, *, label, writable):
    path = Path(path)
    if not path.is_absolute():
        raise DeliveryWorkerError(f"{label} must be absolute")
    try:
        status = path.lstat()
    except OSError as exc:
        raise DeliveryWorkerError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISDIR(status.st_mode):
        raise DeliveryWorkerError(f"{label} is not a directory")
    if writable and stat.S_IMODE(status.st_mode) != DIR_MODE:
        raise DeliveryWorkerError(f"{label} mode is not 0700")
    return path


def deliverable_transitions(record):
    """The record's own transitions, addressed the way the adapter names them.

    Correlated rather than rebuilt: the adapter decides what is derivable and
    the record carries what was accepted, and a disagreement between the two is
    a reason to stop rather than to pick one.
    """

    indexed = {}
    for transition in record["transitions"]:
        if not transition.get("deliverable"):
            continue
        key = (transition["semantic_subject_id"],
               transition["transition_signature"])
        if key in indexed:
            raise DeliveryWorkerError("handoff repeats one durable fact")
        indexed[key] = transition
    return indexed


def _consume(record, *, measurement, delivery, counters):
    """One handoff, from derivation to acceptance.  Releases nothing itself."""

    if record["handoff_schema_version"] == HISTORICAL_HANDOFF_SCHEMA_VERSION:
        counters["historical_v1_skipped"] += 1
        return None

    known = adapter.read_ack(measurement, record["transition_id"])
    accepted = set(known["accepted_fact_keys"]) if known else set()
    indexed = deliverable_transitions(record)
    submissions = adapter.derive(record)
    counters["facts_derived"] += len(submissions)

    for item in submissions:
        if item["fact_key"] in accepted:
            # Already durable somewhere downstream; re-submitting would only
            # ask the ledger to tell us so again.
            counters["facts_already_accepted"] += 1
            continue
        transition = indexed.get((item["semantic_subject_id"],
                                  item["transition_signature"]))
        if transition is None:
            raise DeliveryWorkerError(
                "derived fact has no matching accepted transition")
        decision = ledger.submit(delivery, transition,
                                 program=record["program"])
        if decision["outcome"] == ledger.OUTCOME_OPENED:
            counters["deliveries_opened"] += 1
        elif decision["outcome"] == ledger.OUTCOME_REPEATED:
            # The occurrence is already durable: an interrupted earlier pass
            # got there first.  Idempotent, and just as owned.
            counters["deliveries_repeated"] += 1
        else:
            raise DeliveryWorkerError("ledger returned an unreviewed outcome")
        # Recorded per fact, not per handoff: a crash mid-record keeps what is
        # already durable instead of asking the ledger about it again.
        accepted.add(item["fact_key"])
        adapter.record_acceptance(measurement, record, sorted(accepted))

    document = adapter.record_acceptance(measurement, record, sorted(accepted))
    counters["unrepresentable_transitions"] += document["unrepresentable_count"]
    if adapter.prunable(document):
        counters["handoffs_prunable"] += 1
    else:
        counters["handoffs_retained"] += 1
    return document


def run_cycle(*, measurement_root, delivery_root):
    """One pass over every committed handoff.  No network, no transport."""

    measurement = verify_root(measurement_root, label="measurement root",
                              writable=True)
    delivery = verify_root(delivery_root, label="delivery root", writable=True)

    counters = {
        "deliveries_opened": 0,
        "deliveries_repeated": 0,
        "facts_already_accepted": 0,
        "facts_derived": 0,
        "handoffs_prunable": 0,
        "handoffs_retained": 0,
        "historical_v1_skipped": 0,
        "unrepresentable_transitions": 0,
    }
    records = handoff.read_all(measurement)
    counters["handoffs_seen"] = len(records)
    for record in records:
        _consume(record, measurement=measurement, delivery=delivery,
                 counters=counters)

    # Released last, and only what the adapter is willing to call finished.
    # ``prune`` takes the set rather than deciding anything itself, so the one
    # place that can free evidence is the one place that knows what is owed.
    prunable = adapter.acknowledged_transitions(measurement)
    counters["handoffs_pruned"] = handoff.prune(measurement,
                                                acknowledged=prunable)
    return {
        "live_delivery": LIVE_DELIVERY,
        "provider_requests": 0,
        "telegram_messages": 0,
        "worker_schema_version": WORKER_SCHEMA_VERSION,
        **{name: counters[name] for name in sorted(counters)},
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise DeliveryWorkerError("delivery worker arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--measurement-root", required=True)
    parser.add_argument("--delivery-root", required=True)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        summary = run_cycle(measurement_root=args.measurement_root,
                            delivery_root=args.delivery_root)
    except DeliveryWorkerError as exc:
        print(f"INTIGRITI_DELIVERY_WORKER: FAILED ({exc})", file=sys.stderr)
        return 3
    except (adapter.AdapterError, handoff.HandoffError,
            ledger.IntigritiDeliveryError) as exc:
        print(f"INTIGRITI_DELIVERY_WORKER: FAILED (DURABLE: {exc})",
              file=sys.stderr)
        return 4
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
