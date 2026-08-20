#!/usr/bin/env python3

"""Send what the technical radar outbox already owes.  One message each.

The last hop, and the least clever thing in the lane.  It reads what is
durably PENDING, renders it with the radar's own renderer, hands the text to
the reviewed assets-channel sender, and writes SENT only after that sender came
back without complaint.

The renderer is not re-implemented here.  A second formatter would let the
stored event and the message drift apart, and then nothing anybody reviewed
would be what a reader receives.  The durable record is the canonical source:
whatever is rendered comes out of the event that was admitted, not out of a
fresh look at the world, so a message can never describe a change that the
outbox does not have written down.

Delivery is at-least-once and says so.  Telegram has no idempotency key, so a
send it accepts followed by a crash before SENT is durable costs exactly one
duplicate on the next drain.  Writing SENT first would turn that same crash
into a change nobody hears about, and a duplicate is a nuisance where a
silence is a miss.

Nothing here decides what changed, what it means, or whether it matters.  It
sends.
"""

import argparse
import importlib.util
import json
import stat
import sys
from pathlib import Path

import provider_technical_outbox as outbox
import provider_technical_radar as radar


REPOSITORY_ROOT = Path(__file__).resolve().parent
TELEGRAM_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_telegram.py"

SENDER_SCHEMA_VERSION = 1

_TELEGRAM_MODULE = None


class TechnicalSenderError(ValueError):
    """One closed failure type for the runner itself."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise TechnicalSenderError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise TechnicalSenderError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise TechnicalSenderError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    spec.loader.exec_module(module)
    return module


def telegram_sender():
    """The reviewed assets-channel sender, loaded only when something is sent.

    Lazily, so every offline test -- which injects its own sender and never
    reaches a transport -- stays free of the credential-reading module.  It is
    used only through ``send_message``, which takes text and knows nothing
    about providers, occurrences or accepted roots.
    """

    global _TELEGRAM_MODULE
    if _TELEGRAM_MODULE is None:
        _TELEGRAM_MODULE = _load_repository_module(
            TELEGRAM_MODULE_PATH, "provider_observation_telegram_technical_private")
    return _TELEGRAM_MODULE


def format_message(record):
    """One admitted event, rendered by the one radar renderer."""

    outbox.validate(record)
    return radar.render_event(record["event"])


def sender_for(env_file, *, transport=None):
    """Bind the reviewed assets-channel sender to one configuration."""

    def send(record):
        telegram = telegram_sender()
        telegram.send_message(format_message(record), env_file=env_file,
                              transport=transport)

    return send


def drain(root, send):
    """Send what is owed, mark what was acknowledged.  Nothing else.

    ``send`` is injected rather than imported so this function has no transport
    of its own and no path to a credential.  A failed send leaves the record
    PENDING and the next drain retries it, with no source change needed to
    trigger the retry -- which is the whole reason the outbox exists.
    """

    summary = {"failed": 0, "pending": 0, "sent": 0}
    failures = []
    for record in outbox.pending(root):
        try:
            send(record)
        except Exception as exc:
            summary["failed"] += 1
            summary["pending"] += 1
            # Reported by occurrence: two deliveries can share a transition
            # signature, and only one of them is the one that failed.
            failures.append({"occurrence_id": record["occurrence_id"],
                             "reason": type(exc).__name__})
            continue
        # The gap between the line above and the line below is the whole of the
        # at-least-once window: an acknowledged send followed by a crash costs
        # exactly one duplicate on the next drain.
        outbox.mark_sent(root, record)
        summary["sent"] += 1
    return summary, failures


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise TechnicalSenderError("technical sender arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--outbox-root", required=True)
    parser.add_argument("--env-file", required=True)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        summary, failures = drain(args.outbox_root,
                                  sender_for(args.env_file))
    except (TechnicalSenderError, outbox.TechnicalOutboxError,
            radar.TechnicalRadarError) as exc:
        print(f"TECHNICAL_SENDER: FAILED ({exc})", file=sys.stderr)
        return 3
    print(json.dumps({"failures": failures, "summary": summary},
                     sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
