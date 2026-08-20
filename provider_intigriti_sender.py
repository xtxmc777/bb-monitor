#!/usr/bin/env python3

"""Send what the Intigriti delivery ledger already owes.  One message each.

This is the last hop and deliberately the least clever thing in the chain.  It
reads what is durably PENDING, renders it with the renderer the dry run has
been previewing all along, hands it to the reviewed assets-channel sender, and
writes SENT only after that sender came back without complaint.

The renderer is not re-implemented here, and that is the point.  A second
formatter would mean the dry run and the live path could drift, and a preview
that no longer matches what gets sent is worse than no preview: it is a review
of something else.  ``render_occurrence`` is the one Intigriti formatter, so
what a reviewer read in the dry run is what a reader receives.

Delivery is at-least-once and says so.  Telegram offers no idempotency key, so
there is an unavoidable window: it accepts a message, this process dies before
SENT is durable, and the next drain sends that one again.  The alternative --
writing SENT before the send -- turns the same crash into a scope change nobody
is ever told about, and a duplicate is a nuisance where a silence is a miss.
No SENDING state and no journal are added to paper over it, because neither
closes the window; they only move it.

Nothing here decides what a fact means, what is durable, or what is owed.  It
sends.
"""

import argparse
import importlib.util
import json
import stat
import sys
from pathlib import Path

import provider_intigriti_alert as alert
import provider_intigriti_delivery as ledger


REPOSITORY_ROOT = Path(__file__).resolve().parent
TELEGRAM_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_telegram.py"

SENDER_SCHEMA_VERSION = 1

_TELEGRAM_MODULE = None


class IntigritiSenderError(ValueError):
    """One closed failure type for the runner itself."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise IntigritiSenderError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise IntigritiSenderError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise IntigritiSenderError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    spec.loader.exec_module(module)
    return module


def telegram_sender():
    """The reviewed assets-channel sender, loaded only when something is sent.

    Lazily, so every offline test -- which injects its own sender and never
    reaches a transport -- stays free of the credential-reading module.
    """

    global _TELEGRAM_MODULE
    if _TELEGRAM_MODULE is None:
        _TELEGRAM_MODULE = _load_repository_module(
            TELEGRAM_MODULE_PATH, "provider_observation_telegram_intigriti_private"
        )
    return _TELEGRAM_MODULE


def format_message(record):
    """One occurrence, rendered by the one Intigriti renderer.

    Not truncated here.  Every render this system can produce is a handful of
    lines about a single target, and the transport refuses anything over its
    own bound -- so an impossible message stops loudly as a stuck PENDING
    rather than going out as a claim somebody trimmed.
    """

    return alert.render_occurrence(
        ledger.as_transition(record),
        program_name=record["program_name"] or "(unnamed programme)",
        program_handle=record["program_handle"],
        confidentiality_level=record["confidentiality_level"],
        presence=None,
    )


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
    PENDING and the next drain retries it; no provider change is needed to
    trigger that retry, which is the property the whole ledger exists for.

    A durable record that cannot prove its own identity never reaches the loop:
    ``pending`` refuses it, and that refusal is meant to stop the drain rather
    than be counted as a transient failure.
    """

    summary = {"failed": 0, "pending": 0, "sent": 0}
    failures = []
    for record in ledger.pending(root):
        try:
            send(record)
        except Exception as exc:
            summary["failed"] += 1
            summary["pending"] += 1
            failures.append({"occurrence_id": record["occurrence_id"],
                             "reason": type(exc).__name__})
            continue
        # The gap between the line above and the line below is the whole of the
        # at-least-once window: an acknowledged send followed by a crash costs
        # exactly one duplicate on the next drain.
        ledger.mark_sent(root, record)
        summary["sent"] += 1
    return summary, failures


def run(*, state_root, env_file, transport=None):
    summary, failures = drain(state_root,
                              sender_for(env_file, transport=transport))
    result = dict(summary)
    result["sender_schema_version"] = SENDER_SCHEMA_VERSION
    if failures:
        result["delivery_failures"] = failures
    return result


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise IntigritiSenderError("sender arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--env-file", type=Path)
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.env_file is None:
            raise IntigritiSenderError("sending requires a telegram configuration")
        summary = run(state_root=args.state_root, env_file=args.env_file)
    except (IntigritiSenderError, ledger.IntigritiDeliveryError,
            alert.IntigritiAlertError) as exc:
        print(f"INTIGRITI_SENDER: FAILED ({exc})", file=sys.stderr)
        return 3
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
