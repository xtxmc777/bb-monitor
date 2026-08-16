#!/usr/bin/env python3

"""The only sender of reconciled Bugcrowd occurrences (slice 2A-2d.2b).

Two source processes submit witnesses and neither of them sends anything; this
runner is the other half.  It reads the shared occurrence state, takes what is
still owed, sends it, and marks it delivered -- and it does nothing else.  It
performs no provider request, collects nothing, and holds write access to one
directory, so a Telegram outage here cannot reach the process that observed the
provider.

The message is deliberately source-neutral.  A reconciled occurrence may have
been witnessed by the public mirror, by the authenticated account, or by both,
and saying which would be a visibility claim this project has not earned the
right to make.  It says what changed and where, and stops there.
"""

import argparse
import importlib
import importlib.util
import json
from pathlib import Path
import stat
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parent
GATE_MODULE_PATH = REPOSITORY_ROOT / "provider_bugcrowd_reconcile_delivery.py"
TELEGRAM_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_telegram.py"

MAX_VALUE_CHARS = 200
MAX_URL_CHARS = 300

HEADINGS = {
    "SCOPE_ASSET_ADDED": "BUGCROWD SCOPE ADDED",
    "SCOPE_ASSET_REMOVED": "BUGCROWD SCOPE REMOVED",
}


class ReconcileWorkerError(ValueError):
    """One closed failure type for the runner itself."""


def _load(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ReconcileWorkerError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ReconcileWorkerError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ReconcileWorkerError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules[private_name] = module
    spec.loader.exec_module(module)
    return module


_gate = _load(GATE_MODULE_PATH, "provider_bugcrowd_reconcile_delivery_worker_private")
_telegram = _load(
    TELEGRAM_MODULE_PATH, "provider_observation_telegram_worker_private"
)


def _truncate(value, limit=MAX_VALUE_CHARS):
    if not isinstance(value, str) or not value:
        return None
    return value if len(value) <= limit else value[: limit - 1] + "…"


def format_message(record):
    """Render one reconciled occurrence.  No source, no visibility claim."""

    heading = HEADINGS.get(record["fact_type"])
    if heading is None:
        raise ReconcileWorkerError("occurrence fact type is not deliverable")
    name = record.get("program_name") or record.get("program_slug") or "unknown"
    lines = [f"[{heading}] Bugcrowd — {_truncate(name)}", ""]
    if record.get("program_slug"):
        lines.append(f"Slug: {_truncate(record['program_slug'])}")
    asset = _truncate(record.get("canonical_asset_value")) or "unknown"
    kind = record.get("asset_type")
    lines.append(f"Asset: {asset}" + (f"  [{kind}]" if kind else ""))
    status = record.get("new_scope_status") or record.get("old_scope_status")
    if status:
        lines.append(f"Status: {status}")
    if record.get("program_url"):
        lines += ["", "Program:", _truncate(record["program_url"], MAX_URL_CHARS)]
    message = "\n".join(line for line in lines if line is not None)
    if len(message) > _telegram._event.MAX_MESSAGE_CHARS:
        message = message[: _telegram._event.MAX_MESSAGE_CHARS - 1] + "…"
    return message


def sender_for(env_file, *, transport=None):
    """Bind the reviewed assets-channel sender to one env file."""

    def send(record):
        _telegram.send_message(
            format_message(record), env_file=env_file, transport=transport
        )

    return send


def rollback_ready(state_root):
    """Report whether this worker is safe to disable.  Sends nothing."""

    return _gate.rollback_ready(state_root)


def run(*, state_root, env_file, transport=None):
    summary, failures = _gate.drain(
        state_root, sender_for(env_file, transport=transport)
    )
    result = dict(summary)
    if failures:
        result["delivery_failures"] = failures
    return result


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ReconcileWorkerError("reconciliation worker arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--state-root", required=True, type=Path)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--require-drained", action="store_true")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.require_drained:
            # The rollback guard: refuse to report success while somebody is
            # still owed a message only this worker can send.
            verdict = rollback_ready(args.state_root)
            print(json.dumps(verdict, sort_keys=True))
            return 0 if verdict["ready"] else 1
        if args.env_file is None:
            raise ReconcileWorkerError("sending requires a telegram configuration")
        summary = run(state_root=args.state_root, env_file=args.env_file)
    except (
        ReconcileWorkerError,
        _gate.ReconcileDeliveryError,
        _telegram.ObservationTelegramError,
        OSError,
    ) as exc:
        print(
            f"RECONCILE_WORKER: FAILED ({type(exc).__name__})", file=sys.stderr
        )
        return 3
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary.get("delivery_failures") else 0


if __name__ == "__main__":
    raise SystemExit(main())
