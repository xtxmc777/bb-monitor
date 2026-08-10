#!/usr/bin/env python3

"""Minimal Telegram transport for accepted-delta alerts (slice 2A-2b.7n).

One event, one message, one HTTP request.  There is no queue, no retry, no
attachment and no sendDocument: a failed send is reported and stays failed,
because a retry loop that nobody is watching is how a bot ends up posting the
same alert twenty times.

The destination is fixed in code.  Scope movement belongs in the assets
channel, so this sender reads ``TG_ASSETS`` and nothing else; it cannot be
pointed at ``TG_PROGRAMS`` by configuration, because choosing the wrong
channel is not a runtime decision worth allowing.

The token never leaves this process.  It is read from the env file, used to
build the URL in memory, and never printed, logged, put in a process argument
or attached to an exception -- the request is made with urllib rather than a
subprocess precisely so the URL cannot appear in the process table where any
local user could read it.  Every failure message here is deliberately generic
for the same reason.

Everything is bounded: the message length, the response the sender is willing
to read, and the socket timeout that covers both connecting and reading.
Nothing from a Telegram response is ever written to durable evidence or store.
"""

import argparse
import importlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


REPOSITORY_ROOT = Path(__file__).resolve().parent
EVENT_MODULE_PATH = REPOSITORY_ROOT / "provider_observation_event.py"

TELEGRAM_API_ROOT = "https://api.telegram.org"
SEND_MESSAGE_METHOD = "sendMessage"

TOKEN_VARIABLE = "TELEGRAM_TOKEN"
# Fixed by contract: accepted scope deltas go to the assets channel.
DESTINATION_VARIABLE = "TG_ASSETS"

MAX_ENV_FILE_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 64 * 1024
CONNECT_TIMEOUT_SECONDS = 10
TOTAL_TIMEOUT_SECONDS = 20
SEND_ATTEMPTS = 1


class ObservationTelegramError(ValueError):
    """One closed failure type.  Its message never carries configuration."""


def _load_repository_module(path, private_name):
    status = path.lstat()
    if stat.S_ISLNK(status.st_mode) or not stat.S_ISREG(status.st_mode):
        raise ObservationTelegramError("repository module is not regular")
    if path.resolve().parent != REPOSITORY_ROOT:
        raise ObservationTelegramError("repository module escaped repository")
    spec = importlib.util.spec_from_file_location(private_name, path)
    if spec is None or spec.loader is None:
        raise ObservationTelegramError("repository module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_event = _load_repository_module(
    EVENT_MODULE_PATH, "provider_observation_event_telegram_private"
)


def load_configuration(env_file):
    """Read the token and the assets channel.  Fails closed, tells nothing.

    The returned values are secrets: no caller may print them, and every
    error raised here is deliberately shapeless so a failure cannot become an
    oracle for what the file contains.
    """

    path = Path(env_file)
    try:
        if path.is_symlink():
            raise ObservationTelegramError("telegram configuration is unsafe")
        status = path.stat()
        if not stat.S_ISREG(status.st_mode):
            raise ObservationTelegramError("telegram configuration is unsafe")
        if status.st_size > MAX_ENV_FILE_BYTES:
            raise ObservationTelegramError("telegram configuration is unsafe")
        text = path.read_text(encoding="utf-8")
    except ObservationTelegramError:
        raise
    except (OSError, UnicodeError) as exc:
        raise ObservationTelegramError(
            "telegram configuration is unavailable"
        ) from exc

    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        values[name.strip()] = value.strip().strip('"').strip("'")

    token = values.get(TOKEN_VARIABLE, "")
    destination = values.get(DESTINATION_VARIABLE, "")
    if not token:
        raise ObservationTelegramError(
            f"{TOKEN_VARIABLE} is missing from the telegram configuration"
        )
    if not destination:
        raise ObservationTelegramError(
            f"{DESTINATION_VARIABLE} is missing from the telegram configuration"
        )
    return token, destination


def _default_transport(url, payload, *, timeout):
    """One bounded HTTPS POST.  The URL carries the token and is never logged."""

    if not url.startswith(f"{TELEGRAM_API_ROOT}/"):
        raise ObservationTelegramError("telegram endpoint is not the API root")
    request = urllib.request.Request(
        url,
        data=urllib.parse.urlencode(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.read(MAX_RESPONSE_BYTES)


def send_message(
    text,
    *,
    env_file,
    transport=None,
    timeout=CONNECT_TIMEOUT_SECONDS,
):
    """Send exactly one message to the assets channel and report metadata only."""

    if not isinstance(text, str) or not text:
        raise ObservationTelegramError("message text is empty")
    if len(text) > _event.MAX_MESSAGE_CHARS:
        raise ObservationTelegramError("message text exceeds its bound")

    token, destination = load_configuration(env_file)
    url = f"{TELEGRAM_API_ROOT}/bot{token}/{SEND_MESSAGE_METHOD}"
    payload = {
        "chat_id": destination,
        "disable_web_page_preview": "true",
        "text": text,
    }
    send = transport if transport is not None else _default_transport

    started = time.monotonic()
    try:
        status, body = send(url, payload, timeout=timeout)
    except ObservationTelegramError:
        raise
    except urllib.error.HTTPError as exc:
        # Never re-raise the original: its str() contains the request URL.
        raise ObservationTelegramError(
            f"telegram refused the message with status {exc.code}"
        ) from None
    except Exception as exc:
        raise ObservationTelegramError(
            f"telegram transport failed ({type(exc).__name__})"
        ) from None
    elapsed = time.monotonic() - started

    if elapsed > TOTAL_TIMEOUT_SECONDS:
        raise ObservationTelegramError("telegram transport exceeded its budget")
    if not isinstance(status, int) or not 200 <= status < 300:
        raise ObservationTelegramError(
            f"telegram refused the message with status {status}"
        )
    try:
        document = json.loads(
            (body or b"")[:MAX_RESPONSE_BYTES].decode("utf-8", errors="strict")
        )
        acknowledged = bool(document.get("ok"))
    except (UnicodeError, ValueError):
        raise ObservationTelegramError("telegram response is not readable") from None
    if not acknowledged:
        raise ObservationTelegramError("telegram did not acknowledge the message")

    # Metadata only. No token, no chat id, no URL, no response body.
    return {
        "destination_variable": DESTINATION_VARIABLE,
        "elapsed_seconds": round(elapsed, 3),
        "http_status": status,
        "message_char_count": len(text),
        "send_attempts": SEND_ATTEMPTS,
        "telegram_ok": acknowledged,
    }


def send_event(event, *, env_file, prefix=None, transport=None):
    """Format one notification event and send it exactly once."""

    text = _event.format_telegram_message(event)
    if prefix:
        text = f"{prefix} {text}"
        if len(text) > _event.MAX_MESSAGE_CHARS:
            text = text[: _event.MAX_MESSAGE_CHARS - 1] + "…"
    return send_message(text, env_file=env_file, transport=transport)


def send_delta(delta, *, env_file, prefix=None, transport=None):
    """Send one message per notification event the delta produces.

    A metadata-only change produces no event, so it produces no request: the
    filter lives in the event layer and this transport never second-guesses it.
    """

    results = []
    for event in _event.build_events(delta):
        results.append(
            send_event(event, env_file=env_file, prefix=prefix, transport=transport)
        )
    return results


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ObservationTelegramError("telegram arguments are invalid")


def build_parser():
    parser = SafeArgumentParser(add_help=False)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("--message-file", required=True, type=Path)
    parser.add_argument("--prefix")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        text = args.message_file.read_text(encoding="utf-8").rstrip("\n")
        if args.prefix:
            text = f"{args.prefix} {text}"
        acknowledgement = send_message(text, env_file=args.env_file)
    except (ObservationTelegramError, OSError, UnicodeError) as exc:
        # The message is already free of configuration by construction.
        print(f"OBSERVATION_TELEGRAM: FAILED ({exc})", file=sys.stderr)
        return 3
    print(json.dumps(acknowledgement, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
