"""The command `identity-glue <action> [-- arguments]`.

Every action prints one JSON document on stdout, the envelope of OpsTend's panel
standard (contract C4):

- success: `{"format": 1, "data": ...}`
- preview, when `OPSTEND_PREVIEW=1`: `{"format": 1, "effect": "<one sentence>"}`; a
  preview reads at most and changes nothing
- failure: `{"format": 1, "error": "<text for a person>"}`, exit code 1 (2 for a wrong
  call)

Arguments follow the action, after `--` (OpsTend appends `--` and the arguments; `--`
itself is never an argument). Actions with an input schema read one JSON object on
stdin. Errors and log lines never contain the secrets the glue was given.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Mapping
from typing import IO, Any

from identity_glue import __version__
from identity_glue.actions import ACTIONS
from identity_glue.api import Api
from identity_glue.config import Config, load, secrets_of
from identity_glue.core import Context, Data, Effect, Request, Result, UsageError
from identity_glue.errors import GlueError
from identity_glue.service import run

FORMAT = 1
MAX_OUTPUT = 1024 * 1024  # OpsTend reads at most 1 MiB
# OpsTend gives an action 60 seconds; authentik may still be starting.
ACTION_WAIT = 40.0


def envelope(result: Result) -> dict[str, Any]:
    if isinstance(result, Effect):
        return {"format": FORMAT, "effect": result.text}
    assert isinstance(result, Data)
    return {"format": FORMAT, "data": result.value}


def failure(text: str) -> dict[str, Any]:
    return {"format": FORMAT, "error": text}


def _input(stdin: IO[str]) -> dict[str, Any]:
    text = stdin.read()
    if not text.strip():
        return {}
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise UsageError("The input is not JSON.") from exc
    if not isinstance(value, dict):
        raise UsageError("The input is not a JSON object.")
    return value


def redactor(env: Mapping[str, str]) -> Callable[[str], str]:
    secrets = secrets_of(env)

    def redact(text: str) -> str:
        for secret in secrets:
            text = text.replace(secret, "[secret]")
        return text

    return redact


def default_api(config: Config) -> Api:
    return Api(config.url, config.token)


def execute(
    name: str,
    raw: list[str],
    *,
    env: Mapping[str, str],
    stdin: IO[str],
    api: Callable[[Config], Api] = default_api,
) -> tuple[dict[str, Any], int]:
    """Run one action; its envelope and exit code."""
    action = ACTIONS.get(name)
    if action is None:
        known = ", ".join(sorted(ACTIONS))
        return failure(f"Unknown action {name!r}; known: {known}."), 2
    redact = redactor(env)
    client: Api | None = None
    try:
        args = [a for a in raw if a != "--"]
        least, most = action.arguments
        if not least <= len(args) <= most:
            raise UsageError(f"{name} takes {least} to {most} arguments, not {len(args)}.")
        request = Request(
            args=args,
            # With arguments (OpsTend's `uses`) nothing is read from stdin.
            input=_input(stdin) if action.takes_input and not args else {},
            preview=env.get("OPSTEND_PREVIEW") == "1",
        )
        config = load(env)
        client = api(config)
        if action.uses_api:
            client.wait_ready(ACTION_WAIT)
        result = action.run(Context(config=config, api=client), request)
        out = envelope(result)
    except UsageError as exc:
        return failure(redact(str(exc))), 2
    except GlueError as exc:
        return failure(redact(str(exc))), 1
    except Exception as exc:  # a fault of the glue: say which kind, not more
        log(redact(f"{name}: unexpected {type(exc).__name__}: {exc}"))
        return failure(f"The glue failed unexpectedly ({type(exc).__name__})."), 1
    finally:
        if client is not None:
            client.close()
    if len(json.dumps(out)) > MAX_OUTPUT:
        return failure("The answer is larger than OpsTend reads (1 MiB)."), 1
    return out, 0


def log(line: str) -> None:
    print(line, file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("-h", "--help"):
        names = ", ".join(["run", *sorted(ACTIONS)])
        print(f"usage: identity-glue <action> [-- arguments]; actions: {names}")
        return 0 if args else 2
    if args[0] == "--version":
        print(f"identity-glue {__version__}")
        return 0
    if args[0] == "run":
        return run(os.environ)
    out, code = execute(args[0], args[1:], env=os.environ, stdin=sys.stdin)
    print(json.dumps(out, ensure_ascii=False, sort_keys=True))
    return code
