"""`identity-glue run`: the glue's own container.

It waits for authentik, then keeps authentik's configuration in the state OpsTend gave
(the Directory as a source) and its sign-in rules (a second factor for everyone, a
pause after three wrong passwords; see `protection`) at the start and every ten minutes.
Each part is tried even when another fails. A failure is logged and
tried again at the next round; the container does not stop for it, so that a Directory
that cannot be reached never makes the glue restart over and over.
"""

from __future__ import annotations

import signal
import sys
import threading
import time
from collections.abc import Callable, Mapping
from types import FrameType

from identity_glue import directory, first_password, protection, watch
from identity_glue.api import Api
from identity_glue.config import Config, load, secrets_of
from identity_glue.errors import GlueError

ROUND = 600.0  # seconds between rounds
RETRY = 60.0  # after a failed round
START_WAIT = 300.0  # for authentik at the start


def log(line: str) -> None:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    print(f"{stamp} {line}", file=sys.stderr, flush=True)


def one_round(config: Config, api: Api, first: bool) -> None:
    """Everything the glue keeps right; raises when a part failed."""
    api.wait_ready(START_WAIT)
    parts: list[tuple[str, Callable[[], str]]] = [
        (
            "sign-in rules",
            lambda: protection.ensure(
                api,
                by_name=config.pause_by_name,
                admin_needs_factor=config.admin_needs_factor,
            ),
        ),
        ("directory", lambda: directory.ensure_source(api, config, first=first)),
        (
            "first password",
            lambda: first_password.ensure(
                api, force=config.force_password_change, by_name=config.pause_by_name
            ),
        ),
    ]
    failed: list[str] = []
    for name, part in parts:
        try:
            log(f"{name}: {part()}")
        except GlueError as exc:
            failed.append(f"{name}: {exc}")
    if failed:
        raise GlueError("; ".join(failed))


def run(
    env: Mapping[str, str],
    *,
    api: Callable[[Config], Api] | None = None,
    stop: threading.Event | None = None,
    rounds: int | None = None,
    pause: Callable[[float], object] | None = None,
) -> int:
    """Run until stopped (SIGTERM, SIGINT), or for `rounds` rounds in tests."""
    stop = stop or threading.Event()
    pause = pause or stop.wait
    secrets = secrets_of(env)

    def redact(text: str) -> str:
        for secret in secrets:
            text = text.replace(secret, "[secret]")
        return text

    watching = threading.Event()  # the look at the Directory ends with the glue

    def stopped(signum: int, frame: FrameType | None) -> None:
        stop.set()
        watching.set()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, stopped)
        signal.signal(signal.SIGINT, stopped)
    try:
        config = load(env)
    except GlueError as exc:
        log(redact(str(exc)))
        return 1
    make = api or (lambda c: Api(c.url, c.token))
    client = make(config)
    watcher_api = make(config)
    watcher = threading.Thread(
        target=watch.watch,
        args=(config, watcher_api, watching, lambda line: log(redact(line))),
        name="directory-watch",
        daemon=True,
    )
    watcher.start()
    done = 0
    first = True
    log("identity-glue started")
    try:
        while not stop.is_set():
            wait = ROUND
            try:
                one_round(config, client, first)
                first = False
            except GlueError as exc:
                log(redact(f"not done, again in {int(RETRY)} s: {exc}"))
                wait = RETRY
            except Exception as exc:  # never let one round end the service
                log(redact(f"unexpected {type(exc).__name__}, again in {int(RETRY)} s: {exc}"))
                wait = RETRY
            done += 1
            if rounds is not None and done >= rounds:
                break
            pause(wait)
    finally:
        watching.set()
        watcher.join(timeout=5)
        client.close()
        watcher_api.close()
    log("identity-glue stopped")
    return 0
