"""Look at the Directory for people who were added or whose password was set again.

authentik's own sync of the Directory runs on a schedule of hours. A person added or
reset in the panel would wait for it, so the glue looks at the Directory every few
seconds (one LDAPS search with the source's read account: `uid` and `krbLastPwdChange` of
everybody) and, when the answer differs from the last one, saves the source in authentik,
which starts a sync at once. Nothing but a digest of those two attributes is kept; no
password and no other data of a person.
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable
from typing import Any

from ldap3.core.exceptions import LDAPException

from identity_glue import directory, lookup
from identity_glue.api import Api
from identity_glue.config import Config
from identity_glue.errors import GlueError

ATTRIBUTES = ("uid", "krbLastPwdChange")
PAGE = 1000
PAGED = "1.2.840.113556.1.4.319"  # the simple paged results control


def snapshot(config: Config, *, connect: Callable[..., Any] | None = None) -> str:
    """A digest of the people of the Directory and when each last had a password set."""
    given = config.directory
    if given is None:
        raise GlueError("No Directory is connected.")
    lines: list[str] = []
    try:
        with lookup.connect(config, connect) as connection:
            cookie: bytes | None = None
            while True:  # every page, so that nobody past the first thousand is missed
                connection.search(
                    f"{lookup.PEOPLE},{given.base_dn}",
                    "(objectClass=inetOrgPerson)",
                    attributes=list(ATTRIBUTES),
                    paged_size=PAGE,
                    paged_cookie=cookie,
                )
                lines.extend(
                    f"{e.uid.value}|{e.krbLastPwdChange.value}" for e in connection.entries
                )
                controls = (connection.result or {}).get("controls") or {}
                cookie = controls.get(PAGED, {}).get("value", {}).get("cookie")
                if not cookie:
                    break
    except LDAPException as exc:
        raise GlueError(f"The Directory cannot be read: {type(exc).__name__}.") from None
    return hashlib.sha256("\n".join(sorted(lines)).encode()).hexdigest()


def watch(
    config: Config,
    api: Api,
    stop: threading.Event,
    log: Callable[[str], None],
    *,
    look: Callable[[Config], str] = snapshot,
) -> None:
    """Until `stop`: when the Directory's people changed, sync them into authentik now."""
    if config.directory is None or config.sync_watch_seconds <= 0:
        return
    last: str | None = None
    while not stop.wait(config.sync_watch_seconds):
        try:
            now = look(config)
            if last is not None and now != last:
                directory.ensure_source(api, config, first=True)
                log("directory: people changed; sync started")
            last = now
        except GlueError as exc:
            log(f"directory watch: {config.redact(str(exc))}")
        except Exception as exc:  # never let the look end the glue
            log(f"directory watch: unexpected {type(exc).__name__}")
