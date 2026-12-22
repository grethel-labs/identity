"""Read the Directory now, and wait until authentik has it.

A change in the Directory reaches authentik at its next sync. Saving the source starts
one at once (`directory.ensure_source`); this action saves it and waits until that sync
is done, so that whoever changed a person or a group knows when it counts.
"""

from __future__ import annotations

import math
from typing import Any

from identity_glue import directory
from identity_glue.api import Api
from identity_glue.core import Context, Data, Effect, Request, Result
from identity_glue.errors import GlueError

# OpsTend gives an action 60 seconds, a part of which the container takes to start.
LIMIT = 45.0
# Not too often: authentik's answer takes the sync's lock for a moment to tell whether
# a sync runs.
EVERY = 2.0
# A failed sync is only believed after this long: until the new one reports, authentik
# still names the outcome of the one before.
SETTLE = 10.0


def _status(api: Api) -> dict[str, Any]:
    found: dict[str, Any] = api.get(f"/sources/ldap/{directory.SLUG}/sync/status/")
    return found


def _still_running(api: Api, deadline: float) -> None:
    while _status(api).get("is_running"):
        if api.clock() >= deadline:
            raise GlueError(
                "A sync of the Directory is running and has not finished in time; try again later."
            )
        api.sleep(EVERY)


def _failed(api: Api) -> GlueError:
    source = api.first("/sources/ldap/", slug=directory.SLUG) or {}
    check = (source.get("connectivity") or {}).get("__all__") or {}
    why = directory.readable(str(check["status"])) if check.get("status") != "ok" and check else ""
    return GlueError(
        "The sync of the Directory failed" + (f": {why}" if why else "; see source-status.")
    )


def source_sync(ctx: Context, request: Request) -> Result:
    config, api = ctx.config, ctx.api
    if config.directory is None:
        raise GlueError(config.directory_problem or "No Directory is connected.")
    if request.preview:
        return Effect("Reads the people and groups of the Directory now.")
    started = api.clock()
    deadline = started + LIMIT
    before = None
    if api.first("/sources/ldap/", slug=directory.SLUG) is not None:
        # One that runs already began before the change asked for: let it end first.
        _still_running(api, deadline)
        before = _status(api).get("last_successful_sync")
    directory.ensure_source(api, config, first=True)
    saved = api.clock()
    while True:
        api.sleep(EVERY)
        state = _status(api)
        if not state.get("is_running"):
            if state.get("last_successful_sync") not in (None, before):
                break
            if state.get("last_sync_status") == "error" and api.clock() - saved >= SETTLE:
                raise _failed(api)
        if api.clock() >= deadline:
            raise GlueError(
                "The sync of the Directory has not finished in time; it goes on. See source-status."
            )
    return Data(
        {
            "people": api.count("/sources/user_connections/ldap/", source__slug=directory.SLUG),
            "groups": api.count("/sources/group_connections/ldap/", source__slug=directory.SLUG),
            "seconds": math.ceil(api.clock() - started),
        }
    )
