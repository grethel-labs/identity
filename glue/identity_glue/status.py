"""The state of the service, and the password of its emergency account."""

from __future__ import annotations

from typing import Any

from identity_glue import directory, guards
from identity_glue.core import Context, Data, Effect, Request, Result
from identity_glue.errors import GlueError
from identity_glue.people import PEOPLE_TYPES


def status(ctx: Context, request: Request) -> Result:
    api = ctx.api
    version = api.get("/admin/version/")
    source = api.first("/sources/ldap/", slug=directory.SLUG)
    if ctx.config.directory is None and (source is None or not source.get("enabled")):
        state = "not used"
    else:
        check = ((source or {}).get("connectivity") or {}).get("__all__") or {}
        state = "connected" if check.get("status") == "ok" else "not connected"
    data: dict[str, Any] = {
        "version": version["version_current"],
        # It answered (the readiness check passed before this action ran).
        "healthy": True,
        "directory": state,
        "guards": len(guards.guards(api)),
        "people": api.count("/core/users/", type=PEOPLE_TYPES),
    }
    return Data(data)


def admin_password(ctx: Context, request: Request) -> Result:
    if request.preview:
        return Effect("Shows the password of the emergency account akadmin; changes nothing.")
    if not ctx.config.admin_password:
        raise GlueError("The glue was not given the password of the emergency account.")
    return Data({"username": "akadmin", "password": ctx.config.admin_password})
