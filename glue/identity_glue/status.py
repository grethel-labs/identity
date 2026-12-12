"""The state of the service, and the password of its emergency account."""

from __future__ import annotations

from typing import Any

from identity_glue.core import Context, Data, Effect, Request, Result
from identity_glue.errors import GlueError


def status(ctx: Context, request: Request) -> Result:
    version = ctx.api.get("/admin/version/")
    data: dict[str, Any] = {"version": version["version_current"], "healthy": True}
    return Data(data)


def admin_password(ctx: Context, request: Request) -> Result:
    if request.preview:
        return Effect("Shows the password of the emergency account akadmin; changes nothing.")
    if not ctx.config.admin_password:
        raise GlueError("The glue was not given the password of the emergency account.")
    return Data({"username": "akadmin", "password": ctx.config.admin_password})
