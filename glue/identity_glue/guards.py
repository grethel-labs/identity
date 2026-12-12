"""Sign-in in front of published names: OpsTend's contract C2.

A guard is one Proxy Provider of authentik in the mode `forward_single` for
`https://<hostname>`, one Application with it, the provider on the embedded outpost,
and a policy binding for each group allowed (none: anyone who can sign in). The public
entry asks the embedded outpost at `/outpost.goauthentik.io/auth/caddy` before each
request to the name.

The provider is OpsTend's by its name, `opstend-guard <hostname>`; the application's
slug is `opstend-<hostname with dots as dashes>` (with a short suffix when another
name already has that slug). Every step looks up what exists first, so repeating an
action, or finishing one a stopped glue left half-done, changes only what is missing.
"""

from __future__ import annotations

import hashlib
from typing import Any

from identity_glue import names
from identity_glue.api import Api
from identity_glue.core import Context, Data, Effect, Request, Result
from identity_glue.errors import GlueError

PREFIX = "opstend-guard "
EMBEDDED = "goauthentik.io/outposts/embedded"


def slug_for(hostname: str) -> str:
    return "opstend-" + hostname.replace(".", "-")


def provider_of(api: Api, hostname: str) -> dict[str, Any] | None:
    return api.first("/providers/proxy/", name__iexact=PREFIX + hostname)


def embedded_outpost(api: Api) -> dict[str, Any]:
    found = api.first("/outposts/instances/", managed__iexact=EMBEDDED)
    if found is None:
        raise GlueError("authentik has no embedded outpost; it checks sign-in for published names.")
    return found


def resolve_groups(api: Api, wanted: list[str]) -> dict[str, str]:
    """Group pk by name; every unknown group is named in the error."""
    found: dict[str, str] = {}
    for name in wanted:
        group = api.first("/core/groups/", name=name)
        if group is not None and group["name"] == name:
            found[name] = str(group["pk"])
    unknown = [n for n in wanted if n not in found]
    if unknown:
        raise GlueError(f"authentik has no group {', '.join(unknown)}.")
    return found


def free_slug(api: Api, hostname: str) -> str:
    slug = slug_for(hostname)
    if api.first("/core/applications/", slug=slug) is None:
        return slug
    # Another name turned into the same slug (a-b.x and a.b-x).
    return f"{slug}-{hashlib.sha256(hostname.encode()).hexdigest()[:8]}"


def ensure_provider(api: Api, hostname: str) -> dict[str, Any]:
    external = f"https://{hostname}"
    provider = provider_of(api, hostname)
    if provider is None:
        made: dict[str, Any] = api.post(
            "/providers/proxy/",
            {
                "name": PREFIX + hostname,
                "mode": "forward_single",
                "external_host": external,
                "authorization_flow": names.flow(api, names.AUTHORIZATION_FLOW),
                "invalidation_flow": names.flow(api, names.INVALIDATION_FLOW),
            },
        )
        return made
    if provider.get("mode") != "forward_single" or provider.get("external_host") != external:
        patched: dict[str, Any] = api.patch(
            f"/providers/proxy/{provider['pk']}/",
            {"mode": "forward_single", "external_host": external},
        )
        return patched
    return provider


def ensure_application(api: Api, hostname: str, provider: dict[str, Any]) -> dict[str, Any]:
    slug = provider.get("assigned_application_slug")
    if slug:
        found = api.first("/core/applications/", slug=slug)
        if found is not None:
            return found
    made: dict[str, Any] = api.post(
        "/core/applications/",
        {
            "name": hostname,
            "slug": free_slug(api, hostname),
            "provider": provider["pk"],
            "meta_launch_url": f"https://{hostname}",
            "policy_engine_mode": "any",
        },
    )
    return made


def ensure_outpost(api: Api, provider_pk: int) -> None:
    outpost = embedded_outpost(api)
    if provider_pk not in outpost["providers"]:
        api.patch(
            f"/outposts/instances/{outpost['pk']}/",
            {"providers": [*outpost["providers"], provider_pk]},
        )


def group_bindings(api: Api, target: str) -> list[dict[str, Any]]:
    return [b for b in api.all("/policies/bindings/", target=target) if b.get("group")]


def ensure_bindings(api: Api, target: str, wanted: dict[str, str]) -> None:
    current = group_bindings(api, target)
    have = {str(b["group"]) for b in current}
    for binding in current:
        if str(binding["group"]) not in wanted.values():
            api.delete(f"/policies/bindings/{binding['pk']}/")
    order = max((b.get("order", 0) for b in current), default=0)
    for name in sorted(wanted):
        if wanted[name] not in have:
            order += 1
            body = {"target": target, "group": wanted[name], "order": order}
            api.post("/policies/bindings/", body)


def guard_add(ctx: Context, request: Request) -> Result:
    hostname = names.hostname(request.args[0])
    wanted = names.groups(request.args[1] if len(request.args) > 1 else "")
    api = ctx.api
    by_name = resolve_groups(api, wanted)
    if request.preview:
        who = f"the groups {', '.join(wanted)}" if wanted else "anyone who can sign in"
        verb = "Keeps" if provider_of(api, hostname) else "Requires"
        return Effect(f"{verb} sign-in for https://{hostname}, open to {who}.")
    provider = ensure_provider(api, hostname)
    app = ensure_application(api, hostname, provider)
    ensure_outpost(api, int(provider["pk"]))
    ensure_bindings(api, str(app["pbm_uuid"]), by_name)
    return Data({"hostname": hostname, "groups": wanted})


def guard_remove(ctx: Context, request: Request) -> Result:
    hostname = names.hostname(request.args[0])
    api = ctx.api
    provider = provider_of(api, hostname)
    if request.preview:
        if provider is None:
            return Effect(f"Changes nothing: https://{hostname} requires no sign-in here.")
        return Effect(f"Stops requiring sign-in for https://{hostname}.")
    if provider is None:
        return Data({"hostname": hostname, "removed": False})
    outpost = embedded_outpost(api)
    if provider["pk"] in outpost["providers"]:
        api.patch(
            f"/outposts/instances/{outpost['pk']}/",
            {"providers": [p for p in outpost["providers"] if p != provider["pk"]]},
        )
    if provider.get("assigned_application_slug"):
        # Its policy bindings go with it.
        api.delete(f"/core/applications/{provider['assigned_application_slug']}/")
    api.delete(f"/providers/proxy/{provider['pk']}/")
    return Data({"hostname": hostname, "removed": True})


def guards(api: Api) -> list[dict[str, Any]]:
    out = []
    for provider in api.items("/providers/proxy/", mode__iexact="forward_single"):
        if not provider["name"].startswith(PREFIX):
            continue
        hostname = provider["name"].removeprefix(PREFIX)
        allowed: list[str] = []
        slug = provider.get("assigned_application_slug")
        app = api.first("/core/applications/", slug=slug) if slug else None
        if app is not None:
            bindings = group_bindings(api, str(app["pbm_uuid"]))
            allowed = sorted(b["group_obj"]["name"] for b in bindings if b.get("group_obj"))
        out.append({"hostname": hostname, "groups": allowed})
    return sorted(out, key=lambda g: g["hostname"])


def guard_list(ctx: Context, request: Request) -> Result:
    return Data(guards(ctx.api))
