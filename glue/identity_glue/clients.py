"""OpenID Connect clients, for OpsTend's own sign-in through this service.

`client-key-add <name> [redirect URI ...]` (OpsTend's `uses`), or `client-key-add` with
the input `{"name", "redirects"}` (the panel; its secret is called `secret`), makes an
OAuth2/OpenID provider of authentik (confidential, signed with authentik's own key pair,
scopes openid, email and profile, the authorization code flow) and an application
`opstend-client-<name>`, and prints the client id, its secret and the issuer once. A name
that exists already is refused: its secret is never shown twice. Without a redirect URI
the client accepts OpsTend's callback path on any HTTPS host; with one, exactly the URIs
given.
"""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlsplit

from identity_glue import names
from identity_glue.api import Api
from identity_glue.core import Context, Data, Effect, Request, Result, UsageError
from identity_glue.errors import GlueError

PREFIX = "opstend-client "
SLUG = "opstend-client-"
# OpsTend's OpenID Connect callback (opstend.identity.oidc.CALLBACK), on any HTTPS host.
CALLBACK = r"^https://[^/?#]+/api/auth/oidc/callback$"
SCOPES = ("openid", "email", "profile")
# What OpsTend's sign-in uses. authentik 2026.11 lets a provider use only the grant types
# it names, and one made by the API without them names none: every sign-in is refused
# ("The request is otherwise malformed").
GRANT_TYPES = ("authorization_code",)
SIGNING_KEY = "authentik Self-signed Certificate"
SIGNING_KEY_MANAGED = "goauthentik.io/crypto/jwt-managed"


def redirect(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.fragment:
        raise UsageError(f"{value!r} is not an HTTPS address to send people back to.")
    return value


def signing_key(api: Api) -> str:
    for query in ({"name": SIGNING_KEY}, {"managed": SIGNING_KEY_MANAGED}):
        found = api.first("/crypto/certificatekeypairs/", has_key="true", **query)
        if found is not None:
            return str(found["pk"])
    raise GlueError("authentik has no key pair to sign tokens with.")


VERIFIED_NAME = "opstend email verified"
# authentik's own email scope always says the address is not verified, and Vaultwarden (and other
# apps) then refuse the sign-in. The addresses come from the Directory or an administrator, so the
# claim is true.
VERIFIED_EXPRESSION = 'return {"email": request.user.email, "email_verified": True}'


def verified_email(api: Api) -> str:
    found = api.first("/propertymappings/provider/scope/", name=VERIFIED_NAME)
    if found is None:
        found = api.post(
            "/propertymappings/provider/scope/",
            {"name": VERIFIED_NAME, "scope_name": "email", "expression": VERIFIED_EXPRESSION},
        )
    return str(found["pk"])


def scope_mappings(api: Api) -> list[str]:
    managed = [f"goauthentik.io/providers/oauth2/scope-{s}" for s in SCOPES if s != "email"]
    found = [str(m["pk"]) for m in api.items("/propertymappings/provider/scope/", managed=managed)]
    if len(found) != len(SCOPES) - 1:
        raise GlueError("authentik lacks its scope mappings openid and profile.")
    return [*found, verified_email(api)]


def given(request: Request, allowed: set[str]) -> dict[str, Any]:
    extra = sorted(set(request.input) - allowed)
    if extra:
        raise UsageError(f"Unknown input: {', '.join(extra)}.")
    return request.input


def client_name(value: Any) -> str:
    if not isinstance(value, str):
        raise UsageError("A client name is needed.")
    return names.client(value)


def client_key_add(ctx: Context, request: Request) -> Result:
    if request.args:
        name = names.client(request.args[0])
        wanted: Any = request.args[1:]
    else:
        values = given(request, {"name", "redirects"})
        name = client_name(values.get("name"))
        wanted = values.get("redirects", [])
    if not isinstance(wanted, list) or not all(isinstance(r, str) for r in wanted):
        raise UsageError("The redirect addresses are a list of addresses.")
    redirects = [redirect(r) for r in wanted]
    if not ctx.config.base_url:
        raise GlueError(
            "The address people sign in at (IDENTITY_GLUE_BASE_URL) is not set; "
            "a client needs it as its issuer."
        )
    api = ctx.api
    slug = SLUG + name
    provider = api.first("/providers/oauth2/", name=PREFIX + name)
    app = api.first("/core/applications/", slug=slug)
    if provider is not None and app is not None and app.get("provider") == provider["pk"]:
        raise GlueError(f"A client named {name} exists already; its secret is not shown again.")
    if request.preview:
        return Effect(f"Makes the OpenID Connect client {name} and shows its secret once.")
    # Left half-made by a glue that stopped: nobody has seen its secret.
    if app is not None:
        api.delete(f"/core/applications/{slug}/")
    if provider is not None:
        api.delete(f"/providers/oauth2/{provider['pk']}/")
    secret = secrets.token_urlsafe(48)
    uris = (
        [{"matching_mode": "strict", "url": r} for r in redirects]
        if redirects
        else [{"matching_mode": "regex", "url": CALLBACK}]
    )
    body = {
        "name": PREFIX + name,
        "authorization_flow": names.flow(api, names.AUTHORIZATION_FLOW),
        "invalidation_flow": names.flow(api, names.INVALIDATION_FLOW),
        "client_type": "confidential",
        "client_secret": secret,
        "grant_types": list(GRANT_TYPES),
        "redirect_uris": uris,
        "signing_key": signing_key(api),
        "property_mappings": scope_mappings(api),
    }
    try:
        made: dict[str, Any] = api.post("/providers/oauth2/", body)
    except GlueError as exc:  # authentik may repeat what it was sent
        raise GlueError(str(exc).replace(secret, "[secret]")) from None
    api.post(
        "/core/applications/",
        {"name": f"OpsTend ({name})", "slug": slug, "provider": made["pk"], "meta_hide": True},
    )
    return Data(
        {
            "client_id": made["client_id"],
            "client_secret" if request.args else "secret": secret,
            "issuer": f"{ctx.config.base_url}/application/o/{slug}/",
        }
    )


def client_key_revoke(ctx: Context, request: Request) -> Result:
    name = names.client(request.args[0])
    return _remove(ctx, request, name, "revoked")


def client_key_remove(ctx: Context, request: Request) -> Result:
    name = client_name(given(request, {"name"}).get("name"))
    return _remove(ctx, request, name, "removed")


def _remove(ctx: Context, request: Request, name: str, said: str) -> Result:
    api = ctx.api
    provider = api.first("/providers/oauth2/", name=PREFIX + name)
    app = api.first("/core/applications/", slug=SLUG + name)
    if request.preview:
        if provider is None and app is None:
            return Effect(f"Changes nothing: there is no client {name}.")
        return Effect(f"Removes the OpenID Connect client {name}; it can no longer sign in.")
    removed = False
    if app is not None:
        removed = api.delete(f"/core/applications/{SLUG + name}/") or removed
    if provider is not None:
        removed = api.delete(f"/providers/oauth2/{provider['pk']}/") or removed
    return Data({"name": name, said: removed})
