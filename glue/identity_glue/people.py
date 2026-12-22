"""People who can sign in, guests, and second factors.

People come from the Directory (kept by authentik under the source's path) or are
accounts of this service ("own"): the emergency account akadmin and guests. Guests are
made and removed here; people of the Directory are managed in the Directory.
"""

from __future__ import annotations

import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from identity_glue import lookup, names, protection
from identity_glue.api import Api
from identity_glue.core import Context, Data, Effect, Request, Result, UsageError
from identity_glue.directory import PEOPLE_PATH
from identity_glue.errors import GlueError

EMERGENCY = "akadmin"
# How long the window for the emergency account's second factor stays open.
ENROL_MINUTES = 15
PEOPLE_TYPES = ["internal", "external"]  # not the service accounts
EMAIL = re.compile(r"[^@\s]+@[^@\s]+")
# The app labels of second factors and the admin API path of each.
SECOND_FACTORS = {
    "authentik_stages_authenticator_totp": "totp",
    "authentik_stages_authenticator_webauthn": "webauthn",
    "authentik_stages_authenticator_static": "static",
    "authentik_stages_authenticator_duo": "duo",
    "authentik_stages_authenticator_sms": "sms",
    "authentik_stages_authenticator_email": "email",
}


def source_of(user: dict[str, Any]) -> str:
    return "directory" if str(user.get("path", "")).startswith(PEOPLE_PATH) else "own"


def people(ctx: Context, request: Request) -> Result:
    return Data(
        [
            {
                "username": u["username"],
                "name": u.get("name") or "",
                "source": source_of(u),
                "active": bool(u.get("is_active")),
                "last_login": u.get("last_login"),
            }
            for u in ctx.api.items("/core/users/", type=PEOPLE_TYPES, include_groups="false")
        ]
    )


def _input(request: Request, allowed: set[str]) -> dict[str, Any]:
    given = request.input
    extra = sorted(set(given) - allowed)
    if extra:
        raise UsageError(f"Unknown input: {', '.join(extra)}.")
    if not all(isinstance(v, str) for v in given.values()):
        raise UsageError("Every input is text.")
    return given


def _username(given: dict[str, Any]) -> str:
    value = given.get("username")
    if not isinstance(value, str) or not 1 <= len(value) <= 150:
        raise UsageError("A user name is needed.")
    return value


def find(api: Api, username: str) -> dict[str, Any]:
    user = api.first("/core/users/", username=username)
    if user is None or user["username"] != username:
        raise GlueError(f"There is no account {username}.")
    return user


def factors(api: Api, user: dict[str, Any]) -> list[tuple[str, str]]:
    """The second factors of a person: the admin API's kind and key of each."""
    found = []
    for device in api.get("/authenticators/admin/all/", user=user["pk"]):
        kind = SECOND_FACTORS.get(str(device.get("type", "")).split(".", 1)[0])
        if kind is not None:
            found.append((kind, device["pk"]))
    return found


def person_known(ctx: Context, request: Request) -> Result:
    username = _username(_input(request, {"username"}))
    user = ctx.api.first("/core/users/", username=username)
    if user is None or user["username"] != username:
        return Data({"known": False, "second_factor": False, "setup_pending": False})
    pending = source_of(user) == "directory" and lookup.password_expired(ctx.config, username)
    return Data(
        {
            "known": True,
            "second_factor": bool(factors(ctx.api, user)),
            "setup_pending": pending,
        }
    )


def guest_add(ctx: Context, request: Request) -> Result:
    given = _input(request, {"username", "name", "email"})
    username = _username(given)
    if not names.USERNAME.fullmatch(username):
        raise UsageError(f"{username!r} is not a user name (lowercase letters, digits, . _ -).")
    name = given.get("name", "")
    if not 1 <= len(name) <= 120:
        raise UsageError("A name of 1 to 120 characters is needed.")
    email = given.get("email", "")
    if email and (len(email) > 254 or not EMAIL.fullmatch(email)):
        raise UsageError(f"{email!r} is not an e-mail address.")
    api = ctx.api
    if api.first("/core/users/", username=username) is not None:
        raise GlueError(f"An account {username} exists already.")
    if request.preview:
        return Effect(f"Makes the guest account {username} with a password shown once.")
    body = {
        "username": username,
        "name": name,
        "path": "users",
        "type": "internal",
        "is_active": True,
        "attributes": {"opstend_guest": True},
    }
    if email:
        body["email"] = email
    user = api.post("/core/users/", body)
    password = secrets.token_urlsafe(18)
    try:
        api.post(f"/core/users/{user['pk']}/set_password/", {"password": password})
    except GlueError:
        api.delete(f"/core/users/{user['pk']}/")
        raise
    return Data({"username": username, "password": password})


def guest_remove(ctx: Context, request: Request) -> Result:
    username = _username(_input(request, {"username"}))
    user = find(ctx.api, username)
    if source_of(user) == "directory":
        raise GlueError(f"{username} comes from the Directory; remove the account there.")
    if username == EMERGENCY or user.get("is_superuser"):
        raise GlueError(f"{username} is an administrator of this service and stays.")
    if user.get("type") not in PEOPLE_TYPES:
        raise GlueError(f"{username} is a service account and stays.")
    if request.preview:
        return Effect(f"Removes the account {username}; it can no longer sign in.")
    ctx.api.delete(f"/core/users/{user['pk']}/")
    return Data({"username": username, "removed": True})


def mfa_reset(ctx: Context, request: Request) -> Result:
    username = _username(_input(request, {"username"}))
    api = ctx.api
    user = find(api, username)
    devices = factors(api, user)
    if request.preview:
        return Effect(
            f"Removes {len(devices)} second factors of {username}; "
            "they set up a new one at the next sign-in."
        )
    for kind, pk in devices:
        api.delete(f"/authenticators/admin/{kind}/{pk}/")
    return Data({"username": username, "removed": len(devices)})


def emergency_enrol(ctx: Context, request: Request) -> Result:
    """Let the emergency account sign in with its password alone for a short time, to set
    up its second factor. After that the password alone is refused again."""
    api = ctx.api
    user = find(api, EMERGENCY)
    has = bool(factors(api, user))
    if request.preview:
        if has:
            return Effect(
                f"{EMERGENCY} has a second factor already; opening the window changes nothing "
                "for it."
            )
        return Effect(
            f"For {ENROL_MINUTES} minutes {EMERGENCY} can sign in with its password alone "
            "and set up a second factor."
        )
    until = (datetime.now(UTC) + timedelta(minutes=ENROL_MINUTES)).isoformat(timespec="seconds")
    attributes = {**(user.get("attributes") or {}), protection.ENROL_UNTIL: until}
    api.patch(f"/core/users/{user['pk']}/", {"attributes": attributes})
    return Data({"username": EMERGENCY, "until": until})
