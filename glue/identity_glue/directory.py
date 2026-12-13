"""The Directory as a source of people and groups (OpsTend contract C3, scope read).

When OpsTend gives the glue the Directory (`OPSTEND_DIRECTORY_*`), the glue keeps one
LDAP source in authentik, slug `opstend-directory`, made for FreeIPA: people under
`cn=users,cn=accounts` by `uid`, groups under `cn=groups,cn=accounts` with their direct
members (`member`). authentik's worker syncs them on its own schedule. Passwords are
checked against the Directory when a person signs in (authentik's LDAP backend of the
default password stage); they are neither copied into authentik nor written back.

The Directory's certificate is checked against its own authority only (a certificate
of authentik made from `OPSTEND_DIRECTORY_CA_FILE`). Without that file no source is
made: certificate checks are never switched off.

Every step looks its object up by its fixed name first, so a glue that stops half-way
finishes the work at its next round.
"""

from __future__ import annotations

import hashlib
import re
import ssl
from pathlib import Path
from typing import Any

from identity_glue.api import Api
from identity_glue.config import Config, Directory
from identity_glue.core import Context, Data, Request, Result
from identity_glue.errors import GlueError

SLUG = "opstend-directory"
NAME = "Directory (OpsTend)"
CA_NAME = "opstend-directory-ca"
USER_PATH = "goauthentik.io/sources/%(slug)s"
# Where the people of this source are kept in authentik (the template above, filled).
PEOPLE_PATH = f"goauthentik.io/sources/{SLUG}"
USER_MAPPINGS = (
    "goauthentik.io/sources/ldap/openldap-uid",  # uid -> username
    "goauthentik.io/sources/ldap/openldap-cn",  # cn -> name
    "goauthentik.io/sources/ldap/default-mail",  # mail -> email
)
GROUP_MAPPINGS = ("goauthentik.io/sources/ldap/openldap-cn",)  # cn -> group name
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


def fingerprint(pem: str) -> str:
    """The SHA-256 fingerprint of the first certificate, in authentik's form."""
    first = PEM.search(pem)
    if first is None:
        raise GlueError(
            "The Directory's authority (OPSTEND_DIRECTORY_CA_FILE) holds no certificate."
        )
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(first.group(0))).hexdigest()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def read_authority(directory: Directory) -> str:
    try:
        pem = Path(directory.ca_file).read_text(encoding="ascii")
    except (OSError, UnicodeError) as exc:
        raise GlueError(
            f"The Directory's authority cannot be read from {directory.ca_file} "
            f"({type(exc).__name__}); without it the Directory is not trusted."
        ) from exc
    fingerprint(pem)
    return pem


def ensure_authority(api: Api, pem: str) -> str:
    """authentik's certificate of the Directory's authority; its pk."""
    wanted = fingerprint(pem)
    found = api.first("/crypto/certificatekeypairs/", name=CA_NAME)
    if found is None:
        made = api.post("/crypto/certificatekeypairs/", {"name": CA_NAME, "certificate_data": pem})
        return str(made["pk"])
    if found.get("fingerprint_sha256") != wanted:
        api.patch(f"/crypto/certificatekeypairs/{found['pk']}/", {"certificate_data": pem})
    return str(found["pk"])


def mapping_pks(api: Api, managed: tuple[str, ...]) -> list[str]:
    found = {
        m["managed"]: str(m["pk"])
        for m in api.items("/propertymappings/source/ldap/", managed=list(managed))
    }
    missing = [m for m in managed if m not in found]
    if missing:
        raise GlueError(f"authentik lacks its LDAP property mappings {', '.join(missing)}.")
    return [found[m] for m in managed]


def desired(
    directory: Directory, authority: str, users: list[str], groups: list[str]
) -> dict[str, Any]:
    return {
        "name": NAME,
        "slug": SLUG,
        "enabled": True,
        "server_uri": directory.url,
        "start_tls": directory.url.startswith("ldap://"),
        "sni": True,
        "peer_certificate": authority,
        "bind_cn": directory.bind_dn,
        "base_dn": directory.base_dn,
        "additional_user_dn": "cn=users,cn=accounts",
        "additional_group_dn": "cn=groups,cn=accounts",
        "user_object_filter": "(objectClass=inetOrgPerson)",
        "group_object_filter": "(objectClass=groupOfNames)",
        "group_membership_field": "member",
        "user_membership_attribute": "distinguishedName",
        "lookup_groups_from_user": False,
        "object_uniqueness_field": "ipaUniqueID",
        "user_path_template": USER_PATH,
        "user_property_mappings": users,
        "group_property_mappings": groups,
        "sync_users": True,
        "sync_groups": True,
        "sync_users_password": False,
        "password_login_update_internal_password": False,
        # A sync that reads nothing (a lost permission) must not delete everyone.
        "delete_not_found_objects": False,
    }


def _same(current: Any, wanted: Any) -> bool:
    if isinstance(wanted, list):
        return isinstance(current, list) and sorted(map(str, current)) == sorted(map(str, wanted))
    return bool(current == wanted)


def ensure_source(api: Api, config: Config, *, first: bool) -> str:
    """Make the source match what OpsTend gave; what happened, in a few words.

    `first`: the first round of this glue process. The bind password cannot be read
    back from authentik, so it is sent again at every start of the glue (a new password
    always comes with a restart).
    """
    if config.directory_problem:
        raise GlueError(config.directory_problem)
    existing = api.first("/sources/ldap/", slug=SLUG)
    directory = config.directory
    if directory is None:
        if existing is not None and existing.get("enabled"):
            api.patch(f"/sources/ldap/{SLUG}/", {"enabled": False})
            return "the Directory is no longer given; its source is switched off"
        return "no Directory is connected"
    pem = read_authority(directory)
    authority = ensure_authority(api, pem)
    body = desired(
        directory, authority, mapping_pks(api, USER_MAPPINGS), mapping_pks(api, GROUP_MAPPINGS)
    )
    if existing is None:
        api.post("/sources/ldap/", {**body, "bind_password": directory.token})
        return "created"
    changed = sorted(k for k, v in body.items() if not _same(existing.get(k), v))
    if not changed and not first:
        return "unchanged"
    patch = {k: body[k] for k in changed}
    # authentik checks the mappings together with the sync switches of the same request.
    for key in ("sync_users", "sync_groups", "user_property_mappings", "group_property_mappings"):
        patch[key] = body[key]
    patch["bind_password"] = directory.token
    api.patch(f"/sources/ldap/{SLUG}/", patch)
    return f"updated ({', '.join(changed) or 'bind password'})"


# What authentik's connection check says (ldap3's text), and what that means here. The
# original text stays in the message.
HINTS = (
    ("invalidCredentials", "The Directory refused the bind account or its password"),
    ("insufficientAccessRights", "The Directory lets the bind account read too little"),
    (
        "CERTIFICATE_VERIFY_FAILED",
        "The Directory's certificate is not signed by the Directory's authority",
    ),
)


def readable(status: str) -> str:
    for marker, hint in HINTS:
        if marker in status:
            return f"{hint} ({status})"
    return status


def source_status(ctx: Context, request: Request) -> Result:
    config = ctx.config
    api = ctx.api
    configured = config.directory is not None
    source = api.first("/sources/ldap/", slug=SLUG)
    error: str | None
    if source is None:
        error = config.directory_problem
        if configured and not error:
            error = "The glue has not made the source yet."
        return Data(
            {
                "configured": configured,
                "enabled": False,
                "connected": False,
                "users": 0,
                "groups": 0,
                "last_sync": None,
                "error": error,
            }
        )
    check: dict[str, Any] = (source.get("connectivity") or {}).get("__all__") or {}
    connected = check.get("status") == "ok"
    if connected:
        error = None
    elif check:
        error = readable(str(check.get("status")))
    else:
        error = "authentik has not checked the connection yet."
    sync = api.get(f"/sources/ldap/{SLUG}/sync/status/")
    if error is None and sync.get("last_sync_status") == "error":
        error = "The last sync failed; authentik's admin interface says why."
    return Data(
        {
            "configured": configured,
            "enabled": bool(source.get("enabled")),
            "connected": connected,
            "users": api.count("/sources/user_connections/ldap/", source__slug=SLUG),
            "groups": api.count("/sources/group_connections/ldap/", source__slug=SLUG),
            "last_sync": sync.get("last_successful_sync"),
            "error": error,
        }
    )


def directory_groups(api: Api) -> set[str]:
    found = api.items("/sources/group_connections/ldap/", source__slug=SLUG)
    return {str(c["group"]) for c in found}


def groups_list(ctx: Context, request: Request) -> Result:
    ours = directory_groups(ctx.api)
    return Data(
        [
            {
                "name": g["name"],
                "source": "directory" if str(g["pk"]) in ours else "own",
                "members": len(g.get("users") or []),
            }
            for g in ctx.api.items("/core/groups/", include_users="false")
        ]
    )
