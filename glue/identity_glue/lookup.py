"""The glue's own look into the Directory, with the source's read account."""

from __future__ import annotations

import ssl
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from identity_glue.config import Config
from identity_glue.errors import GlueError

PEOPLE = "cn=users,cn=accounts"
TIMEOUT = 10


def connect(config: Config, make: Callable[..., Any] | None = None) -> Any:
    """A bound connection to the Directory (a context manager), checked against its
    authority only."""
    given = config.directory
    if given is None:
        raise GlueError("No Directory is connected.")
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=given.ca_file)
    server = ldap3.Server(given.url, tls=tls, connect_timeout=TIMEOUT)
    # ldap:// (like authentik's source, with StartTLS): the bind only after TLS is up.
    starts = given.url.startswith("ldap://")
    bind = ldap3.AUTO_BIND_TLS_BEFORE_BIND if starts else ldap3.AUTO_BIND_NO_TLS
    return (make or ldap3.Connection)(
        server,
        user=given.bind_dn,
        password=given.token,
        auto_bind=bind,
        receive_timeout=TIMEOUT,
    )


def _when(value: Any) -> datetime | None:
    if isinstance(value, str):  # a connection without the schema gives FreeIPA's own text
        return datetime.strptime(value, "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
    return value if isinstance(value, datetime) else None


def password_expired(config: Config, username: str) -> bool:
    """Whether the person's password in the Directory has expired: a start password or a
    setup link that has not been used yet."""
    given = config.directory
    if given is None:
        return False
    try:
        with connect(config) as connection:
            connection.search(
                f"{PEOPLE},{given.base_dn}",
                f"(uid={escape_filter_chars(username)})",
                attributes=["krbPasswordExpiration"],
            )
            entries = connection.entries
            if len(entries) != 1:
                return False
            expires = _when(entries[0].krbPasswordExpiration.value)
    except (LDAPException, ValueError) as exc:
        raise GlueError(f"The Directory cannot be read: {type(exc).__name__}.") from None
    return expires is not None and expires <= datetime.now(UTC)
