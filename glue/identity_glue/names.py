"""The names the glue accepts, and the authentik objects shared by its actions."""

from __future__ import annotations

import re

from identity_glue.api import Api
from identity_glue.core import UsageError
from identity_glue.errors import GlueError

# A DNS name in lowercase (IDNs in their xn-- form), as a publication of OpsTend has it.
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = re.compile(rf"(?=.{{1,253}}$){LABEL}(?:\.{LABEL})*")
# Contract C2.
GROUP = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# OpsTend names a client `<application>-<8 hex digits>`.
CLIENT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")

AUTHORIZATION_FLOW = "default-provider-authorization-implicit-consent"
INVALIDATION_FLOW = "default-provider-invalidation-flow"


def hostname(value: str) -> str:
    if not HOSTNAME.fullmatch(value):
        raise UsageError(f"{value!r} is not a host name in lowercase (like app.example.org).")
    return value


def groups(value: str) -> list[str]:
    """Groups from their comma-separated list; empty: none."""
    names = sorted({g.strip() for g in value.split(",") if g.strip()})
    bad = [g for g in names if not GROUP.fullmatch(g)]
    if bad:
        raise UsageError(f"Not group names: {', '.join(bad)}.")
    return names


def client(value: str) -> str:
    if not CLIENT.fullmatch(value):
        raise UsageError(f"{value!r} is not a client name (lowercase letters, digits, dashes).")
    return value


def flow(api: Api, slug: str) -> str:
    found = api.first("/flows/instances/", slug=slug)
    if found is None:
        raise GlueError(f"authentik has no flow {slug}; its default flows are needed.")
    return str(found["pk"])
