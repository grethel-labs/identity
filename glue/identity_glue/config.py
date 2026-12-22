"""What the glue is given by OpsTend, as environment variables of its container."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from identity_glue.errors import GlueError

# Variables whose values never appear in an error, a log line or a preview.
SECRET_VARIABLES = ("AUTHENTIK_TOKEN", "IDENTITY_GLUE_ADMIN_PASSWORD", "OPSTEND_DIRECTORY_TOKEN")


@dataclass(frozen=True)
class Directory:
    """The Directory slot as OpsTend gives it (contract C3, scope read)."""

    url: str
    ca_file: str
    token: str
    bind_dn: str
    base_dn: str


@dataclass(frozen=True)
class Config:
    url: str
    token: str
    base_url: str
    admin_password: str
    directory: Directory | None
    directory_problem: str | None
    secrets: tuple[str, ...]
    # An expired password (a start password) must be changed at the first sign-in.
    force_password_change: bool = True
    # Count wrong passwords by name too (someone else's tries can then stop a new address).
    pause_by_name: bool = False
    # An administrator without a second factor is not let in by password alone.
    admin_needs_factor: bool = True
    # Seconds between looks at the Directory for new or reset people (0: never look).
    sync_watch_seconds: float = 15.0

    def redact(self, text: str) -> str:
        for secret in self.secrets:
            text = text.replace(secret, "[secret]")
        return text


DIRECTORY_VARIABLES = {
    "url": "OPSTEND_DIRECTORY_URL",
    "ca_file": "OPSTEND_DIRECTORY_CA_FILE",
    "token": "OPSTEND_DIRECTORY_TOKEN",
    "bind_dn": "OPSTEND_DIRECTORY_BIND_DN",
    "base_dn": "OPSTEND_DIRECTORY_BASE_DN",
}


def directory_from(env: Mapping[str, str]) -> tuple[Directory | None, str | None]:
    """The Directory, or None; and why it cannot be used when it is given in part."""
    if not env.get("OPSTEND_DIRECTORY_URL"):
        return None, None
    values = {field: env.get(name, "") for field, name in DIRECTORY_VARIABLES.items()}
    missing = [DIRECTORY_VARIABLES[f] for f, v in values.items() if not v]
    if missing:
        return None, f"The Directory is given without {', '.join(missing)}."
    if not values["url"].startswith(("ldaps://", "ldap://")):
        return None, "The Directory's address is not an LDAP address (ldaps://)."
    return Directory(**values), None


def load(env: Mapping[str, str]) -> Config:
    token = env.get("AUTHENTIK_TOKEN", "")
    if not token:
        raise GlueError("AUTHENTIK_TOKEN is not set: the glue has no key for authentik's API.")
    directory, problem = directory_from(env)
    return Config(
        url=env.get("IDENTITY_GLUE_URL", "http://server:9000"),
        token=token,
        base_url=env.get("IDENTITY_GLUE_BASE_URL", "").rstrip("/"),
        admin_password=env.get("IDENTITY_GLUE_ADMIN_PASSWORD", ""),
        directory=directory,
        directory_problem=problem,
        secrets=secrets_of(env),
        force_password_change=switch(env, "IDENTITY_FORCE_PASSWORD_CHANGE", True),
        pause_by_name=switch(env, "IDENTITY_PAUSE_BY_NAME", False),
        admin_needs_factor=switch(env, "IDENTITY_ADMIN_NEEDS_FACTOR", True),
        sync_watch_seconds=seconds(env, "IDENTITY_SYNC_WATCH_SECONDS", 15.0),
    )


TRUE = ("1", "true", "yes", "on")
FALSE = ("0", "false", "no", "off")


def switch(env: Mapping[str, str], name: str, default: bool) -> bool:
    value = env.get(name, "").strip().lower()
    if not value:
        return default
    if value in TRUE:
        return True
    if value in FALSE:
        return False
    raise GlueError(f"{name} is {value!r}; it is true or false.")


def seconds(env: Mapping[str, str], name: str, default: float) -> float:
    value = env.get(name, "").strip()
    if not value:
        return default
    try:
        number = float(value)
    except ValueError:
        raise GlueError(f"{name} is {value!r}; it is a number of seconds.") from None
    if number < 0:
        raise GlueError(f"{name} is {value!r}; it cannot be negative.")
    return number


def secrets_of(env: Mapping[str, str]) -> tuple[str, ...]:
    # Longest first, so that a secret containing another is hidden whole.
    found = {env[name] for name in SECRET_VARIABLES if env.get(name)}
    return tuple(sorted(found, key=len, reverse=True))
