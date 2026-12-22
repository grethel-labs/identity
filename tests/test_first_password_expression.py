"""The password change expression, run: authentik, Django and the Directory are stand-ins,
the expression is the one the glue writes. What the text tests cannot show is shown here:
which passwords the step takes, and how the person's own bind reaches the Directory."""

from __future__ import annotations

import sys
import textwrap
import types
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import ldap3
import pytest

from identity_glue import first_password as fp

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
DN = "uid=anna,cn=users,cn=accounts,dc=ipa,dc=example,dc=org"
START = "start-password-1"  # a stand-in, not a real password


@dataclass
class Directory:
    password: str = START
    expires: datetime | None = NOW - timedelta(days=1)  # a start password has expired
    changed: datetime | None = NOW - timedelta(hours=1)
    user_class: list[str] = field(default_factory=list)
    start_tls: bool = False
    binds: list[dict[str, Any]] = field(default_factory=list)
    changes: list[tuple[str, str]] = field(default_factory=list)


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    state: dict[str, Any] = {"directory": Directory(), "events": [], "messages": []}

    class Entry:
        def __init__(self, d: Directory) -> None:
            self.entry_dn = DN
            self.userClass = SimpleNamespace(values=list(d.user_class))
            self.krbLastPwdChange = SimpleNamespace(value=d.changed)
            self.krbPasswordExpiration = SimpleNamespace(value=d.expires)

    class Admin:
        def __init__(self) -> None:
            self.entries: list[Entry] = []

        def search(self, base: str, query: str, attributes: list[str]) -> bool:
            self.entries = [Entry(state["directory"])] if query == "(uid=anna)" else []
            return True

    class Source:
        base_dn = "dc=ipa,dc=example,dc=org"

        @property
        def start_tls(self) -> bool:
            return bool(state["directory"].start_tls)

        def connection(self) -> Admin:
            return Admin()

        def server(self) -> str:
            return "server"

    class Connection:
        def __init__(self, server: str, user: str, password: str) -> None:
            self.user, self.password = user, password
            self.tls = False
            self.opened = False
            self.result: dict[str, str] = {}

            class Standard:
                def modify_password(self, dn: str, old: str, new: str) -> bool:
                    d: Directory = state["directory"]
                    if old != d.password:
                        return False
                    d.password = new
                    d.changes.append((dn, new))
                    return True

            self.extend = SimpleNamespace(standard=Standard())

        def open(self, read_server_info: bool = True) -> None:
            self.opened = True

        def start_tls(self, read_server_info: bool = True) -> bool:
            self.tls = True
            return True

        def bind(self) -> bool:
            d: Directory = state["directory"]
            d.binds.append({"user": self.user, "tls": self.tls})
            return self.password == d.password

        def unbind(self) -> None:
            return None

    class Events:
        def filter(self, action: str, **kwargs: Any) -> Any:
            hits = [e for e in state["events"] if action == "login_failed"]
            return SimpleNamespace(
                values_list=lambda *names: [(e["ip"], e["username"]) for e in hits],
                exists=lambda: False,
            )

    class Event:
        objects = Events()

        def __init__(self, username: str) -> None:
            self.username = username

        @classmethod
        def new(cls, action: str, app: str, username: str, message: str) -> Event:
            return cls(username)

        def from_http(self, request: Any) -> None:
            return None

        def save(self) -> None:
            state["events"].append({"ip": "192.0.2.7", "username": self.username})

    def module(name: str, **attributes: Any) -> types.ModuleType:
        made = types.ModuleType(name)
        made.__dict__.update(attributes)
        return made

    modules = {
        "django": module("django"),
        "django.utils": module("django.utils"),
        "django.utils.timezone": module("django.utils.timezone", now=lambda: NOW),
        "authentik": module("authentik"),
        "authentik.events": module("authentik.events"),
        "authentik.events.models": module(
            "authentik.events.models",
            Event=Event,
            EventAction=SimpleNamespace(LOGIN_FAILED="login_failed", LOGIN="login"),
        ),
        "authentik.sources": module("authentik.sources"),
        "authentik.sources.ldap": module("authentik.sources.ldap"),
        "authentik.sources.ldap.models": module(
            "authentik.sources.ldap.models",
            LDAPSource=SimpleNamespace(objects=SimpleNamespace(get=lambda **kw: Source())),
        ),
    }
    for name, made in modules.items():
        monkeypatch.setitem(sys.modules, name, made)
    monkeypatch.setattr(ldap3, "Connection", Connection)
    return state


def run(
    world: dict[str, Any], prompt: dict[str, str], user: Any = None, by_name: bool = False
) -> bool:
    """Like authentik: the expression is the body of a function."""
    body = textwrap.indent(fp.apply_expression(by_name=by_name), "    ")
    code = f"def handler():\n{body}\n"
    request = SimpleNamespace(
        user=user or SimpleNamespace(is_authenticated=False, username=""),
        context={"prompt_data": prompt},
        http_request=None,
    )
    scope: dict[str, Any] = {
        "request": request,
        "ak_message": world["messages"].append,
        "ak_client_ip": "192.0.2.7",
    }
    exec(compile(code, "expression", "exec"), scope)
    return bool(scope["handler"]())


def link(code: str = START, new: str = "a-new-one-2") -> dict[str, str]:
    return {"uid": "anna", "code": code, "new": new, "repeat": new}


def test_a_start_password_is_changed_with_the_link(world: dict[str, Any]) -> None:
    assert run(world, link()) is True
    assert world["directory"].changes == [(DN, "a-new-one-2")]
    assert world["events"] == []


def test_a_wrong_code_is_refused_and_counted(world: dict[str, Any]) -> None:
    assert run(world, link(code="wrong")) is False
    assert world["directory"].changes == []
    assert len(world["events"]) == 1


def test_a_password_that_has_not_expired_is_not_changed_by_a_link(world: dict[str, Any]) -> None:
    # Whoever knows somebody's current password may not change it here without the
    # second factor: the link is for a start password, which the Directory marks as expired.
    world["directory"].expires = NOW + timedelta(days=80)
    assert run(world, link()) is False
    assert world["directory"].changes == []
    assert world["directory"].binds == []  # not even a try with the password
    assert len(world["events"]) == 1  # counted, and said like a wrong password
    assert "stimmt nicht" in world["messages"][0]


def test_a_password_without_an_expiry_is_not_changed_by_a_link(world: dict[str, Any]) -> None:
    world["directory"].expires = None
    assert run(world, link()) is False
    assert world["directory"].changes == []


def test_the_persons_bind_is_encrypted_when_the_source_uses_start_tls(
    world: dict[str, Any],
) -> None:
    world["directory"].start_tls = True
    assert run(world, link()) is True
    assert world["directory"].binds == [{"user": DN, "tls": True}]


def test_after_the_deadline_the_start_password_is_refused(world: dict[str, Any]) -> None:
    issued = NOW - timedelta(days=3)
    world["directory"].changed = issued
    world["directory"].user_class = [
        f"opstend-until={(NOW - timedelta(days=1)).isoformat()};issued={issued.isoformat()}"
    ]
    assert run(world, link()) is False
    assert world["directory"].changes == []
    assert "abgelaufen" in world["messages"][0]


def test_a_paused_address_cannot_try(world: dict[str, Any]) -> None:
    world["events"].extend({"ip": "192.0.2.7", "username": "bob"} for _ in range(3))
    assert run(world, link()) is False
    assert world["directory"].binds == []
    assert "Fehlversuche" in world["messages"][0]


def test_others_cannot_pause_a_name_here(world: dict[str, Any]) -> None:
    world["events"].extend({"ip": "198.51.100.1", "username": "anna"} for _ in range(20))
    assert run(world, link()) is True


def test_by_name_a_paused_name_cannot_try(world: dict[str, Any]) -> None:
    world["events"].extend({"ip": "198.51.100.1", "username": "anna"} for _ in range(3))
    assert run(world, link(), by_name=True) is False
    assert world["directory"].binds == []


def test_at_sign_in_the_name_is_the_signed_in_person(world: dict[str, Any]) -> None:
    user = SimpleNamespace(is_authenticated=True, username="anna")
    prompt = {"uid": "someone-else", "old": START, "new": "n-3", "repeat": "n-3"}
    assert run(world, prompt, user=user) is True
    assert world["directory"].changes == [(DN, "n-3")]
