"""The expressions of the sign-in rules, run: authentik and Django are stand-ins, the
expression is the one the glue writes."""

from __future__ import annotations

import sys
import textwrap
import types
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest

from identity_glue import protection

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
STRANGER = "203.0.113.5"
HOME = "198.51.100.7"


class Q:
    def __init__(self, *parts: dict[str, Any], **kwargs: Any) -> None:
        self.parts = [*parts, kwargs] if kwargs else list(parts)

    def __or__(self, other: Q) -> Q:
        return Q(*self.parts, *other.parts)


@dataclass
class Event:
    action: str
    client_ip: str
    context__username: str = ""
    user__username: str = ""
    created: datetime = NOW


@dataclass
class World:
    events: list[Event] = field(default_factory=list)
    devices: list[str] = field(default_factory=list)

    def fail(self, address: str, name: str, times: int = 1) -> None:
        self.events += [Event("login_failed", address, context__username=name)] * times


class Rows:
    def __init__(self, rows: list[Event]) -> None:
        self.rows = rows

    def count(self) -> int:
        return len(self.rows)

    def exists(self) -> bool:
        return bool(self.rows)

    def values_list(self, *names: str) -> list[tuple[Any, ...]]:
        return [tuple(getattr(r, n) for n in names) for r in self.rows]


def matches(event: Event, wanted: dict[str, Any]) -> bool:
    for key, value in wanted.items():
        if key == "created__gte":
            if event.created < value:
                return False
        elif getattr(event, key) != value:
            return False
    return True


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    state = World()

    class Objects:
        def filter(self, *qs: Q, **kwargs: Any) -> Rows:
            return Rows(
                [
                    e
                    for e in state.events
                    if matches(e, kwargs)
                    and all(any(matches(e, part) for part in q.parts) for q in qs)
                ]
            )

    modules: dict[str, dict[str, Any]] = {
        "django": {},
        "django.db": {},
        "django.db.models": {"Q": Q},
        "django.utils": {},
        "django.utils.timezone": {"now": lambda: NOW},
        "authentik": {},
        "authentik.events": {},
        "authentik.events.models": {
            "Event": SimpleNamespace(objects=Objects()),
            "EventAction": SimpleNamespace(LOGIN_FAILED="login_failed", LOGIN="login"),
        },
        "authentik.stages": {},
        "authentik.stages.authenticator": {
            "devices_for_user": lambda user, confirmed=True: list(state.devices)
        },
    }
    for name, attributes in modules.items():
        module = types.ModuleType(name)
        module.__dict__.update(attributes)
        monkeypatch.setitem(sys.modules, name, module)
    return state


def evaluate(expression: str, *, address: str, user: Any) -> Any:
    wrapped = "def handler(request, ak_client_ip):\n" + textwrap.indent(expression, "    ")
    scope: dict[str, Any] = {}
    exec(compile(wrapped, "<expression>", "exec"), scope)
    return scope["handler"](SimpleNamespace(user=user), address)


def paused(address: str, name: str, *, by_name: bool = False) -> bool:
    expression = protection.pause_expression(by_name=by_name)
    return bool(evaluate(expression, address=address, user=SimpleNamespace(username=name)))


def test_a_stranger_cannot_pause_a_name_for_another_address(world: World) -> None:
    world.fail(STRANGER, "alice", 20)
    assert paused(STRANGER, "alice")
    assert not paused(HOME, "alice")


def test_three_wrong_passwords_pause_their_address(world: World) -> None:
    world.fail(HOME, "alice", 2)
    assert not paused(HOME, "alice")
    world.fail(HOME, "bob")
    assert paused(HOME, "alice")


def test_old_failures_are_forgotten(world: World) -> None:
    world.events = [Event("login_failed", HOME, "alice", created=NOW - timedelta(minutes=6))] * 9
    assert not paused(HOME, "alice")


def test_an_ipv6_network_counts_as_one_address(world: World) -> None:
    for host in ("1", "2", "3"):
        world.fail(f"2001:db8:0:1::{host}", "alice")
    assert paused("2001:db8:0:1::ffff", "alice")
    assert not paused("2001:db8:0:2::1", "alice")


def test_by_name_is_selectable_and_spares_the_address_the_person_uses(world: World) -> None:
    world.fail(STRANGER, "alice", 3)
    world.events.append(Event("login", HOME, user__username="alice"))
    assert paused("192.0.2.9", "alice", by_name=True)
    assert not paused(HOME, "alice", by_name=True)


def superuser(**attributes: Any) -> Any:
    return SimpleNamespace(username="akadmin", is_superuser=True, attributes=attributes)


def refused(user: Any, *, needs: bool = True) -> bool:
    expression = protection.admin_expression(needs=needs)
    return bool(evaluate(expression, address=HOME, user=user))


def test_an_administrator_without_a_second_factor_is_refused(world: World) -> None:
    assert refused(superuser())
    world.devices = ["totp"]
    assert not refused(superuser())


def test_the_window_opened_from_opstend_lets_the_factor_be_set_up(world: World) -> None:
    soon = (NOW + timedelta(minutes=10)).isoformat()
    past = (NOW - timedelta(minutes=1)).isoformat()
    assert not refused(superuser(opstend_enrol_until=soon))
    assert refused(superuser(opstend_enrol_until=past))


def test_others_and_the_switch_off_are_not_touched(world: World) -> None:
    person = SimpleNamespace(username="alice", is_superuser=False, attributes={})
    assert not refused(person)
    assert not refused(SimpleNamespace(username=""))
    assert not refused(superuser(), needs=False)
