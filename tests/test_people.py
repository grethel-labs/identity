"""People, guests and second factors, and the state of the service."""

from __future__ import annotations

import json

import pytest

from conftest import ADMIN_PASSWORD, Runner
from fake_authentik import Fake
from identity_glue.directory import PEOPLE_PATH


def test_people_say_where_they_come_from(run: Runner, fake: Fake) -> None:
    fake.add_user("alice", "Alice", path=PEOPLE_PATH, last_login="2026-12-12T09:00:00Z")
    fake.add_user("outpost", "Outpost", type_="internal_service_account")
    data = run("people").data
    assert data == [
        {
            "username": "akadmin",
            "name": "authentik Default Admin",
            "source": "own",
            "active": True,
            "last_login": None,
        },
        {
            "username": "alice",
            "name": "Alice",
            "source": "directory",
            "active": True,
            "last_login": "2026-12-12T09:00:00Z",
        },
    ]


def test_guest_add_makes_an_own_account_with_a_password(run: Runner, fake: Fake) -> None:
    outcome = run("guest-add", stdin={"username": "guest1", "name": "A Guest"})
    assert outcome.code == 0, outcome.out
    password = outcome.data["password"]
    assert outcome.data["username"] == "guest1"
    assert len(password) >= 20
    (user,) = [u for u in fake.users.values() if u["username"] == "guest1"]
    assert user["password"] == password
    assert user["path"] == "users"
    assert user["attributes"] == {"opstend_guest": True}
    assert run("guest-add", stdin={"username": "guest1", "name": "Again"}).code == 1


@pytest.mark.parametrize(
    "given",
    [
        {"username": "Guest", "name": "x"},
        {"username": "guest"},
        {"username": "guest", "name": "x", "role": "admin"},
        {"username": "guest", "name": "x", "email": "not an address"},
    ],
)
def test_guest_input_is_checked(run: Runner, fake: Fake, given: dict[str, str]) -> None:
    assert run("guest-add", stdin=given).code == 2
    assert fake.writes() == []


def test_guest_remove(run: Runner, fake: Fake) -> None:
    run("guest-add", stdin={"username": "guest1", "name": "A Guest"})
    outcome = run("guest-remove", stdin={"username": "guest1"})
    assert outcome.data == {"username": "guest1", "removed": True}
    assert all(u["username"] != "guest1" for u in fake.users.values())
    assert run("guest-remove", stdin={"username": "guest1"}).code == 1


def test_the_directory_and_the_emergency_account_are_not_removed(run: Runner, fake: Fake) -> None:
    fake.add_user("alice", path=PEOPLE_PATH)
    for name in ("alice", "akadmin"):
        outcome = run("guest-remove", stdin={"username": name})
        assert outcome.code == 1
        assert name in outcome.out["error"]
    assert fake.writes() == []


def test_mfa_reset_removes_second_factors_only(run: Runner, fake: Fake) -> None:
    alice = fake.add_user("alice", path=PEOPLE_PATH)
    other = fake.add_user("bob")
    for kind in ("totp", "webauthn", "static"):
        fake.add_device(alice["pk"], kind)
    fake.add_device(alice["pk"], "authentik_core.PasswordDevice")
    fake.add_device(other["pk"], "totp")
    outcome = run("mfa-reset", stdin={"username": "alice"})
    assert outcome.data == {"username": "alice", "removed": 3}
    left = [(d["user"], d["type"]) for d in fake.devices]
    assert left == [
        (alice["pk"], "authentik_core.PasswordDevice"),
        (other["pk"], "authentik_stages_authenticator_totp.TOTPDevice"),
    ]


def test_previews_change_nothing(run: Runner, fake: Fake) -> None:
    alice = fake.add_user("alice")
    fake.add_device(alice["pk"], "totp")
    for action, given in (
        ("guest-add", {"username": "guest1", "name": "A Guest"}),
        ("guest-remove", {"username": "alice"}),
        ("mfa-reset", {"username": "alice"}),
    ):
        outcome = run(action, stdin=given, preview=True)
        assert set(outcome.out) == {"format", "effect"}, outcome.out
    assert fake.writes() == []


def test_unknown_people_are_named(run: Runner) -> None:
    outcome = run("mfa-reset", stdin={"username": "nobody"})
    assert outcome.code == 1
    assert "nobody" in outcome.out["error"]


def test_status(run: Runner, fake: Fake) -> None:
    run("guard-add", "--", "app.example.org")
    data = run("status").data
    assert data == {
        "version": "2026.11.0",
        "healthy": True,
        "directory": "not used",
        "guards": 1,
        "people": 1,
    }
    assert ADMIN_PASSWORD not in json.dumps(data)
