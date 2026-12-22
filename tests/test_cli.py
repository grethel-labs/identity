"""The envelope of every action (contract C4), its errors and its previews."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import ADMIN_PASSWORD, BIND_PASSWORD, TOKEN, Runner
from fake_authentik import Fake
from identity_glue.actions import ACTIONS
from identity_glue.cli import main

# A valid call of every action: arguments and input. A new action needs one here.
SAMPLES: dict[str, tuple[list[str], dict[str, Any] | None]] = {
    "status": ([], None),
    "admin-password": ([], None),
    "source-status": ([], None),
    "source-sync": ([], None),
    "person-known": ([], {"username": "guest2"}),
    "groups-list": ([], None),
    "guard-add": (["app.example.org", ""], None),
    "guard-remove": (["app.example.org"], None),
    "guard-list": ([], None),
    "client-key-add": (["opstend-0123abcd"], None),
    "client-key-revoke": (["opstend-0123abcd"], None),
    "client-key-remove": ([], {"name": "opstend-0123abcd"}),
    "people": ([], None),
    "guest-add": ([], {"username": "guest1", "name": "A Guest"}),
    "guest-remove": ([], {"username": "guest2"}),
    "mfa-reset": ([], {"username": "akadmin"}),
    "emergency-enrol": ([], None),
}
# What an action needs beyond the usual environment.
EXTRA: dict[str, dict[str, str]] = {
    "source-sync": {
        "OPSTEND_DIRECTORY_URL": "ldaps://192.0.2.10:636",
        "OPSTEND_DIRECTORY_CA_FILE": str(Path(__file__).parent / "data/ca1.pem"),
        "OPSTEND_DIRECTORY_TOKEN": BIND_PASSWORD,
        "OPSTEND_DIRECTORY_BIND_DN": "uid=x,cn=sysaccounts,cn=etc,dc=example,dc=org",
        "OPSTEND_DIRECTORY_BASE_DN": "dc=example,dc=org",
    }
}
# What an action needs beyond the usual environment.
EXTRA: dict[str, dict[str, str]] = {
    "source-sync": {
        "OPSTEND_DIRECTORY_URL": "ldaps://192.0.2.10:636",
        "OPSTEND_DIRECTORY_CA_FILE": str(Path(__file__).parent / "data/ca1.pem"),
        "OPSTEND_DIRECTORY_TOKEN": BIND_PASSWORD,
        "OPSTEND_DIRECTORY_BIND_DN": "uid=x,cn=sysaccounts,cn=etc,dc=example,dc=org",
        "OPSTEND_DIRECTORY_BASE_DN": "dc=example,dc=org",
    }
}
# Actions that change something: their preview must change nothing.
CHANGING = {
    "source-sync",
    "guard-add",
    "guard-remove",
    "client-key-add",
    "client-key-revoke",
    "client-key-remove",
    "guest-add",
    "guest-remove",
    "mfa-reset",
    "emergency-enrol",
}


def test_every_action_has_a_sample() -> None:
    assert set(SAMPLES) == set(ACTIONS)


@pytest.fixture(autouse=True)
def guest(fake: Fake) -> None:
    fake.add_user("guest2", "Another Guest")
    fake.sync_after_save = [{"is_running": False, "last_successful_sync": "2026-01-01T00:00:00Z"}]


@pytest.mark.parametrize("action", sorted(SAMPLES))
def test_every_action_prints_the_envelope(run: Runner, action: str) -> None:
    args, stdin = SAMPLES[action]
    outcome = run(action, "--", *args, stdin=stdin, extra=EXTRA.get(action))
    assert outcome.out["format"] == 1
    assert set(outcome.out) == {"format", "data"}, outcome.out
    assert outcome.code == 0


@pytest.mark.parametrize("action", sorted(SAMPLES))
def test_preview_changes_nothing(run: Runner, fake: Fake, action: str) -> None:
    args, stdin = SAMPLES[action]
    outcome = run(action, "--", *args, stdin=stdin, preview=True, extra=EXTRA.get(action))
    assert outcome.code == 0, outcome.out
    assert fake.writes() == []
    if action in CHANGING:
        assert set(outcome.out) == {"format", "effect"}
        assert outcome.out["effect"].endswith(".")


def secrets_in(text: str) -> list[str]:
    return [s for s in (TOKEN, ADMIN_PASSWORD, BIND_PASSWORD) if s in text]


def test_errors_are_envelopes_without_secrets(
    run: Runner, fake: Fake, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # authentik answers with an error that repeats the key it was sent.
    def echo(*args: Any) -> Any:
        raise ValueError(f"bad key {TOKEN} and {BIND_PASSWORD}")

    monkeypatch.setattr(fake, "_get_admin_version", echo)
    outcome = run("status", extra={"OPSTEND_DIRECTORY_TOKEN": BIND_PASSWORD})
    assert outcome.code == 1
    assert set(outcome.out) == {"format", "error"}
    captured = capsys.readouterr()
    assert secrets_in(json.dumps(outcome.out) + captured.err + captured.out) == []


def test_an_api_error_names_the_call_without_secrets(
    run: Runner, fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_authentik import Refused

    def refuse(*args: Any) -> Any:
        raise Refused(400, {"detail": f"token {TOKEN} is not allowed"})

    monkeypatch.setattr(fake, "_get_admin_version", refuse)
    outcome = run("status")
    assert outcome.code == 1
    assert "/admin/version/" in outcome.out["error"]
    assert "[secret]" in outcome.out["error"]
    assert secrets_in(json.dumps(outcome.out)) == []


def test_authentik_that_is_starting_is_waited_for(run: Runner, fake: Fake) -> None:
    fake.not_ready_for = 5
    assert run("status").code == 0


def test_authentik_that_is_not_ready_is_an_error(run: Runner, fake: Fake) -> None:
    fake.ready = False
    outcome = run("status")
    assert outcome.code == 1
    assert "not ready" in outcome.out["error"]


def test_a_wrong_key_is_an_error(run: Runner) -> None:
    outcome = run("status", extra={"AUTHENTIK_TOKEN": "another-key"})
    assert outcome.code == 1
    assert "403" in outcome.out["error"]
    assert "another-key" not in json.dumps(outcome.out)


def test_without_a_key_nothing_is_asked(run: Runner, fake: Fake) -> None:
    outcome = run("status", extra={"AUTHENTIK_TOKEN": ""})
    assert outcome.code == 1
    assert "AUTHENTIK_TOKEN" in outcome.out["error"]
    assert fake.calls == []


def test_unknown_actions_and_wrong_arguments_are_usage_errors(run: Runner) -> None:
    assert run("no-such-action").code == 2
    outcome = run("status", "--", "unexpected")
    assert outcome.code == 2
    assert "error" in outcome.out


def test_input_must_be_a_json_object(run: Runner) -> None:
    takes = [name for name, action in ACTIONS.items() if action.takes_input]
    for name in takes:
        assert run(name, stdin="[1, 2]").code == 2
        assert run(name, stdin="{not json").code == 2


def test_admin_password_is_the_one_given(run: Runner, fake: Fake) -> None:
    outcome = run("admin-password")
    assert outcome.data == {"username": "akadmin", "password": ADMIN_PASSWORD}
    assert fake.calls == []  # it needs no API


def test_status_says_the_version(run: Runner) -> None:
    data = run("status").data
    assert data["version"] == "2026.11.0"
    assert data["healthy"] is True


def test_version_and_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert capsys.readouterr().out.startswith("identity-glue ")
    assert main(["--help"]) == 0
    assert "status" in capsys.readouterr().out
    assert main([]) == 2
