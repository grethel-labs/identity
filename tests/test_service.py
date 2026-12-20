"""`identity-glue run`: the glue's own container keeps going when a round fails."""

from __future__ import annotations

import threading

import pytest

from conftest import TOKEN, api_for
from fake_authentik import Fake
from identity_glue.service import run


def test_a_round_that_fails_does_not_end_the_service(
    fake: Fake, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    fake.ready = False
    assert run(env, api=api_for(fake), rounds=2, pause=lambda s: None) == 0
    err = capsys.readouterr().err
    assert err.count("not done, again in 60 s") == 2
    assert TOKEN not in err


def test_without_a_key_it_says_so_and_stops(
    fake: Fake, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    env["AUTHENTIK_TOKEN"] = ""
    assert run(env, api=api_for(fake), rounds=1) == 1
    assert "AUTHENTIK_TOKEN" in capsys.readouterr().err


def test_a_stop_ends_it_between_rounds(fake: Fake, env: dict[str, str]) -> None:
    stop = threading.Event()
    stop.set()
    assert run(env, api=api_for(fake), stop=stop) == 0
    assert fake.calls == []


def test_a_round_sets_the_sign_in_rules(
    fake: Fake, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(env, api=api_for(fake), rounds=1) == 0
    validate = fake.stage_named("default-authentication-mfa-validation")
    assert validate["not_configured_action"] == "configure"
    assert "sign-in rules: changed" in capsys.readouterr().err


def test_a_directory_problem_does_not_stop_the_sign_in_rules(
    fake: Fake, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    env["OPSTEND_DIRECTORY_URL"] = "ldaps://ipa.example.org"  # the rest of it is missing
    assert run(env, api=api_for(fake), rounds=1, pause=lambda s: None) == 0
    err = capsys.readouterr().err
    assert "not done, again in 60 s" in err
    assert "directory" in err
    assert fake.stage_named("default-authentication-password")["failed_attempts_before_cancel"] == 3


def test_a_round_sets_the_first_password_rules(
    fake: Fake, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(env, api=api_for(fake), rounds=1) == 0
    assert "first password: changed" in capsys.readouterr().err
    expired = next(p for p in fake.expression.values() if p["name"] == "opstend-password-expired")
    assert "FORCE = True" in expired["expression"]


def test_the_forced_change_can_be_switched_off(fake: Fake, env: dict[str, str]) -> None:
    env["IDENTITY_FORCE_PASSWORD_CHANGE"] = "false"
    assert run(env, api=api_for(fake), rounds=1) == 0
    expired = next(p for p in fake.expression.values() if p["name"] == "opstend-password-expired")
    assert "FORCE = False" in expired["expression"]
