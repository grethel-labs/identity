"""Sign-in rules the glue keeps: a second factor for everyone, and a pause after three
wrong passwords."""

from __future__ import annotations

import uuid
from collections.abc import Callable

import pytest

from conftest import api_for
from fake_authentik import Fake
from identity_glue import protection
from identity_glue.api import Api
from identity_glue.config import load
from identity_glue.errors import GlueError


@pytest.fixture
def api(fake: Fake, env: dict[str, str]) -> Api:
    make: Callable[..., Api] = api_for(fake)
    return make(load(env))


def login_flow(fake: Fake) -> str:
    return str(next(b["flow_authentication"] for b in fake.brands.values() if b["default"]))


def test_everyone_needs_a_second_factor_and_can_set_up_a_passkey_or_an_app(
    fake: Fake, api: Api
) -> None:
    protection.ensure(api)
    validate = fake.stage_named("default-authentication-mfa-validation")
    assert validate["not_configured_action"] == "configure"
    assert validate["configuration_stages"] == [
        fake.stage_named("default-authenticator-webauthn-setup")["pk"],
        fake.stage_named("default-authenticator-totp-setup")["pk"],
    ]


def test_the_third_wrong_password_ends_the_attempt(fake: Fake, api: Api) -> None:
    protection.ensure(api)
    password = fake.stage_named("default-authentication-password")
    assert password["failed_attempts_before_cancel"] == 3
    # authentik's own lockout needs an administrator to unlock: it stays off.
    assert password["failed_attempts_before_lockout"] == 0


def policy(fake: Fake, name: str) -> dict[str, str]:
    return next(p for p in fake.expression.values() if p["name"] == name)


def test_after_three_failures_an_address_waits(fake: Fake, api: Api) -> None:
    protection.ensure(api)
    # authentik's own login_failed events of the last five minutes: no credit from good
    # sign-ins, nothing that stays behind once it has expired. What the expression does is
    # run in test_pause_expression.py.
    pause = policy(fake, protection.PAUSE_POLICY)
    assert "EventAction.LOGIN_FAILED" in pause["expression"]
    assert "timedelta(minutes=5)" in pause["expression"]
    assert ">= 3" in pause["expression"]
    assert fake.reputation == {}
    deny = fake.stage_named(protection.DENY_STAGE)
    assert "5" in deny["deny_message"]
    flow = login_flow(fake)
    bindings = sorted(
        (b for b in fake.flow_bindings.values() if b["target"] == flow), key=lambda b: b["order"]
    )
    names = [fake.stages[b["stage"]]["name"] for b in bindings]
    # Asked after the name is known, before the password.
    assert names.index("default-authentication-identification") < names.index(protection.DENY_STAGE)
    assert names.index(protection.DENY_STAGE) < names.index("default-authentication-password")
    binding = next(b for b in bindings if b["stage"] == deny["pk"])
    assert binding["evaluate_on_plan"] is False
    assert binding["re_evaluate_policies"] is True
    (rule,) = [
        b for b in fake.bindings.values() if b["target"] == binding["policybindingmodel_ptr_id"]
    ]
    assert rule["policy"] == pause["pk"]
    assert not rule.get("negate")
    # The administrators' step stands before the password too, with a policy of its own.
    assert names.index("default-authentication-identification") < names.index(
        protection.ADMIN_STAGE
    )
    assert names.index(protection.ADMIN_STAGE) < names.index("default-authentication-password")


def test_the_settings_reach_the_rules(fake: Fake, api: Api) -> None:
    protection.ensure(api, by_name=True, admin_needs_factor=False)
    assert "if not True or not name" in policy(fake, protection.PAUSE_POLICY)["expression"]
    assert "NEEDS = False" in policy(fake, protection.ADMIN_POLICY)["expression"]


def test_a_second_round_changes_nothing(fake: Fake, api: Api) -> None:
    protection.ensure(api)
    before = len(fake.writes())
    assert protection.ensure(api) == "unchanged"
    assert len(fake.writes()) == before


def test_settings_changed_by_hand_are_put_back(fake: Fake, api: Api) -> None:
    protection.ensure(api)
    fake.stage_named("default-authentication-mfa-validation")["not_configured_action"] = "skip"
    fake.stage_named("default-authentication-password")["failed_attempts_before_cancel"] = 5
    pause = policy(fake, protection.PAUSE_POLICY)
    pause["expression"] = "return False"
    protection.ensure(api)
    assert (
        fake.stage_named("default-authentication-mfa-validation")["not_configured_action"]
        == "configure"
    )
    assert fake.stage_named("default-authentication-password")["failed_attempts_before_cancel"] == 3
    assert pause["expression"] == protection.pause_expression(by_name=False).rstrip("\n")


def test_the_earlier_reputation_rule_goes(fake: Fake, api: Api) -> None:
    # 0.2.0 paused by reputation score; authentik does not extend an expired score when it
    # counts a new failure, so failures went uncounted until its cleanup.
    deny = fake.add_stage("deny", protection.DENY_STAGE, deny_message=protection.MESSAGE)
    flow = login_flow(fake)
    binding = fake.bind_stage(flow, deny["pk"], 19)
    old = str(uuid.uuid4())
    fake.reputation[old] = {
        "pk": old,
        "name": "opstend-sign-in-pause",
        "check_ip": True,
        "check_username": True,
        "threshold": -3,
    }
    rule = str(uuid.uuid4())
    fake.bindings[rule] = {
        "pk": rule,
        "policy": old,
        "target": binding["policybindingmodel_ptr_id"],
        "order": 0,
        "enabled": True,
        "negate": False,
    }
    assert "earlier pause rule removed" in protection.ensure(api)
    assert fake.reputation == {}
    (only,) = [
        b for b in fake.bindings.values() if b["target"] == binding["policybindingmodel_ptr_id"]
    ]
    assert only["policy"] == policy(fake, protection.PAUSE_POLICY)["pk"]


def test_a_lost_rule_binding_is_made_again(fake: Fake, api: Api) -> None:
    protection.ensure(api)
    fake.bindings.clear()
    protection.ensure(api)
    assert len(fake.bindings) == 2


def test_without_a_passkey_setup_stage_it_says_so(fake: Fake, api: Api) -> None:
    webauthn = fake.stage_named("default-authenticator-webauthn-setup")
    del fake.stages[webauthn["pk"]]
    with pytest.raises(GlueError, match="passkey"):
        protection.ensure(api)
    assert (
        fake.stage_named("default-authentication-mfa-validation")["not_configured_action"] == "skip"
    )


def test_a_flow_without_a_password_step_is_left_alone(fake: Fake, api: Api) -> None:
    password = fake.stage_named("default-authentication-password")
    for pk in [k for k, b in fake.flow_bindings.items() if b["stage"] == password["pk"]]:
        del fake.flow_bindings[pk]
    with pytest.raises(GlueError, match="password"):
        protection.ensure(api)
    assert fake.writes() == []
