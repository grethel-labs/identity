"""The first password: a start password that must be changed at the first sign-in, and the
link that sets one. The expressions run inside authentik; here they are checked for what
they promise and for what they must never do, and the objects for being put as wanted."""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest

from conftest import api_for
from fake_authentik import Fake
from identity_glue import first_password as fp
from identity_glue import protection
from identity_glue.api import Api
from identity_glue.config import load
from identity_glue.errors import GlueError


@pytest.fixture
def api(fake: Fake, env: dict[str, str]) -> Api:
    make: Callable[..., Api] = api_for(fake)
    return make(load(env))


def policy(fake: Fake, name: str) -> dict[str, str]:
    return next(p for p in fake.expression.values() if p["name"] == name)


def login_flow(fake: Fake) -> str:
    return str(next(b["flow_authentication"] for b in fake.brands.values() if b["default"]))


def order_of(fake: Fake, flow: str, stage: str) -> int:
    pk = fake.stage_named(stage)["pk"]
    return int(
        next(
            b["order"]
            for b in fake.flow_bindings.values()
            if b["stage"] == pk and b["target"] == flow
        )
    )


def test_the_step_sits_between_the_password_and_the_second_factor(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    flow = login_flow(fake)
    password = order_of(fake, flow, "default-authentication-password")
    change = order_of(fake, flow, fp.CHANGE_STAGE)
    assert password < change < order_of(fake, flow, "default-authentication-mfa-validation")


def test_the_step_is_asked_when_it_is_reached_and_only_for_an_expired_password(
    fake: Fake, api: Api
) -> None:
    fp.ensure(api, force=True)
    stage = fake.stage_named(fp.CHANGE_STAGE)
    binding = next(b for b in fake.flow_bindings.values() if b["stage"] == stage["pk"])
    # not decided when the flow starts: the password stage has not run yet
    assert binding["evaluate_on_plan"] is False
    assert binding["re_evaluate_policies"] is True
    rules = [
        r for r in fake.bindings.values() if r["target"] == binding["policybindingmodel_ptr_id"]
    ]
    assert [r["policy"] for r in rules] == [policy(fake, fp.EXPIRED_POLICY)["pk"]]
    assert rules[0]["negate"] is False


def test_the_step_asks_for_the_current_password_and_the_new_one_twice(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    stage = fake.stage_named(fp.CHANGE_STAGE)
    fields = sorted((fake.prompts[pk] for pk in stage["fields"]), key=lambda p: p["order"])
    assert [(f["field_key"], f["type"]) for f in fields] == [
        ("old", "password"),
        ("new", "password"),
        ("repeat", "password"),
    ]
    assert stage["validation_policies"] == [policy(fake, fp.APPLY_POLICY)["pk"]]


def test_an_expired_password_is_found_in_the_directory_and_never_passes_by(
    fake: Fake, api: Api
) -> None:
    fp.ensure(api, force=True)
    text = policy(fake, fp.EXPIRED_POLICY)["expression"]
    assert "krbPasswordExpiration" in text
    assert "expires <= now()" in text
    # people outside the Directory are not asked; a Directory that cannot be read counts as expired
    assert "goauthentik.io/sources/opstend-directory" in text
    assert text.rstrip().endswith("except Exception:\n    return True")
    assert "FORCE = True" in text


def test_the_forced_change_is_a_setting(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=False)
    assert "FORCE = False" in policy(fake, fp.EXPIRED_POLICY)["expression"]
    fp.ensure(api, force=True)
    assert "FORCE = True" in policy(fake, fp.EXPIRED_POLICY)["expression"]


def test_the_change_is_the_persons_own_so_freeipa_does_not_expire_it(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    text = policy(fake, fp.APPLY_POLICY)["expression"]
    # a bind as the person, then the password modify operation with the old password
    assert "ldap3.Connection(source.server(), user=entry.entry_dn, password=old)" in text
    assert "connection.extend.standard.modify_password(entry.entry_dn, old, new)" in text
    # the check of the new one is FreeIPA's, and its reason reaches the person
    assert 'connection.result.get("message")' in text


def test_a_wrong_password_counts_towards_the_pause_and_a_paused_name_cannot_try(
    fake: Fake, api: Api
) -> None:
    fp.ensure(api, force=True)
    text = policy(fake, fp.APPLY_POLICY)["expression"]
    assert f"timedelta(minutes={protection.MINUTES})" in text
    assert f">= {protection.ATTEMPTS}" in text
    assert "EventAction.LOGIN_FAILED" in text
    # the same counting as the pause before the password
    assert protection.paused_function(by_name=False).rstrip("\n") in text
    assert "if paused(str(ak_client_ip), name):" in text


def test_a_start_password_after_its_deadline_is_refused(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    text = policy(fake, fp.APPLY_POLICY)["expression"]
    assert 'MARK = "opstend-until"' in text
    assert "krbLastPwdChange" in text
    # the marker counts only while the password is still the one that was handed out
    assert "changed <= issued + timedelta(seconds=TOLERANCE)" in text
    assert "now() > until" in text


def test_no_password_is_ever_written_into_a_message_or_an_event(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    text = policy(fake, fp.APPLY_POLICY)["expression"]
    secret = re.compile(r"(?<![.\w])(old|new|repeat|data)\b")
    start = text.index("def refuse(")
    end = text.index("def paused(")
    assert not secret.search(text[start:end])  # what a refusal writes: no password in it
    for line in text.splitlines():
        if "refuse(" in line and "def " not in line:
            assert not secret.search(line), line
    assert "print(" not in text
    assert "logging" not in text


def test_the_link_flow_is_open_without_sign_in_and_reads_the_link(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    flow = next(f for f in fake.flows.values() if f["slug"] == fp.FLOW_SLUG)
    assert flow["authentication"] == "none"
    (binding,) = [b for b in fake.flow_bindings.values() if b["target"] == flow["pk"]]
    stage = fake.stages[binding["stage"]]
    assert stage["name"] == fp.SET_STAGE
    fields = {fake.prompts[pk]["field_key"]: fake.prompts[pk] for pk in stage["fields"]}
    assert set(fields) == {"uid", "code", "new", "repeat"}
    assert fields["uid"]["type"] == fields["code"]["type"] == "hidden"
    assert fields["uid"]["initial_value_expression"] is True
    assert "parse_qs(query).get('uid'" in fields["uid"]["initial_value"]
    assert "parse_qs(query).get('code'" in fields["code"]["initial_value"]
    # the same change as at sign-in: one rule, so that a link is used up like a start password
    assert stage["validation_policies"] == [policy(fake, fp.APPLY_POLICY)["pk"]]


def test_a_second_round_changes_nothing(fake: Fake, api: Api) -> None:
    assert fp.ensure(api, force=True).startswith("changed ")
    before = len(fake.writes())
    assert fp.ensure(api, force=True) == "unchanged"
    assert len(fake.writes()) == before


def test_what_was_changed_by_hand_is_put_back(fake: Fake, api: Api) -> None:
    fp.ensure(api, force=True)
    policy(fake, fp.EXPIRED_POLICY)["expression"] = "return False"
    policy(fake, fp.APPLY_POLICY)["expression"] = "return True"
    fake.stage_named(fp.CHANGE_STAGE)["validation_policies"] = []
    next(f for f in fake.flows.values() if f["slug"] == fp.FLOW_SLUG)["authentication"] = (
        "require_authenticated"
    )
    assert fp.ensure(api, force=True).startswith("changed ")
    assert "krbPasswordExpiration" in policy(fake, fp.EXPIRED_POLICY)["expression"]
    assert "modify_password" in policy(fake, fp.APPLY_POLICY)["expression"]
    assert fake.stage_named(fp.CHANGE_STAGE)["validation_policies"] == [
        policy(fake, fp.APPLY_POLICY)["pk"]
    ]
    assert (
        next(f for f in fake.flows.values() if f["slug"] == fp.FLOW_SLUG)["authentication"]
        == "none"
    )


def test_without_a_free_place_in_the_flow_it_says_so(fake: Fake, api: Api) -> None:
    flow = login_flow(fake)
    for order in range(21, 30):
        fake.bind_stage(flow, fake.add_stage("deny", f"filler-{order}")["pk"], order)
    with pytest.raises(GlueError, match="no free place"):
        fp.ensure(api, force=True)


def test_a_second_factor_still_follows_the_step(fake: Fake, api: Api) -> None:
    # the step may never take the place of the second factor
    protection.ensure(api)
    fp.ensure(api, force=True)
    flow = login_flow(fake)
    assert order_of(fake, flow, "default-authentication-mfa-validation") == 30
