"""Sign-in in front of published names (contract C2): guard-add, guard-remove, guard-list."""

from __future__ import annotations

from typing import Any

import pytest

from conftest import Runner
from fake_authentik import Fake
from identity_glue.guards import PREFIX, slug_for


def guard_objects(fake: Fake) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    providers = [p for p in fake.proxy.values() if p["name"].startswith(PREFIX)]
    apps = [a for a in fake.applications.values() if a.get("provider") in fake.proxy]
    return providers, apps


def bound_groups(fake: Fake, app: dict[str, Any]) -> set[str]:
    return {
        fake.groups[b["group"]]["name"]
        for b in fake.bindings.values()
        if b["target"] == app["pbm_uuid"]
    }


@pytest.fixture
def groups(fake: Fake) -> None:
    fake.add_group("admins")
    fake.add_group("family")


@pytest.mark.usefixtures("groups")
def test_guard_add_is_idempotent_and_replaces_groups(run: Runner, fake: Fake) -> None:
    outcome = run("guard-add", "--", "app.example.org", "admins")
    assert outcome.code == 0, outcome.out
    assert outcome.data == {"hostname": "app.example.org", "groups": ["admins"]}
    (provider,), (app,) = guard_objects(fake)
    assert provider["mode"] == "forward_single"
    assert provider["external_host"] == "https://app.example.org"
    assert app["slug"] == "opstend-app-example-org"
    assert app["provider"] == provider["pk"]
    assert provider["pk"] in fake.embedded()["providers"]
    assert bound_groups(fake, app) == {"admins"}

    fake.calls.clear()
    assert run("guard-add", "--", "app.example.org", "admins").code == 0
    assert fake.writes() == []

    assert run("guard-add", "--", "app.example.org", "family,admins").code == 0
    assert bound_groups(fake, app) == {"admins", "family"}
    assert run("guard-add", "--", "app.example.org", "family").data["groups"] == ["family"]
    assert bound_groups(fake, app) == {"family"}
    # Empty: anyone who can sign in.
    assert run("guard-add", "--", "app.example.org", "").data["groups"] == []
    assert bound_groups(fake, app) == set()
    providers, apps = guard_objects(fake)
    assert len(providers) == 1
    assert len(apps) == 1
    assert fake.embedded()["providers"] == [provider["pk"]]


def test_without_groups_argument_anyone_may_sign_in(run: Runner, fake: Fake) -> None:
    assert run("guard-add", "--", "app.example.org").data["groups"] == []
    assert fake.bindings == {}


def test_guard_remove_unknown_is_not_an_error(run: Runner, fake: Fake) -> None:
    outcome = run("guard-remove", "--", "nothing.example.org")
    assert outcome.code == 0
    assert outcome.data == {"hostname": "nothing.example.org", "removed": False}
    assert fake.writes() == []


@pytest.mark.usefixtures("groups")
def test_guard_remove_removes_all_it_made(run: Runner, fake: Fake) -> None:
    run("guard-add", "--", "app.example.org", "admins")
    outcome = run("guard-remove", "--", "app.example.org")
    assert outcome.data == {"hostname": "app.example.org", "removed": True}
    assert guard_objects(fake) == ([], [])
    assert fake.bindings == {}
    assert fake.embedded()["providers"] == []
    assert run("guard-remove", "--", "app.example.org").data["removed"] is False


@pytest.mark.usefixtures("groups")
def test_guard_list_lists_only_opstend_guards(run: Runner, fake: Fake) -> None:
    run("guard-add", "--", "b.example.org", "family,admins")
    run("guard-add", "--", "a.example.org", "")
    run("client-key-add", "--", "opstend-0123abcd")
    # Made by a person in authentik, not by OpsTend.
    flow = next(iter(fake.flows))
    fake.proxy[999] = {
        "pk": 999,
        "name": "wiki",
        "mode": "forward_single",
        "external_host": "https://wiki.example.org",
        "authorization_flow": flow,
        "invalidation_flow": flow,
    }
    assert run("guard-list").data == [
        {"hostname": "a.example.org", "groups": []},
        {"hostname": "b.example.org", "groups": ["admins", "family"]},
    ]


@pytest.mark.usefixtures("groups")
def test_unknown_group_is_refused_with_its_name(run: Runner, fake: Fake) -> None:
    outcome = run("guard-add", "--", "app.example.org", "admins,friends,neighbours")
    assert outcome.code == 1
    assert "friends" in outcome.out["error"]
    assert "neighbours" in outcome.out["error"]
    assert fake.writes() == []


@pytest.mark.parametrize(
    ("hostname", "groups"),
    [
        ("App.example.org", ""),
        ("app..example.org", ""),
        ("-app.example.org", ""),
        ("app.example.org/path", ""),
        ("https://app.example.org", ""),
        ("app.example.org", "Admins"),
        ("app.example.org", "admins;family"),
        ("app.example.org", "a" * 65),
    ],
)
def test_names_outside_the_contract_are_refused(
    run: Runner, fake: Fake, hostname: str, groups: str
) -> None:
    outcome = run("guard-add", "--", hostname, groups)
    assert outcome.code == 2, outcome.out
    assert fake.writes() == []


def test_a_glue_stopped_half_way_finishes(run: Runner, fake: Fake) -> None:
    run("guard-add", "--", "app.example.org")
    (provider,), (app,) = guard_objects(fake)
    # As if the glue had stopped after making the provider.
    del fake.applications[app["slug"]]
    fake.embedded()["providers"] = []
    assert run("guard-add", "--", "app.example.org").code == 0
    providers, apps = guard_objects(fake)
    assert [p["pk"] for p in providers] == [provider["pk"]]
    assert len(apps) == 1
    assert fake.embedded()["providers"] == [provider["pk"]]


def test_names_that_differ_only_in_dots_and_dashes_get_their_own_application(
    run: Runner, fake: Fake
) -> None:
    run("guard-add", "--", "a-b.example.org")
    run("guard-add", "--", "a.b-example.org")
    providers, apps = guard_objects(fake)
    assert len(providers) == 2
    assert len({a["slug"] for a in apps}) == 2
    hosts = {p["external_host"] for p in providers}
    assert hosts == {"https://a-b.example.org", "https://a.b-example.org"}
    run("guard-remove", "--", "a.b-example.org")
    (left,), _ = guard_objects(fake)
    assert left["external_host"] == "https://a-b.example.org"


def test_slugs_are_authentiks_slugs() -> None:
    assert slug_for("app.example.org") == "opstend-app-example-org"
    assert slug_for("xn--bcher-kva.example.org") == "opstend-xn--bcher-kva-example-org"


@pytest.mark.usefixtures("groups")
def test_previews_say_what_would_change(run: Runner, fake: Fake) -> None:
    outcome = run("guard-add", "--", "app.example.org", "admins", preview=True)
    assert "app.example.org" in outcome.out["effect"]
    assert "admins" in outcome.out["effect"]
    outcome = run("guard-remove", "--", "app.example.org", preview=True)
    assert "app.example.org" in outcome.out["effect"]
    assert fake.writes() == []
