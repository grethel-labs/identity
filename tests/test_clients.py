"""OpenID Connect clients for OpsTend's own sign-in: client-key-add, client-key-revoke."""

from __future__ import annotations

import json
from typing import Any

import pytest

from conftest import Outcome, Runner
from fake_authentik import SELF_SIGNED, Fake, Refused
from identity_glue.clients import CALLBACK


def test_client_key_add_returns_issuer_and_secret_once(run: Runner, fake: Fake) -> None:
    outcome = run("client-key-add", "--", "opstend-0123abcd")
    assert outcome.code == 0, outcome.out
    data = outcome.data
    assert set(data) == {"who_may_sign_in", "group", "client_id", "client_secret", "issuer"}
    assert (
        data["issuer"] == "https://auth.example.org/application/o/opstend-client-opstend-0123abcd/"
    )
    assert len(data["client_secret"]) >= 40
    (provider,) = fake.oauth2.values()
    assert provider["client_id"] == data["client_id"]
    assert provider["client_type"] == "confidential"
    # authentik 2026.11 refuses every flow a provider does not name.
    assert provider["grant_types"] == ["authorization_code"]
    assert provider["client_secret"] == data["client_secret"]
    signing = fake.keypairs[provider["signing_key"]]
    assert signing["name"] == SELF_SIGNED  # asymmetric: OpsTend accepts no HS256
    scopes = {fake.scope_mappings[pk]["scope_name"] for pk in provider["property_mappings"]}
    assert scopes == {"openid", "email", "profile"}
    (email,) = [
        m for m in fake.scope_mappings.values() if m["scope_name"] == "email" and not m["managed"]
    ]
    assert "email_verified" in email["expression"]
    assert "True" in email["expression"]
    (redirect,) = provider["redirect_uris"]
    assert redirect == {"matching_mode": "regex", "url": CALLBACK}
    app = fake.applications["opstend-client-opstend-0123abcd"]
    assert app["provider"] == provider["pk"]

    # The secret is shown once: the same name again is refused.
    again = run("client-key-add", "--", "opstend-0123abcd")
    assert again.code == 1
    assert "exists" in again.out["error"]
    assert data["client_secret"] not in json.dumps(again.out)
    assert len(fake.oauth2) == 1


def test_a_named_redirect_is_matched_exactly(run: Runner, fake: Fake) -> None:
    url = "https://opstend.example.org/api/auth/oidc/callback"
    assert run("client-key-add", "--", "opstend-0123abcd", url).code == 0
    (provider,) = fake.oauth2.values()
    assert provider["redirect_uris"] == [{"matching_mode": "strict", "url": url}]


@pytest.mark.parametrize("url", ["http://opstend.example.org/cb", "ftp://x", "not a url"])
def test_redirects_must_be_https(run: Runner, fake: Fake, url: str) -> None:
    assert run("client-key-add", "--", "opstend-0123abcd", url).code == 2
    assert fake.writes() == []


@pytest.mark.parametrize("name", ["Opstend", "a b", "-x", "x" * 64, "a/b"])
def test_client_names_are_plain(run: Runner, fake: Fake, name: str) -> None:
    assert run("client-key-add", "--", name).code == 2
    assert fake.writes() == []


def test_client_key_revoke(run: Runner, fake: Fake) -> None:
    run("client-key-add", "--", "opstend-0123abcd")
    outcome = run("client-key-revoke", "--", "opstend-0123abcd")
    assert outcome.data == {"name": "opstend-0123abcd", "revoked": True}
    assert fake.oauth2 == {}
    assert fake.applications == {}
    again = run("client-key-revoke", "--", "opstend-0123abcd")
    assert again.code == 0
    assert again.data["revoked"] is False


def test_a_client_left_half_made_is_made_again(run: Runner, fake: Fake) -> None:
    run("client-key-add", "--", "opstend-0123abcd")
    # As if the glue had stopped after making the provider: nobody saw its secret.
    del fake.applications["opstend-client-opstend-0123abcd"]
    outcome = run("client-key-add", "--", "opstend-0123abcd")
    assert outcome.code == 0, outcome.out
    assert len(fake.oauth2) == 1
    assert "opstend-client-opstend-0123abcd" in fake.applications


def test_without_the_base_url_there_is_no_issuer(
    run: Runner, fake: Fake, env: dict[str, str]
) -> None:
    outcome = run("client-key-add", "--", "opstend-0123abcd", extra={"IDENTITY_GLUE_BASE_URL": ""})
    assert outcome.code == 1
    assert "address" in outcome.out["error"]
    assert fake.writes() == []


def test_the_preview_shows_no_secret(run: Runner, fake: Fake) -> None:
    outcome = run("client-key-add", "--", "opstend-0123abcd", preview=True)
    assert set(outcome.out) == {"format", "effect"}
    assert fake.writes() == []


def add(run: Runner, name: str, *redirects: str, **kw: Any) -> Outcome:
    given: dict[str, Any] = {"name": name}
    if redirects:
        given["redirects"] = list(redirects)
    return run("client-key-add", "--", stdin=given, **kw)


def test_the_panel_input_answers_in_this_shape(run: Runner, fake: Fake) -> None:
    url = "https://opstend.example.org/api/auth/oidc/callback"
    outcome = add(run, "opstend", url)
    assert outcome.code == 0, outcome.out
    # The contract with OpsTend: these keys, these types; `secret` is shown once.
    assert set(outcome.data) == {"who_may_sign_in", "group", "client_id", "issuer", "secret"}
    assert all(type(v) is str for v in outcome.data.values())
    (provider,) = fake.oauth2.values()
    assert provider["client_secret"] == outcome.data["secret"]
    assert provider["redirect_uris"] == [{"matching_mode": "strict", "url": url}]


def test_without_redirects_the_callback_of_opstend_is_allowed(run: Runner, fake: Fake) -> None:
    assert add(run, "opstend").code == 0
    (provider,) = fake.oauth2.values()
    assert provider["redirect_uris"] == [{"matching_mode": "regex", "url": CALLBACK}]


@pytest.mark.parametrize(
    "given",
    [
        {},
        {"name": "Opstend"},
        {"name": "a", "redirects": "https://x.example.org/cb"},
        {"name": "a", "redirects": ["http://x.example.org/cb"]},
        {"name": "a", "redirects": [1]},
        {"name": "a", "other": "x"},
    ],
)
def test_wrong_input_is_refused(run: Runner, fake: Fake, given: dict[str, Any]) -> None:
    assert run("client-key-add", "--", stdin=given).code == 2
    assert fake.writes() == []


def test_the_preview_of_the_input_shows_no_secret(run: Runner, fake: Fake) -> None:
    assert set(add(run, "opstend", preview=True).out) == {"format", "effect"}
    assert fake.writes() == []


def test_a_refusal_that_repeats_the_secret_is_not_passed_on(
    run: Runner,
    fake: Fake,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    seen: list[str] = []

    def echo(a: Any, q: Any, body: dict[str, Any]) -> Any:
        seen.append(body["client_secret"])
        raise Refused(400, {"detail": f"bad secret {body['client_secret']}"})

    monkeypatch.setattr(fake, "_post_providers_oauth2", echo)
    outcome = add(run, "opstend")
    assert outcome.code == 1
    assert seen
    assert seen[0] not in json.dumps(outcome.out) + "".join(capsys.readouterr())


def test_client_key_remove(run: Runner, fake: Fake) -> None:
    add(run, "opstend")
    preview = run("client-key-remove", "--", stdin={"name": "opstend"}, preview=True)
    assert set(preview.out) == {"format", "effect"}
    assert fake.oauth2
    outcome = run("client-key-remove", "--", stdin={"name": "opstend"})
    assert outcome.data == {"name": "opstend", "removed": True}
    assert fake.oauth2 == {}
    assert fake.applications == {}
    again = run("client-key-remove", "--", stdin={"name": "opstend"})
    assert again.data == {"name": "opstend", "removed": False}


def allowed(fake: Fake, name: str) -> list[str]:
    """The groups whose members may use the client; none: every account."""
    app = fake.applications[f"opstend-client-{name}"]
    return [
        fake.groups[b["group"]]["name"]
        for b in fake.bindings.values()
        if b["target"] == app["pbm_uuid"]
    ]


@pytest.mark.parametrize("given", [{}, {"group": ""}])
def test_without_a_group_only_the_clients_own_new_group(
    run: Runner, fake: Fake, given: dict[str, str]
) -> None:
    outcome = run("client-key-add", "--", stdin={"name": "vault", **given})
    assert outcome.code == 0, outcome.out
    assert allowed(fake, "vault") == ["vault-users"]
    assert outcome.data["group"] == "vault-users"
    # Said first, not in the small print.
    assert next(iter(outcome.data)) == "who_may_sign_in"
    said = outcome.data["who_may_sign_in"]
    assert said.startswith("Nobody can sign in yet")
    assert "vault-users" in said
    assert "https://auth.example.org/if/admin/" in said


def test_the_form_of_arguments_names_the_group_too(run: Runner, fake: Fake) -> None:
    outcome = run("client-key-add", "--", "opstend-0123abcd")
    assert outcome.data["group"] == "opstend-0123abcd-users"
    assert next(iter(outcome.data)) == "who_may_sign_in"
    assert allowed(fake, "opstend-0123abcd") == ["opstend-0123abcd-users"]


def test_the_longest_client_name_still_makes_a_group(run: Runner, fake: Fake) -> None:
    outcome = run("client-key-add", "--", "a" * 63)
    assert outcome.code == 0, outcome.out
    assert len(outcome.data["group"]) <= 64
    assert outcome.data["group"].endswith("-users")


def test_a_group_that_exists_is_used_and_left_alone(run: Runner, fake: Fake) -> None:
    alice = fake.add_user("alice")
    group = fake.add_group("staff", [alice["pk"]])
    outcome = run("client-key-add", "--", stdin={"name": "vault", "group": "staff"})
    assert outcome.code == 0, outcome.out
    assert allowed(fake, "vault") == ["staff"]
    assert group["users"] == [alice["pk"]]
    assert list(fake.groups) == [group["pk"]]
    assert outcome.data["who_may_sign_in"].startswith("Members of staff can sign in (1 now)")


def test_an_empty_group_of_the_directory_is_filled_there(run: Runner, fake: Fake) -> None:
    group = fake.add_group("staff")
    fake.group_connections.append({"group": group["pk"], "source": "opstend-directory"})
    said = run("client-key-add", "--", stdin={"name": "vault", "group": "staff"}).data[
        "who_may_sign_in"
    ]
    assert said.startswith("Nobody can sign in yet")
    assert "Directory" in said
    assert "/if/admin/" not in said


def test_the_star_lets_every_account_in(run: Runner, fake: Fake) -> None:
    outcome = run("client-key-add", "--", stdin={"name": "vault", "group": "*"})
    assert outcome.code == 0, outcome.out
    assert allowed(fake, "vault") == []
    assert fake.groups == {}
    assert outcome.data["group"] == "*"
    assert "Every account" in outcome.data["who_may_sign_in"]


@pytest.mark.parametrize("group", ["Staff", "a b", "a,b", "**", 1])
def test_a_wrong_group_is_refused(run: Runner, fake: Fake, group: Any) -> None:
    assert run("client-key-add", "--", stdin={"name": "a", "group": group}).code == 2
    assert fake.writes() == []


@pytest.mark.parametrize(
    ("group", "said"),
    [
        ("", "members of a new group vault-users (nobody is in it yet)"),
        ("*", "every account"),
        ("staff", "members of the group staff"),
    ],
)
def test_the_preview_says_who_may_sign_in(run: Runner, fake: Fake, group: str, said: str) -> None:
    fake.add_group("staff")
    outcome = run("client-key-add", "--", stdin={"name": "vault", "group": group}, preview=True)
    assert said in outcome.out["effect"]
    assert fake.writes() == []


@pytest.mark.parametrize("broken", ["_post_policies_bindings", "_post_core_applications"])
def test_a_client_that_cannot_be_bound_does_not_stay(
    run: Runner, fake: Fake, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    def refuse(a: Any, q: Any, body: Any) -> Any:
        raise Refused(400, {"detail": "no"})

    monkeypatch.setattr(fake, broken, refuse)
    outcome = run("client-key-add", "--", stdin={"name": "vault"})
    assert outcome.code == 1
    assert fake.applications == {}
    assert fake.oauth2 == {}
    assert fake.groups == {}


def test_a_group_that_was_there_stays_after_a_failure(
    run: Runner, fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    group = fake.add_group("staff")

    def refuse(a: Any, q: Any, body: Any) -> Any:
        raise Refused(400, {"detail": "no"})

    monkeypatch.setattr(fake, "_post_policies_bindings", refuse)
    assert run("client-key-add", "--", stdin={"name": "vault", "group": "staff"}).code == 1
    assert list(fake.groups) == [group["pk"]]


def test_removing_the_client_keeps_its_group(run: Runner, fake: Fake) -> None:
    add(run, "vault")
    assert run("client-key-remove", "--", stdin={"name": "vault"}).code == 0
    assert [g["name"] for g in fake.groups.values()] == ["vault-users"]
    # Made again, it uses the group and its members.
    assert add(run, "vault").code == 0
    assert len(fake.groups) == 1
