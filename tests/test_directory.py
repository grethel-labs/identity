"""The Directory as a source of people and groups (contract C3, scope read)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import BIND_PASSWORD, Runner, api_for
from fake_authentik import Fake, fingerprint_of
from identity_glue.config import load
from identity_glue.directory import SLUG, ensure_source
from identity_glue.errors import GlueError

DATA = Path(__file__).parent / "data"
BASE = "dc=ipa,dc=example,dc=org"


@pytest.fixture
def directory_env(env: dict[str, str]) -> dict[str, str]:
    return {
        **env,
        "OPSTEND_DIRECTORY_URL": "ldaps://192.0.2.10:636",
        "OPSTEND_DIRECTORY_CA_FILE": str(DATA / "ca1.pem"),
        "OPSTEND_DIRECTORY_TOKEN": BIND_PASSWORD,
        "OPSTEND_DIRECTORY_BIND_DN": f"uid=opstend-identity,cn=sysaccounts,cn=etc,{BASE}",
        "OPSTEND_DIRECTORY_BASE_DN": BASE,
    }


def ensure(fake: Fake, env: dict[str, str], *, first: bool = False) -> str:
    config = load(env)
    api = api_for(fake)(config)
    return ensure_source(api, config, first=first)


def test_source_is_created_once_and_updated(fake: Fake, directory_env: dict[str, str]) -> None:
    assert "created" in ensure(fake, directory_env, first=True)
    source = fake.sources[SLUG]
    mappings = {pk: m["managed"] for pk, m in fake.ldap_mappings.items()}
    assert source["server_uri"] == "ldaps://192.0.2.10:636"
    assert source["start_tls"] is False
    assert source["bind_cn"] == directory_env["OPSTEND_DIRECTORY_BIND_DN"]
    assert source["bind_password"] == BIND_PASSWORD
    assert source["base_dn"] == BASE
    assert source["additional_user_dn"] == "cn=users,cn=accounts"
    assert source["additional_group_dn"] == "cn=groups,cn=accounts"
    assert source["user_object_filter"] == "(objectClass=inetOrgPerson)"
    assert source["group_object_filter"] == "(objectClass=groupOfNames)"
    assert source["group_membership_field"] == "member"
    assert source["lookup_groups_from_user"] is False
    assert source["object_uniqueness_field"] == "ipaUniqueID"
    assert source["sync_users"] is True
    assert source["sync_groups"] is True
    # Passwords are checked against the Directory: never written back, never copied.
    assert source["sync_users_password"] is False
    assert source["password_login_update_internal_password"] is False
    assert {mappings[pk] for pk in source["user_property_mappings"]} == {
        "goauthentik.io/sources/ldap/openldap-uid",
        "goauthentik.io/sources/ldap/openldap-cn",
        "goauthentik.io/sources/ldap/default-mail",
    }
    assert {mappings[pk] for pk in source["group_property_mappings"]} == {
        "goauthentik.io/sources/ldap/openldap-cn"
    }
    # The Directory's authority is the only one its certificate is checked against.
    (ca,) = [k for k in fake.keypairs.values() if k["name"] == "opstend-directory-ca"]
    assert source["peer_certificate"] == ca["pk"]
    assert ca["fingerprint_sha256"] == fingerprint_of((DATA / "ca1.pem").read_text())

    fake.calls.clear()
    assert ensure(fake, directory_env) == "unchanged"
    assert fake.writes() == []

    # A restart (a new key, another address) sends the password again, once.
    directory_env["OPSTEND_DIRECTORY_URL"] = "ldaps://192.0.2.11:636"
    assert "updated" in ensure(fake, directory_env, first=True)
    (patch,) = fake.writes()
    assert patch.method == "PATCH"
    assert patch.path == f"/sources/ldap/{SLUG}/"
    assert patch.body["server_uri"] == "ldaps://192.0.2.11:636"
    assert patch.body["bind_password"] == BIND_PASSWORD
    assert len(fake.sources) == 1


def test_a_new_authority_replaces_the_old(fake: Fake, directory_env: dict[str, str]) -> None:
    ensure(fake, directory_env, first=True)
    directory_env["OPSTEND_DIRECTORY_CA_FILE"] = str(DATA / "ca2.pem")
    fake.calls.clear()
    ensure(fake, directory_env)
    (write,) = fake.writes()
    assert write.path.startswith("/crypto/certificatekeypairs/")
    assert write.method == "PATCH"
    (ca,) = [k for k in fake.keypairs.values() if k["name"] == "opstend-directory-ca"]
    assert ca["fingerprint_sha256"] == fingerprint_of((DATA / "ca2.pem").read_text())


def test_without_directory_nothing_is_created(fake: Fake, env: dict[str, str]) -> None:
    assert ensure(fake, env, first=True) == "no Directory is connected"
    assert fake.writes() == []
    assert fake.sources == {}


def test_a_source_without_its_directory_is_switched_off(
    fake: Fake, directory_env: dict[str, str], env: dict[str, str]
) -> None:
    ensure(fake, directory_env, first=True)
    assert "switched off" in ensure(fake, env)
    assert fake.sources[SLUG]["enabled"] is False
    fake.calls.clear()
    ensure(fake, env)
    assert fake.writes() == []


def test_a_directory_given_in_part_is_an_error(fake: Fake, directory_env: dict[str, str]) -> None:
    del directory_env["OPSTEND_DIRECTORY_BASE_DN"]
    with pytest.raises(GlueError, match="OPSTEND_DIRECTORY_BASE_DN"):
        ensure(fake, directory_env)
    assert fake.writes() == []


def test_without_its_authority_the_directory_is_not_trusted(
    fake: Fake, directory_env: dict[str, str]
) -> None:
    directory_env["OPSTEND_DIRECTORY_CA_FILE"] = str(DATA / "missing.pem")
    with pytest.raises(GlueError, match="authority"):
        ensure(fake, directory_env)
    assert fake.writes() == []


def test_unreachable_directory_is_reported_not_fatal(
    run: Runner, fake: Fake, directory_env: dict[str, str]
) -> None:
    ensure(fake, directory_env, first=True)
    fake.sources[SLUG]["connectivity"] = {
        "192.0.2.10": {"status": "socket connection error while opening: timed out"},
        "__all__": {"status": "socket connection error while opening: timed out"},
    }
    outcome = run("source-status", extra=directory_env)
    assert outcome.code == 0
    assert outcome.data == {
        "configured": True,
        "enabled": True,
        "connected": False,
        "users": 0,
        "groups": 0,
        "last_sync": None,
        "error": "socket connection error while opening: timed out",
    }
    assert BIND_PASSWORD not in json.dumps(outcome.out)


@pytest.mark.parametrize(
    ("raw", "hint"),
    [
        (
            "LDAPInvalidCredentialsResult - 49 - invalidCredentials - None - None"
            " - bindResponse - None",
            "refused the bind account or its password",
        ),
        (
            "LDAPInsufficientAccessRightsResult - 50 - insufficientAccessRights - None"
            " - None - bindResponse - None",
            "lets the bind account read too little",
        ),
        (
            "socket ssl wrapping error: [SSL: CERTIFICATE_VERIFY_FAILED] certificate"
            " verify failed: unable to get local issuer certificate (_ssl.c:1032)",
            "certificate is not signed by the Directory's authority",
        ),
    ],
)
def test_bind_errors_stay_readable(
    run: Runner, fake: Fake, directory_env: dict[str, str], raw: str, hint: str
) -> None:
    ensure(fake, directory_env, first=True)
    fake.sources[SLUG]["connectivity"] = {"__all__": {"status": raw}}
    error = run("source-status", extra=directory_env).data["error"]
    assert hint in error
    assert error.endswith(f"({raw})")


def test_status_of_a_connected_directory(
    run: Runner, fake: Fake, directory_env: dict[str, str]
) -> None:
    ensure(fake, directory_env, first=True)
    fake.sources[SLUG]["connectivity"] = {"__all__": {"status": "ok", "vendor": "389 Project"}}
    fake.sync_status = {
        "is_running": False,
        "last_sync_status": "done",
        "last_successful_sync": "2026-12-12T10:00:00Z",
    }
    alice = fake.add_user("alice", path=f"goauthentik.io/sources/{SLUG}")
    admins = fake.add_group("admins", [alice["pk"]])
    fake.user_connections.append({"pk": 1, "user": alice["pk"], "source": SLUG})
    fake.group_connections.append({"pk": 1, "group": admins["pk"], "source": SLUG})
    data = run("source-status", extra=directory_env).data
    assert data["connected"] is True
    assert data["error"] is None
    assert data["users"] == 1
    assert data["groups"] == 1
    assert data["last_sync"] == "2026-12-12T10:00:00Z"


def test_status_before_authentik_checked(
    run: Runner, fake: Fake, directory_env: dict[str, str]
) -> None:
    ensure(fake, directory_env, first=True)
    data = run("source-status", extra=directory_env).data
    assert data["connected"] is False
    assert "not checked" in data["error"]


def test_status_without_a_directory(run: Runner) -> None:
    data = run("source-status").data
    assert data["configured"] is False
    assert data["connected"] is False
    assert data["error"] is None


def test_groups_say_where_they_come_from(run: Runner, fake: Fake) -> None:
    alice = fake.add_user("alice", path=f"goauthentik.io/sources/{SLUG}")
    admins = fake.add_group("admins", [alice["pk"]])
    fake.add_group("guests")
    fake.group_connections.append({"pk": 1, "group": admins["pk"], "source": SLUG})
    data = run("groups-list").data
    assert data == [
        {"name": "admins", "source": "directory", "members": 1},
        {"name": "guests", "source": "own", "members": 0},
    ]


def test_the_service_makes_the_source_at_its_start(
    fake: Fake, directory_env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    from identity_glue.service import run as run_service

    assert run_service(directory_env, api=api_for(fake), rounds=1) == 0
    assert SLUG in fake.sources
    err = capsys.readouterr().err
    assert "directory: created" in err
    assert BIND_PASSWORD not in err
