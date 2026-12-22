"""`person-known`: what the sign-in service knows of one person."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import ldap3
import pytest
from ldap3.core.exceptions import LDAPException

from conftest import BIND_PASSWORD, Runner
from fake_authentik import Fake
from identity_glue.directory import PEOPLE_PATH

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


class Ldap:
    """A Directory with one search answer (or a failure)."""

    expires: Any = None
    broken = False
    filters: list[str]

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.filters = []
        monkeypatch.setattr(ldap3, "Connection", self.connect)

    def connect(self, server: Any, **kwargs: Any) -> Any:
        ldap = self

        class Connection:
            def __init__(self) -> None:
                self.entries: list[Any] = []

            def __enter__(self) -> Any:
                if ldap.broken:
                    raise LDAPException("down")
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def search(self, base: str, found: str, **kwargs: Any) -> None:
                ldap.filters.append(found)
                value = SimpleNamespace(value=ldap.expires)
                self.entries = [SimpleNamespace(krbPasswordExpiration=value)]

        return Connection()


@pytest.fixture
def ldap(monkeypatch: pytest.MonkeyPatch) -> Ldap:
    return Ldap(monkeypatch)


def ask(run: Runner, env: dict[str, str], username: str) -> Any:
    return run("person-known", stdin={"username": username}, extra=env)


def test_a_person_of_the_directory_in_this_shape(
    run: Runner, fake: Fake, ldap: Ldap, directory_env: dict[str, str]
) -> None:
    user = fake.add_user("alice", path=PEOPLE_PATH)
    ldap.expires = datetime.now(UTC) - timedelta(days=1)
    outcome = ask(run, directory_env, "alice")
    assert outcome.code == 0, outcome.out
    # The contract with OpsTend: these keys, these types.
    assert outcome.data == {"known": True, "second_factor": False, "setup_pending": True}
    assert all(type(v) is bool for v in outcome.data.values())
    fake.add_device(user["pk"], "totp")
    ldap.expires = datetime.now(UTC) + timedelta(days=90)
    again = ask(run, directory_env, "alice")
    assert again.data == {"known": True, "second_factor": True, "setup_pending": False}
    assert fake.writes() == []


def test_the_time_of_freeipa_as_text_is_read(
    run: Runner, fake: Fake, ldap: Ldap, directory_env: dict[str, str]
) -> None:
    fake.add_user("alice", path=PEOPLE_PATH)
    ldap.expires = "20200101000000Z"
    assert ask(run, directory_env, "alice").data["setup_pending"] is True


def test_the_name_is_escaped_in_the_search(
    run: Runner, fake: Fake, ldap: Ldap, directory_env: dict[str, str]
) -> None:
    fake.add_user("a*)(x", path=PEOPLE_PATH)
    ask(run, directory_env, "a*)(x")
    assert ldap.filters == ["(uid=a\\2a\\29\\28x)"]


def test_an_unknown_person(run: Runner, ldap: Ldap, directory_env: dict[str, str]) -> None:
    assert ask(run, directory_env, "nobody").data == {
        "known": False,
        "second_factor": False,
        "setup_pending": False,
    }
    assert ldap.filters == []


def test_an_account_of_this_service_has_no_setup_pending(
    run: Runner, fake: Fake, ldap: Ldap, directory_env: dict[str, str]
) -> None:
    fake.add_user("guest1")
    assert ask(run, directory_env, "guest1").data["setup_pending"] is False
    assert ldap.filters == []


def test_a_directory_that_cannot_be_read_is_an_error(
    run: Runner, fake: Fake, ldap: Ldap, directory_env: dict[str, str]
) -> None:
    fake.add_user("alice", path=PEOPLE_PATH)
    ldap.broken = True
    outcome = ask(run, directory_env, "alice")
    assert outcome.code == 1
    assert "cannot be read" in outcome.out["error"]
    assert BIND_PASSWORD not in json.dumps(outcome.out)
