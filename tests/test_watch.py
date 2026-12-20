"""The look at the Directory: people added or reset start a sync at once."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import ldap3
import pytest
from ldap3.core.exceptions import LDAPException

from conftest import BIND_PASSWORD, api_for
from fake_authentik import Fake
from identity_glue import directory, watch
from identity_glue.config import Config, load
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
        "IDENTITY_SYNC_WATCH_SECONDS": "0.01",
    }


def looks(*answers: str | Exception) -> Callable[[Config], str]:
    queue = list(answers)

    def look(config: Config) -> str:
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return look


def run_watch(
    config: Config,
    fake: Fake,
    look: Callable[[Config], str],
    monkeypatch: pytest.MonkeyPatch,
    looked: int,
) -> tuple[list[str], list[str]]:
    synced: list[str] = []
    lines: list[str] = []
    stop = threading.Event()
    seen = [0]

    def counting(c: Config) -> str:
        seen[0] += 1
        try:
            return look(c)
        finally:
            if seen[0] >= looked:
                stop.set()

    def ensure_source(api: object, c: Config, first: bool) -> str:
        synced.append(f"first={first}")
        return "x"

    monkeypatch.setattr(directory, "ensure_source", ensure_source)
    watch.watch(config, api_for(fake)(config), stop, lines.append, look=counting)
    return synced, lines


def test_a_new_or_reset_person_starts_a_sync(
    fake: Fake, directory_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load(directory_env)
    synced, lines = run_watch(config, fake, looks("a", "a", "b", "b"), monkeypatch, 4)
    assert synced == ["first=True"]  # saving the source with its bind password starts it
    assert lines == ["directory: people changed; sync started"]


def test_the_first_look_only_remembers(
    fake: Fake, directory_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load(directory_env)
    synced, _ = run_watch(config, fake, looks("a"), monkeypatch, 1)
    assert synced == []


def test_a_directory_that_cannot_be_read_is_said_and_tried_again(
    fake: Fake, directory_env: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    config = load(directory_env)
    synced, lines = run_watch(
        config, fake, looks("a", GlueError("The Directory cannot be read."), "b"), monkeypatch, 3
    )
    assert synced == ["first=True"]
    assert lines[0] == "directory watch: The Directory cannot be read."


def test_without_a_directory_or_with_zero_seconds_nothing_looks(
    fake: Fake, env: dict[str, str], directory_env: dict[str, str]
) -> None:
    def never(config: Config) -> str:
        raise AssertionError("looked")

    stop = threading.Event()
    stop.set()
    for given in (env, {**directory_env, "IDENTITY_SYNC_WATCH_SECONDS": "0"}):
        config = load(given)
        watch.watch(config, api_for(fake)(config), threading.Event(), print, look=never)


def test_the_snapshot_changes_with_a_person_and_with_a_new_password(
    directory_env: dict[str, str],
) -> None:
    config = load(directory_env)

    def connection(people: list[tuple[str, str]]) -> Callable[..., Any]:
        entries = [
            SimpleNamespace(uid=SimpleNamespace(value=u), krbLastPwdChange=SimpleNamespace(value=t))
            for u, t in people
        ]

        class Connection:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                self.entries = entries
                self.base = ""
                self.result: dict[str, Any] = {}

            def __enter__(self) -> Connection:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

            def search(self, base: str, *args: Any, **kwargs: Any) -> bool:
                self.base = base
                assert base == f"cn=users,cn=accounts,{BASE}"
                return True

        return Connection

    same = watch.snapshot(config, connect=connection([("anna", "1"), ("ben", "2")]))
    assert same == watch.snapshot(config, connect=connection([("ben", "2"), ("anna", "1")]))
    assert same != watch.snapshot(config, connect=connection([("anna", "1")]))
    assert same != watch.snapshot(config, connect=connection([("anna", "1"), ("ben", "3")]))
    assert "anna" not in same  # a digest, nothing of a person


def test_the_directory_is_asked_only_over_its_own_authority(directory_env: dict[str, str]) -> None:
    config = load(directory_env)
    seen: dict[str, Any] = {}

    class Refusing:
        def __init__(self, server: Any, **kwargs: Any) -> None:
            seen["tls"] = server.tls
            raise LDAPException("no")

    with pytest.raises(GlueError, match="cannot be read: LDAPException"):
        watch.snapshot(config, connect=Refusing)
    assert seen["tls"].validate == 2  # ssl.CERT_REQUIRED
    assert seen["tls"].ca_certs_file == str(DATA / "ca1.pem")
    with pytest.raises(GlueError, match="No Directory"):
        watch.snapshot(load({k: v for k, v in directory_env.items() if "DIRECTORY" not in k}))


def test_the_settings_are_read_and_wrong_ones_are_said(env: dict[str, str]) -> None:
    config = load(env)
    assert config.force_password_change is True
    assert config.sync_watch_seconds == 15.0
    config = load(
        {**env, "IDENTITY_FORCE_PASSWORD_CHANGE": "No", "IDENTITY_SYNC_WATCH_SECONDS": "0"}
    )
    assert config.force_password_change is False
    assert config.sync_watch_seconds == 0
    with pytest.raises(GlueError, match="IDENTITY_FORCE_PASSWORD_CHANGE is 'maybe'"):
        load({**env, "IDENTITY_FORCE_PASSWORD_CHANGE": "maybe"})
    with pytest.raises(GlueError, match="a number of seconds"):
        load({**env, "IDENTITY_SYNC_WATCH_SECONDS": "soon"})
    with pytest.raises(GlueError, match="cannot be negative"):
        load({**env, "IDENTITY_SYNC_WATCH_SECONDS": "-1"})


def test_over_ldap_the_read_account_binds_only_after_start_tls(
    directory_env: dict[str, str],
) -> None:
    config = load({**directory_env, "OPSTEND_DIRECTORY_URL": "ldap://192.0.2.10:389"})
    seen: dict[str, Any] = {}

    class Refusing:
        def __init__(self, server: Any, **kwargs: Any) -> None:
            seen.update(kwargs)
            raise LDAPException("no")

    with pytest.raises(GlueError):
        watch.snapshot(config, connect=Refusing)
    # the bind password never goes over the wire unencrypted
    assert seen["auto_bind"] == ldap3.AUTO_BIND_TLS_BEFORE_BIND


def test_every_page_of_people_counts(directory_env: dict[str, str]) -> None:
    config = load(directory_env)
    pages = {None: (["anna"], b"next"), b"next": (["ben"], b"")}

    def connection(last: str) -> Callable[..., Any]:
        class Connection:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                self.entries: list[Any] = []
                self.result: dict[str, Any] = {}

            def __enter__(self) -> Connection:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

            def search(self, base: str, *args: Any, **kwargs: Any) -> bool:
                people, cookie = pages[kwargs.get("paged_cookie")]
                self.entries = [
                    SimpleNamespace(
                        uid=SimpleNamespace(value=u),
                        krbLastPwdChange=SimpleNamespace(value=last if u == "ben" else "1"),
                    )
                    for u in people
                ]
                control = {"value": {"cookie": cookie}}
                self.result = {"controls": {"1.2.840.113556.1.4.319": control}}
                return True

        return Connection

    # a change on the second page is seen
    assert watch.snapshot(config, connect=connection("1")) != watch.snapshot(
        config, connect=connection("2")
    )
