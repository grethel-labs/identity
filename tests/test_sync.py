"""`source-sync`: read the Directory now and wait until authentik has it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import BIND_PASSWORD, Runner
from fake_authentik import Fake
from identity_glue.directory import SLUG

DATA = Path(__file__).parent / "data"
BASE = "dc=ipa,dc=example,dc=org"
BEFORE = {"is_running": False, "last_successful_sync": "2026-01-01T00:00:00Z"}
RUNNING = {**BEFORE, "is_running": True}
AFTER = {"is_running": False, "last_successful_sync": "2026-01-01T00:05:00Z"}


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


@pytest.fixture
def synced(fake: Fake, run: Runner, directory_env: dict[str, str]) -> Fake:
    """A source that exists, with two people and one group."""
    fake.sync_status = dict(BEFORE)
    fake.sync_after_save = [RUNNING, RUNNING, AFTER]
    assert run("source-sync", extra=directory_env).code == 0
    fake.user_connections = [{"pk": n, "user": n, "source": SLUG} for n in (1, 2)]
    fake.group_connections = [{"pk": 1, "group": "g", "source": SLUG}]
    fake.sync_status = dict(BEFORE)
    return fake


def test_it_waits_for_the_sync_and_answers_in_this_shape(
    synced: Fake, run: Runner, directory_env: dict[str, str]
) -> None:
    outcome = run("source-sync", extra=directory_env)
    assert outcome.code == 0, outcome.out
    data = outcome.data
    # The contract with OpsTend: these keys, these types.
    assert set(data) == {"people", "groups", "seconds"}
    assert {k: type(v) for k, v in data.items()} == {"people": int, "groups": int, "seconds": int}
    assert (data["people"], data["groups"]) == (2, 1)
    assert synced.sync_status == AFTER
    assert BIND_PASSWORD not in json.dumps(outcome.out)


def test_a_sync_that_never_ends_is_an_error(
    synced: Fake, run: Runner, directory_env: dict[str, str]
) -> None:
    synced.sync_after_save = [RUNNING]
    outcome = run("source-sync", extra=directory_env)
    assert outcome.code == 1
    assert "not finished" in outcome.out["error"]


def test_a_running_sync_is_waited_for_before_the_new_one(
    synced: Fake, run: Runner, directory_env: dict[str, str]
) -> None:
    synced.sync_status = dict(RUNNING)
    before = len(synced.writes())
    outcome = run("source-sync", extra=directory_env)
    # The one running began before the change asked for: it is never ended here.
    assert outcome.code == 1, outcome.out
    assert synced.writes()[before:] == []


def test_a_failed_sync_says_so(synced: Fake, run: Runner, directory_env: dict[str, str]) -> None:
    synced.sync_after_save = [{**BEFORE, "last_sync_status": "error"}]
    synced.sources[SLUG]["connectivity"] = {"__all__": {"status": "invalidCredentials"}}
    outcome = run("source-sync", extra=directory_env)
    assert outcome.code == 1
    assert "refused the bind account" in outcome.out["error"]


def test_without_a_directory_it_refuses(run: Runner, fake: Fake) -> None:
    outcome = run("source-sync")
    assert outcome.code == 1
    assert "No Directory" in outcome.out["error"]
    assert fake.writes() == []


def test_the_preview_changes_nothing(
    run: Runner, fake: Fake, directory_env: dict[str, str]
) -> None:
    outcome = run("source-sync", preview=True, extra=directory_env)
    assert set(outcome.out) == {"format", "effect"}
    assert fake.writes() == []
