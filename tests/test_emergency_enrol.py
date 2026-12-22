"""`emergency-enrol`: the window in which the emergency account sets up its second factor."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from conftest import Runner
from fake_authentik import Fake
from identity_glue import protection


def akadmin(fake: Fake) -> dict[str, object]:
    return next(u for u in fake.users.values() if u["username"] == "akadmin")


def test_it_opens_a_short_window_and_keeps_other_attributes(run: Runner, fake: Fake) -> None:
    akadmin(fake)["attributes"] = {"kept": "yes"}
    outcome = run("emergency-enrol")
    assert outcome.code == 0, outcome.out
    assert set(outcome.data) == {"username", "until"}
    until = datetime.fromisoformat(outcome.data["until"])
    assert timedelta(minutes=10) < until - datetime.now(UTC) <= timedelta(minutes=15)
    attributes = akadmin(fake)["attributes"]
    assert attributes == {"kept": "yes", protection.ENROL_UNTIL: outcome.data["until"]}


def test_the_preview_changes_nothing(run: Runner, fake: Fake) -> None:
    assert set(run("emergency-enrol", preview=True).out) == {"format", "effect"}
    assert fake.writes() == []


def test_it_says_when_there_is_a_factor_already(run: Runner, fake: Fake) -> None:
    fake.add_device(akadmin(fake)["pk"], "totp")  # type: ignore[arg-type]
    assert "already" in run("emergency-enrol", preview=True).out["effect"]
