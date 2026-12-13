"""Fixtures: the fake authentik and a way to run the glue's actions against it."""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from fake_authentik import Fake
from identity_glue.api import Api
from identity_glue.cli import execute
from identity_glue.config import Config

TOKEN = "test-token"
ADMIN_PASSWORD = "emergency-password-0123456789"
BIND_PASSWORD = "directory-bind-password-9876543210"


@dataclass
class Outcome:
    out: dict[str, Any]
    code: int

    @property
    def data(self) -> Any:
        assert "data" in self.out, self.out
        return self.out["data"]


Runner = Callable[..., Outcome]


@pytest.fixture
def fake() -> Fake:
    return Fake()


@pytest.fixture
def env() -> dict[str, str]:
    return {
        "AUTHENTIK_TOKEN": TOKEN,
        "IDENTITY_GLUE_URL": "http://server:9000",
        "IDENTITY_GLUE_BASE_URL": "https://auth.example.org",
        "IDENTITY_GLUE_ADMIN_PASSWORD": ADMIN_PASSWORD,
    }


def api_for(fake: Fake) -> Callable[[Config], Api]:
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    def make(config: Config) -> Api:
        return Api(
            config.url, config.token, transport=fake.transport(), sleep=sleep, clock=lambda: now[0]
        )

    return make


@pytest.fixture
def run(fake: Fake, env: dict[str, str]) -> Runner:
    def go(
        action: str,
        *args: str,
        stdin: dict[str, Any] | str | None = None,
        preview: bool = False,
        extra: dict[str, str] | None = None,
    ) -> Outcome:
        text = stdin if isinstance(stdin, str) else json.dumps(stdin) if stdin is not None else ""
        environment = {**env, **(extra or {})}
        if preview:
            environment["OPSTEND_PREVIEW"] = "1"
        out, code = execute(
            action, list(args), env=environment, stdin=io.StringIO(text), api=api_for(fake)
        )
        json.dumps(out)  # it is JSON
        return Outcome(out, code)

    return go
