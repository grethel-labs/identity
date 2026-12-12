"""What every action shares: its request, its result and its context."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from identity_glue.api import Api
from identity_glue.config import Config
from identity_glue.errors import GlueError


class UsageError(GlueError):
    """The action was called wrongly (exit code 2)."""


@dataclass(frozen=True)
class Request:
    args: list[str]
    input: dict[str, Any]
    preview: bool


@dataclass(frozen=True)
class Effect:
    """What a changing action would do: the preview of its job, in one sentence."""

    text: str


@dataclass(frozen=True)
class Data:
    value: Any


Result = Effect | Data


@dataclass
class Context:
    config: Config
    api: Api


@dataclass(frozen=True)
class Action:
    run: Callable[[Context, Request], Result]
    # Reads a JSON object on stdin (an action with an input schema in the adapter).
    takes_input: bool = False
    # Speaks to authentik's API (and waits for it to be ready first).
    uses_api: bool = True
    arguments: tuple[int, int] = (0, 0)  # least and most
