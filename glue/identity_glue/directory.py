"""The Directory as a source of people and groups (Task 3)."""

from __future__ import annotations

from identity_glue.api import Api
from identity_glue.config import Config


def ensure_source(api: Api, config: Config, *, first: bool) -> str:
    return "no Directory is connected"
