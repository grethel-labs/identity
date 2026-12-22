"""A small client of authentik's REST API, version 3.

Requests go to the server service of the application (`IDENTITY_GLUE_URL`, plain HTTP
inside the application's network) with the bootstrap token as a Bearer key. Proxy
variables of the environment are not used: the server is never behind a proxy.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx

from identity_glue.errors import GlueError

API = "/api/v3"
READY = "/-/health/ready/"
PAGE_SIZE = 100


class ApiError(GlueError):
    """authentik answered with an error."""

    def __init__(self, method: str, path: str, status: int, detail: str) -> None:
        super().__init__(f"authentik refused {method} {path} ({status}): {detail}")
        self.status = status


def _detail(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.reason_phrase or "no reason given"
    if isinstance(body, dict) and isinstance(body.get("detail"), str):
        text = str(body["detail"])
    else:
        text = json.dumps(body, sort_keys=True)
    return text if len(text) <= 300 else text[:297] + "..."


class Api:
    def __init__(
        self,
        url: str,
        token: str,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url = url.rstrip("/")
        self._sleep = sleep
        self._clock = clock
        self._http = httpx.Client(
            base_url=self.url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            timeout=timeout,
            transport=transport,
            trust_env=False,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._http.close()

    def clock(self) -> float:
        return self._clock()

    def sleep(self, seconds: float) -> None:
        self._sleep(seconds)

    def wait_ready(self, seconds: float) -> None:
        """Wait until authentik answers that it is ready (its database is reachable)."""
        deadline = self._clock() + seconds
        while True:
            try:
                if self._http.get(READY).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if self._clock() >= deadline:
                raise GlueError(
                    f"authentik at {self.url} is not ready after {int(seconds)} seconds"
                )
            self._sleep(2.0)

    def _call(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        try:
            response = self._http.request(method, API + path, params=params, json=body)
        except httpx.HTTPError as exc:
            raise GlueError(
                f"authentik at {self.url} cannot be reached ({type(exc).__name__})"
            ) from exc
        if response.status_code >= 400:
            raise ApiError(method, path, response.status_code, _detail(response))
        return response

    def get(self, path: str, **params: Any) -> Any:
        return self._call("GET", path, params=params or None).json()

    def items(self, path: str, **params: Any) -> Iterator[dict[str, Any]]:
        """Every object of a list, page by page."""
        page = 1
        while True:
            answer = self.get(path, **params, page=page, page_size=PAGE_SIZE)
            yield from answer["results"]
            following = answer.get("pagination", {}).get("next") or 0
            if not following or following <= page:
                return
            page = int(following)

    def all(self, path: str, **params: Any) -> list[dict[str, Any]]:
        return list(self.items(path, **params))

    def first(self, path: str, **params: Any) -> dict[str, Any] | None:
        answer = self.get(path, **params, page_size=1)
        results: list[dict[str, Any]] = answer["results"]
        return results[0] if results else None

    def count(self, path: str, **params: Any) -> int:
        answer = self.get(path, **params, page_size=1)
        return int(answer["pagination"]["count"])

    def post(self, path: str, body: dict[str, Any]) -> Any:
        response = self._call("POST", path, body=body)
        return response.json() if response.content else None

    def patch(self, path: str, body: dict[str, Any]) -> Any:
        return self._call("PATCH", path, body=body).json()

    def delete(self, path: str) -> bool:
        """Delete; False when it was not there."""
        try:
            self._call("DELETE", path)
        except ApiError as exc:
            if exc.status == 404:
                return False
            raise
        return True
