"""The API client: pages, deletions and the readiness wait."""

from __future__ import annotations

import pytest

from fake_authentik import Fake
from identity_glue.api import Api, ApiError


def client(fake: Fake) -> Api:
    return Api("http://server:9000", "test-token", transport=fake.transport(), sleep=lambda s: None)


def test_lists_are_read_page_by_page(fake: Fake) -> None:
    for n in range(250):
        fake.add_user(f"person{n}")
    names = [u["username"] for u in client(fake).all("/core/users/")]
    assert len(names) == 251
    assert len(set(names)) == 251
    pages = [c.query["page"] for c in fake.calls]
    assert pages == [["1"], ["2"], ["3"]]


def test_count_and_first(fake: Fake) -> None:
    fake.add_user("someone")
    api = client(fake)
    assert api.count("/core/users/") == 2
    first = api.first("/core/users/", username="someone")
    assert first is not None
    assert first["username"] == "someone"
    assert api.first("/core/users/", username="nobody") is None


def test_deleting_what_is_gone_is_false(fake: Fake) -> None:
    assert client(fake).delete("/core/users/9999/") is False


def test_other_errors_are_raised(fake: Fake) -> None:
    with pytest.raises(ApiError) as caught:
        client(fake).post("/core/users/", {"username": "x"})
    assert caught.value.status == 400
    assert "name" in str(caught.value)


def test_proxy_variables_are_not_used(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:3128")
    monkeypatch.setenv("http_proxy", "http://192.0.2.1:3128")
    api = Api("http://server:9000", "test-token", sleep=lambda s: None)
    assert api._http._trust_env is False
    api.close()
