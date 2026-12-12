"""The panel of the adapter (OpsTend's panel v1, contract C4).

The panel is held to the contract's schema, every reference in it to an action of the
adapter, and every key it shows to the data its source action really prints (run against
the fake authentik).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

from conftest import Runner
from fake_authentik import Fake
from identity_glue.directory import PEOPLE_PATH, SLUG

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = yaml.safe_load((ROOT / "integration/opstend/adapter.yaml").read_text(encoding="utf-8"))
SCHEMA = json.loads((Path(__file__).parent / "contracts/panel-v1.schema.json").read_text())
ACTIONS = {a["id"]: a for a in ADAPTER["actions"]}
PANEL = ADAPTER["panel"]
LANGUAGES = ("de", "fr", "es", "it")


def sections() -> list[dict[str, Any]]:
    return [s for page in PANEL["pages"] for s in page["sections"]]


def texts() -> set[str]:
    out = set()
    for page in PANEL["pages"]:
        out.add(page["title"])
        for section in page["sections"]:
            out.update(t for t in (section.get("title"), section.get("label")) if t)
            for key in ("items", "columns", "row_actions", "actions"):
                out.update(x["label"] for x in section.get(key, []))
    return out


def test_the_panel_is_panel_v1() -> None:
    jsonschema.validate(PANEL, SCHEMA)


def test_page_ids_are_unique() -> None:
    ids = [p["id"] for p in PANEL["pages"]]
    assert len(ids) == len(set(ids))


def test_sources_are_read_actions() -> None:
    for section in sections():
        if "source" in section:
            assert ACTIONS[section["source"]].get("read") is True, section["source"]


def test_buttons_name_changing_actions_and_their_inputs() -> None:
    for section in sections():
        columns = {c["key"] for c in section.get("columns", [])}
        for ref in [*section.get("row_actions", []), *section.get("actions", [])]:
            action = ACTIONS[ref["action"]]
            assert not action.get("read"), ref["action"]
            fields = set(action.get("input", {}).get("properties", {}))
            assert set(ref.get("args", {})) <= fields, ref
            assert set(ref.get("args", {}).values()) <= columns, ref
        if section["type"] == "form":
            assert not ACTIONS[section["submit"]].get("read")


def test_links_name_a_port_of_a_service() -> None:
    services = {s["name"]: s for s in ADAPTER["services"]}
    for section in sections():
        if section["type"] == "link":
            ports = {p["container"] for p in services[section["service"]].get("ports", [])}
            assert section["port"] in ports


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_text_is_translated(language: str) -> None:
    translated = PANEL["texts"][language]
    missing = sorted(texts() - set(translated))
    assert missing == []
    assert all(v.strip() for v in translated.values())
    assert set(translated) <= texts(), sorted(set(translated) - texts())


@pytest.fixture
def seeded(fake: Fake) -> Fake:
    alice = fake.add_user(
        "alice", "Alice Example", path=PEOPLE_PATH, last_login="2026-12-12T09:00:00Z"
    )
    admins = fake.add_group("admins", [alice["pk"]])
    fake.add_user("guest1", "A Guest")
    fake.group_connections.append({"pk": 1, "group": admins["pk"], "source": SLUG})
    return fake


@pytest.mark.parametrize(
    "section", [s for s in sections() if "source" in s], ids=lambda s: str(s["source"])
)
def test_shown_keys_are_in_the_data(run: Runner, seeded: Fake, section: dict[str, Any]) -> None:
    run("guard-add", "--", "app.example.org", "admins")
    data = run(section["source"]).data
    if section["type"] == "facts":
        assert isinstance(data, dict)
        rows = [data]
        keys = [i["key"] for i in section["items"]]
    else:
        assert isinstance(data, list)
        assert data, "the fake gives every table a row"
        rows = data
        keys = [c["key"] for c in section["columns"]] + [section["key"]]
    for row in rows:
        assert set(keys) <= set(row), (section["source"], sorted(set(keys) - set(row)))
