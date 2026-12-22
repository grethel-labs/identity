"""The OpsTend adapter (integration/opstend/adapter.yaml) against the contracts it fills.

OpsTend's own model is checked in CI by scripts/opstend_check.py with OpsTend installed
from its main branch. These tests hold the adapter to the parts of the contracts that are
specific to the identity slot: the forward-auth block and the guard actions (C2), the use
of the Directory (C3) and the action fields of panel v1 (C4).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = ROOT / "integration/opstend/adapter.yaml"
DIGEST = re.compile(r"^[a-z0-9./-]+(:[\w.-]+)?@sha256:[0-9a-f]{64}$")

# Contract C2: the forward-auth block, exactly.
FORWARD_AUTH = {
    "service": "server",
    "port": 9000,
    "path": "/outpost.goauthentik.io/auth/caddy",
    "prefix": "/outpost.goauthentik.io/",
    "copy_headers": [
        "X-Authentik-Username",
        "X-Authentik-Groups",
        "X-Authentik-Email",
        "X-Authentik-Name",
        "X-Authentik-Uid",
    ],
}
# Actions whose ids OpsTend relies on (C2 and the key actions of a used service).
FIXED_ACTIONS = (
    "guard-add",
    "guard-remove",
    "guard-list",
    "client-key-add",
    "client-key-revoke",
    "source-status",
    "groups-list",
)


@pytest.fixture(scope="module")
def adapter() -> dict[str, Any]:
    data = yaml.safe_load(ADAPTER.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def services(adapter: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in adapter["services"]}


def actions(adapter: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {a["id"]: a for a in adapter["actions"]}


def test_it_fills_the_identity_slot_and_may_use_the_directory(adapter: dict[str, Any]) -> None:
    assert adapter["id"] == "identity"
    assert adapter["provides"] == ["identity"]
    assert adapter["uses"] == [{"slot": "directory", "required": False, "service": "glue"}]


def test_services_and_pinned_images(adapter: dict[str, Any]) -> None:
    found = services(adapter)
    assert set(found) == {"server", "worker", "db", "glue"}
    for name in ("server", "worker", "db"):
        assert DIGEST.match(found[name]["image"]), f"{name} is not pinned by digest"
    assert found["server"]["image"] == found["worker"]["image"]
    assert found["server"]["image"].startswith("ghcr.io/goauthentik/server:")
    assert found["server"]["command"] == ["server"]
    assert found["worker"]["command"] == ["worker"]


def test_glue_is_built_from_this_repository_or_pinned(adapter: dict[str, Any]) -> None:
    glue = services(adapter)["glue"]
    if "image" in glue:
        assert DIGEST.match(glue["image"])
        assert glue["image"].startswith("ghcr.io/grethel-labs/identity-glue:")
        return
    build = adapter["build"]
    assert build["repository"] == "https://github.com/grethel-labs/identity"
    assert re.fullmatch(r"[0-9a-f]{40}", build["commit"])
    assert (ROOT / glue["build_context"] / glue["dockerfile"]).is_file()


def test_health_and_ports(adapter: dict[str, Any]) -> None:
    found = services(adapter)
    assert found["server"]["health"] == {"kind": "http", "path": "/-/health/live/", "port": 9000}
    assert {"container": 9000, "exposure": "lan"} in found["server"]["ports"]
    for name in ("worker", "db", "glue"):
        assert all(
            p.get("exposure", "internal") == "internal" for p in found[name].get("ports", [])
        )


def test_data_volumes(adapter: dict[str, Any]) -> None:
    found = services(adapter)
    (db,) = found["db"]["volumes"]
    assert db == {"name": "db", "path": "/var/lib/postgresql/data", "backup": True}
    assert {"name": "data", "path": "/data", "backup": True} in found["server"]["volumes"]
    # One volume per container: each runs in a user namespace of its own.
    names = [v["name"] for s in adapter["services"] for v in s.get("volumes", [])]
    assert len(names) == len(set(names))


def test_generated_secrets_reach_the_right_services(adapter: dict[str, Any]) -> None:
    settings = {s["name"]: s for s in adapter["settings"]}
    for name in ("secret_key", "db_password", "bootstrap_password", "bootstrap_token"):
        assert settings[name]["type"] == "secret"
        assert settings[name]["generate"] is True

    def targets(name: str) -> set[tuple[str, str]]:
        s = settings[name]
        out = {(s["service"], s["env"])}
        out |= {(t["service"], t["env"]) for t in s.get("also", [])}
        return out

    assert targets("secret_key") == {
        ("server", "AUTHENTIK_SECRET_KEY"),
        ("worker", "AUTHENTIK_SECRET_KEY"),
    }
    assert targets("db_password") == {
        ("server", "AUTHENTIK_POSTGRESQL__PASSWORD"),
        ("worker", "AUTHENTIK_POSTGRESQL__PASSWORD"),
        ("db", "POSTGRES_PASSWORD"),
    }
    assert ("worker", "AUTHENTIK_BOOTSTRAP_TOKEN") in targets("bootstrap_token")
    assert ("glue", "AUTHENTIK_TOKEN") in targets("bootstrap_token")
    assert ("worker", "AUTHENTIK_BOOTSTRAP_PASSWORD") in targets("bootstrap_password")
    assert ("glue", "IDENTITY_GLUE_ADMIN_PASSWORD") in targets("bootstrap_password")
    # The database password never reaches the glue, nor the secret key.
    assert all(service != "glue" for service, _ in targets("db_password") | targets("secret_key"))
    assert settings["base_url"]["required"] is True
    assert ("glue", "IDENTITY_GLUE_BASE_URL") in targets("base_url")
    assert settings["email"].get("required", False) is False


def test_setting_targets_name_existing_services(adapter: dict[str, Any]) -> None:
    names = set(services(adapter))
    for s in adapter["settings"]:
        assert s["service"] in names, s["name"]
        assert all(t["service"] in names for t in s.get("also", [])), s["name"]


def test_forward_auth_is_contract_c2(adapter: dict[str, Any]) -> None:
    assert adapter["forward_auth"] == FORWARD_AUTH


def test_fixed_action_ids(adapter: dict[str, Any]) -> None:
    found = actions(adapter)
    for wanted in FIXED_ACTIONS:
        assert wanted in found, wanted


def test_actions_run_the_glue(adapter: dict[str, Any]) -> None:
    for action in adapter["actions"]:
        assert action["service"] == "glue", action["id"]
        command = action["command"]
        assert command[0] == "identity-glue"
        assert command[1] == action["id"]
        # The key actions end with "--": OpsTend appends the client's name alone.
        if action["id"].startswith("client-key-"):
            assert command[2:] == ["--"]
        else:
            assert command[2:] == []


def test_guard_and_list_actions_are_shaped_as_c2_and_c4(adapter: dict[str, Any]) -> None:
    found = actions(adapter)
    for read in ("guard-list", "source-status", "groups-list"):
        assert found[read].get("read") is True, read
    for changing in ("guard-add", "guard-remove", "client-key-add", "client-key-revoke"):
        assert not found[changing].get("read", False), changing
    for by_arguments in ("guard-add", "guard-remove", "client-key-revoke"):
        assert "input" not in found[by_arguments], by_arguments  # arguments, not stdin
    # The panel gives client-key-add its input on stdin; OpsTend's `uses` still appends
    # the name. Both answers keep the secret out of the job.
    assert found["client-key-add"]["input"]["required"] == ["name"]
    assert found["client-key-add"].get("secret") == ["secret", "client_secret"]
    for panel in ("client-key-add", "client-key-remove"):
        assert found[panel]["role"] == "admin", panel
        assert found[panel]["preview"] is True, panel


ACTION_FIELDS = {"id", "label", "help", "service", "command", "read", "input", "role", "preview"}


def test_action_fields_are_panel_v1(adapter: dict[str, Any]) -> None:
    for action in adapter["actions"]:
        assert set(action) <= ACTION_FIELDS | {"secret"}, action["id"]
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", action["id"])
        assert len(action["label"]) <= 80
        assert len(action.get("help", "")) <= 300
        assert isinstance(action.get("read", False), bool)
        assert isinstance(action.get("preview", False), bool)
        assert action.get("role", "operator") in ("operator", "admin")
        assert all(isinstance(k, str) for k in action.get("secret", []))
        if action.get("read"):
            assert "role" not in action, action["id"]
            assert not action.get("preview"), action["id"]
            assert not action.get("secret"), action["id"]
        if "input" in action:
            schema = action["input"]
            jsonschema.Draft202012Validator.check_schema(schema)
            assert schema["type"] == "object"
            assert schema.get("additionalProperties") is False, action["id"]


def test_every_action_is_a_command_of_the_glue(adapter: dict[str, Any]) -> None:
    from identity_glue.actions import ACTIONS

    assert set(actions(adapter)) == set(ACTIONS)
    for action in adapter["actions"]:
        assert ACTIONS[action["id"]].takes_input == ("input" in action), action["id"]


def test_panel_actions_are_there(adapter: dict[str, Any]) -> None:
    found = actions(adapter)
    for read in ("status", "people"):
        assert found[read]["read"] is True
    assert found["guest-add"]["secret"] == ["password"]
    assert found["admin-password"]["secret"] == ["password"]
    assert found["admin-password"]["role"] == "admin"
    assert found["mfa-reset"]["role"] == "admin"
    for changing in ("guest-add", "guest-remove", "mfa-reset"):
        assert found[changing]["preview"] is True


def test_the_adapter_has_no_yaml_anchors() -> None:
    """OpsTend's import refuses anchors and aliases, which could expand a small file."""
    tokens = yaml.scan(ADAPTER.read_text(encoding="utf-8"))
    assert not [t for t in tokens if isinstance(t, (yaml.AnchorToken, yaml.AliasToken))]


def test_reputation_keeps_authentiks_own_memory(adapter: dict[str, Any]) -> None:
    """The pause counts authentik's events (identity_glue.protection), not reputation
    scores: their memory stays as authentik ships it."""
    services = {s["name"]: s for s in adapter["services"]}
    for name in ("server", "worker"):
        env = {e["name"]: e.get("value") for e in services[name]["env"] if "name" in e}
        assert "AUTHENTIK_REPUTATION__EXPIRY" not in env, name
