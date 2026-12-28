"""Write the part of authentik's API description that the glue uses.

    python scripts/authentik_api_subset.py schema.yml > tests/authentik_api.json

`schema.yml` is authentik's OpenAPI description of the release the adapter runs
(https://raw.githubusercontent.com/goauthentik/authentik/version/<version>/schema.yml).
The fake authentik of the tests (tests/fake_authentik.py) refuses every request that
this subset does not allow: an unknown path, method or query parameter, a field the
request body does not have, or a missing required field. CI writes the subset again
from the release's description and compares, so the glue cannot speak a guessed API.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml

# (path, method) of every call the glue makes.
USED = [
    ("/admin/version/", "get"),
    ("/core/users/", "get"),
    ("/propertymappings/provider/scope/", "post"),
    ("/core/users/", "post"),
    ("/core/users/{id}/", "delete"),
    ("/core/users/{id}/", "patch"),
    ("/core/users/{id}/set_password/", "post"),
    ("/core/groups/", "get"),
    ("/core/groups/", "post"),
    ("/core/groups/{group_uuid}/", "delete"),
    ("/core/applications/", "get"),
    ("/core/applications/", "post"),
    ("/core/applications/{slug}/", "patch"),
    ("/core/applications/{slug}/", "delete"),
    ("/providers/proxy/", "get"),
    ("/providers/proxy/", "post"),
    ("/providers/proxy/{id}/", "patch"),
    ("/providers/proxy/{id}/", "delete"),
    ("/providers/oauth2/", "get"),
    ("/providers/oauth2/", "post"),
    ("/providers/oauth2/{id}/", "delete"),
    ("/outposts/instances/", "get"),
    ("/outposts/instances/{uuid}/", "patch"),
    ("/policies/bindings/", "get"),
    ("/policies/bindings/", "post"),
    ("/policies/bindings/{policy_binding_uuid}/", "delete"),
    ("/flows/instances/", "get"),
    ("/flows/instances/", "post"),
    ("/flows/instances/{slug}/", "patch"),
    ("/stages/prompt/stages/", "get"),
    ("/stages/prompt/stages/", "post"),
    ("/stages/prompt/stages/{stage_uuid}/", "patch"),
    ("/stages/prompt/prompts/", "get"),
    ("/stages/prompt/prompts/", "post"),
    ("/stages/prompt/prompts/{prompt_uuid}/", "patch"),
    ("/flows/bindings/", "get"),
    ("/flows/bindings/", "post"),
    ("/flows/bindings/{fsb_uuid}/", "patch"),
    ("/core/brands/", "get"),
    ("/stages/authenticator/validate/{stage_uuid}/", "get"),
    ("/stages/authenticator/validate/{stage_uuid}/", "patch"),
    ("/stages/authenticator/webauthn/", "get"),
    ("/stages/authenticator/totp/", "get"),
    ("/stages/password/{stage_uuid}/", "get"),
    ("/stages/password/{stage_uuid}/", "patch"),
    ("/stages/deny/", "get"),
    ("/stages/deny/", "post"),
    ("/stages/deny/{stage_uuid}/", "patch"),
    ("/policies/reputation/", "get"),
    ("/policies/reputation/{policy_uuid}/", "delete"),
    ("/policies/expression/", "get"),
    ("/policies/expression/", "post"),
    ("/policies/expression/{policy_uuid}/", "patch"),
    ("/crypto/certificatekeypairs/", "get"),
    ("/crypto/certificatekeypairs/", "post"),
    ("/crypto/certificatekeypairs/{kp_uuid}/", "patch"),
    ("/propertymappings/source/ldap/", "get"),
    ("/propertymappings/provider/scope/", "get"),
    ("/sources/ldap/", "get"),
    ("/sources/ldap/", "post"),
    ("/sources/ldap/{slug}/", "patch"),
    ("/sources/ldap/{slug}/sync/status/", "get"),
    ("/sources/user_connections/ldap/", "get"),
    ("/sources/group_connections/ldap/", "get"),
    ("/authenticators/admin/all/", "get"),
    ("/authenticators/admin/totp/{id}/", "delete"),
    ("/authenticators/admin/webauthn/{id}/", "delete"),
    ("/authenticators/admin/static/{id}/", "delete"),
    ("/authenticators/admin/duo/{id}/", "delete"),
    ("/authenticators/admin/sms/{id}/", "delete"),
    ("/authenticators/admin/email/{id}/", "delete"),
]


def resolve(doc: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        kind, name = node["$ref"].split("/")[-2:]
        node = doc["components"][kind][name]
    return node


def body(doc: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any] | None:
    content = operation.get("requestBody", {}).get("content", {})
    if "application/json" not in content:
        return None
    schema = resolve(doc, content["application/json"]["schema"])
    properties = {
        name: sorted(k for k in ("readOnly", "writeOnly") if resolve(doc, prop).get(k))
        for name, prop in schema.get("properties", {}).items()
    }
    return {"properties": properties, "required": sorted(schema.get("required", []))}


def subset(doc: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"version": doc["info"]["version"], "paths": {}}
    for path, method in USED:
        operation = doc["paths"][path][method]
        params = sorted(
            resolve(doc, p)["name"]
            for p in operation.get("parameters", [])
            if resolve(doc, p)["in"] == "query"
        )
        out["paths"].setdefault(path, {})[method] = {
            "query": params,
            "body": body(doc, operation),
        }
    return out


def main() -> int:
    doc = yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps(subset(doc), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
