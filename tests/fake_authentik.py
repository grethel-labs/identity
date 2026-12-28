"""A stand-in for authentik's API, in memory, for the glue's tests.

It answers the calls the glue makes the way authentik 2026.11 does, and refuses (400)
every request that authentik's API description does not allow (tests/authentik_api.json,
written from the release's schema.yml by scripts/authentik_api_subset.py): an unknown
path, method or query parameter, a body field the request schema does not have, a
read-only field, or a missing required field. It also keeps the rules of authentik that
the glue relies on: unique provider names and application slugs, a provider is assigned
to the application that names it, deleting an application deletes its policy bindings,
deleting a provider takes it off the outposts.
"""

from __future__ import annotations

import itertools
import json
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx

SPEC = json.loads((Path(__file__).parent / "authentik_api.json").read_text(encoding="utf-8"))
EMBEDDED = "goauthentik.io/outposts/embedded"
SELF_SIGNED = "authentik Self-signed Certificate"
LDAP_MAPPINGS = (
    "goauthentik.io/sources/ldap/default-dn-path",
    "goauthentik.io/sources/ldap/default-name",
    "goauthentik.io/sources/ldap/default-mail",
    "goauthentik.io/sources/ldap/openldap-uid",
    "goauthentik.io/sources/ldap/openldap-cn",
)
SCOPES = ("openid", "email", "profile", "offline_access")
DEVICE_TYPES = {
    "totp": "authentik_stages_authenticator_totp.TOTPDevice",
    "webauthn": "authentik_stages_authenticator_webauthn.WebAuthnDevice",
    "static": "authentik_stages_authenticator_static.StaticDevice",
    "duo": "authentik_stages_authenticator_duo.DuoDevice",
    "sms": "authentik_stages_authenticator_sms.SMSDevice",
    "email": "authentik_stages_authenticator_email.EmailDevice",
}


# authentik's own defaults of the stages the glue changes (blueprints of 2026.11).
PASSWORD_DEFAULTS: dict[str, Any] = {
    "backends": [
        "authentik.core.auth.InbuiltBackend",
        "authentik.core.auth.TokenBackend",
        "authentik.sources.ldap.auth.LDAPBackend",
    ],
    "failed_attempts_before_cancel": 5,
    "failed_attempts_before_lockout": 0,
}
VALIDATE_DEFAULTS: dict[str, Any] = {
    "not_configured_action": "skip",
    "device_classes": ["static", "totp", "webauthn", "duo", "sms", "email"],
    "configuration_stages": [],
}
STAGE_MODELS = {
    "identification": "authentik_stages_identification.identificationstage",
    "password": "authentik_stages_password.passwordstage",
    "validate": "authentik_stages_authenticator_validate.authenticatorvalidatestage",
    "login": "authentik_stages_user_login.userloginstage",
    "webauthn": "authentik_stages_authenticator_webauthn.authenticatorwebauthnstage",
    "totp": "authentik_stages_authenticator_totp.authenticatortotpstage",
    "static": "authentik_stages_authenticator_static.authenticatorstaticstage",
    "deny": "authentik_stages_deny.denystage",
    "prompt": "authentik_stages_prompt.promptstage",
}


class Refused(Exception):  # noqa: N818 - authentik refused the request
    def __init__(self, status: int, body: Any) -> None:
        super().__init__(status)
        self.status = status
        self.body = body


def _template(path: str) -> re.Pattern[str]:
    return re.compile("^" + re.sub(r"\{[a-z_]+\}", r"([^/]+)", path) + "$")


ROUTES = [(path, _template(path)) for path in SPEC["paths"]]


@dataclass
class Call:
    method: str
    path: str
    query: dict[str, list[str]]
    body: Any


@dataclass
class Fake:
    version: str = "2026.11.0"
    ready: bool = True
    not_ready_for: int = 0  # answer 503 to this many readiness checks first
    users: dict[int, dict[str, Any]] = field(default_factory=dict)
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    applications: dict[str, dict[str, Any]] = field(default_factory=dict)
    proxy: dict[int, dict[str, Any]] = field(default_factory=dict)
    oauth2: dict[int, dict[str, Any]] = field(default_factory=dict)
    outposts: dict[str, dict[str, Any]] = field(default_factory=dict)
    bindings: dict[str, dict[str, Any]] = field(default_factory=dict)
    flows: dict[str, dict[str, Any]] = field(default_factory=dict)
    keypairs: dict[str, dict[str, Any]] = field(default_factory=dict)
    ldap_mappings: dict[str, dict[str, Any]] = field(default_factory=dict)
    scope_mappings: dict[str, dict[str, Any]] = field(default_factory=dict)
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    user_connections: list[dict[str, Any]] = field(default_factory=list)
    group_connections: list[dict[str, Any]] = field(default_factory=list)
    devices: list[dict[str, Any]] = field(default_factory=list)
    brands: dict[str, dict[str, Any]] = field(default_factory=dict)
    stages: dict[str, dict[str, Any]] = field(default_factory=dict)
    flow_bindings: dict[str, dict[str, Any]] = field(default_factory=dict)
    reputation: dict[str, dict[str, Any]] = field(default_factory=dict)
    expression: dict[str, dict[str, Any]] = field(default_factory=dict)
    prompts: dict[str, dict[str, Any]] = field(default_factory=dict)
    sync_status: dict[str, Any] = field(
        default_factory=lambda: {"is_running": False, "last_sync_status": None}
    )
    # Statuses the sync of a source goes through after it was saved, one per question; the
    # last one stays.
    sync_after_save: list[dict[str, Any]] = field(default_factory=list)
    _sync_queue: list[dict[str, Any]] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    secrets_seen: list[str] = field(default_factory=list)
    _ids: itertools.count[int] = field(default_factory=lambda: itertools.count(1))

    def __post_init__(self) -> None:
        outpost_pk = str(uuid.uuid4())
        outpost: dict[str, Any] = {
            "pk": outpost_pk,
            "name": "authentik Embedded Outpost",
            "type": "proxy",
            "providers": [],
            "config": {"authentik_host": "https://auth.example.org"},
            "managed": EMBEDDED,
        }
        self.outposts[outpost_pk] = outpost
        for slug in (
            "default-provider-authorization-implicit-consent",
            "default-provider-invalidation-flow",
            "default-authentication-flow",
        ):
            pk = str(uuid.uuid4())
            self.flows[pk] = {"pk": pk, "slug": slug, "name": slug}
        login = next(f for f in self.flows.values() if f["slug"] == "default-authentication-flow")
        brand = str(uuid.uuid4())
        self.brands[brand] = {
            "brand_uuid": brand,
            "domain": "authentik-default",
            "default": True,
            "flow_authentication": login["pk"],
        }
        for order, kind, name, extra in (
            (10, "identification", "default-authentication-identification", {}),
            (20, "password", "default-authentication-password", PASSWORD_DEFAULTS),
            (30, "validate", "default-authentication-mfa-validation", VALIDATE_DEFAULTS),
            (100, "login", "default-authentication-login", {}),
        ):
            stage = self.add_stage(kind, name, **extra)
            self.bind_stage(login["pk"], stage["pk"], order)
        self.add_stage("webauthn", "default-authenticator-webauthn-setup")
        self.add_stage("totp", "default-authenticator-totp-setup")
        self.add_stage("static", "default-authenticator-static-setup")
        kp = str(uuid.uuid4())
        self.keypairs[kp] = {
            "pk": kp,
            "name": SELF_SIGNED,
            "managed": None,
            "private_key_available": True,
            "fingerprint_sha256": "00",
        }
        for managed in LDAP_MAPPINGS:
            pk = str(uuid.uuid4())
            self.ldap_mappings[pk] = {"pk": pk, "managed": managed, "name": managed}
        for scope in SCOPES:
            pk = str(uuid.uuid4())
            managed = f"goauthentik.io/providers/oauth2/scope-{scope}"
            self.scope_mappings[pk] = {"pk": pk, "managed": managed, "scope_name": scope}
        self.add_user("akadmin", "authentik Default Admin", superuser=True)

    # Helpers for tests -------------------------------------------------------------

    def add_user(
        self,
        username: str,
        name: str = "",
        *,
        path: str = "users",
        superuser: bool = False,
        type_: str = "internal",
        last_login: str | None = None,
        groups: list[str] | None = None,
    ) -> dict[str, Any]:
        pk = next(self._ids)
        user = {
            "pk": pk,
            "username": username,
            "name": name or username,
            "is_active": True,
            "last_login": last_login,
            "is_superuser": superuser,
            "groups": list(groups or []),
            "email": "",
            "attributes": {},
            "path": path,
            "type": type_,
        }
        self.users[pk] = user
        return user

    def add_group(self, name: str, members: list[int] | None = None) -> dict[str, Any]:
        pk = str(uuid.uuid4())
        group = {"pk": pk, "name": name, "users": list(members or []), "is_superuser": False}
        self.groups[pk] = group
        return group

    def add_device(self, user: int, kind: str) -> dict[str, Any]:
        device = {
            "pk": str(next(self._ids)),
            "name": kind,
            "type": DEVICE_TYPES.get(kind, kind),
            "confirmed": True,
            "user": user,
        }
        self.devices.append(device)
        return device

    def add_stage(self, kind: str, name: str, **fields: Any) -> dict[str, Any]:
        pk = str(uuid.uuid4())
        stage = {"pk": pk, "name": name, "kind": kind, **json.loads(json.dumps(fields))}
        self.stages[pk] = stage
        return stage

    def bind_stage(self, flow: str, stage: str, order: int, **fields: Any) -> dict[str, Any]:
        pk = str(uuid.uuid4())
        binding = {
            "pk": pk,
            "policybindingmodel_ptr_id": str(uuid.uuid4()),
            "target": flow,
            "stage": stage,
            "order": order,
            "evaluate_on_plan": False,
            "re_evaluate_policies": True,
            "policy_engine_mode": "any",
            "invalid_response_action": "retry",
            **fields,
        }
        self.flow_bindings[pk] = binding
        return binding

    def stage_named(self, name: str) -> dict[str, Any]:
        return next(s for s in self.stages.values() if s["name"] == name)

    def writes(self) -> list[Call]:
        return [c for c in self.calls if c.method != "GET"]

    def embedded(self) -> dict[str, Any]:
        return next(o for o in self.outposts.values() if o["managed"] == EMBEDDED)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    # The API ----------------------------------------------------------------------

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/-/health/ready/":
            if self.not_ready_for > 0:
                self.not_ready_for -= 1
                return httpx.Response(503)
            return httpx.Response(200 if self.ready else 503)
        if request.headers.get("Authorization") != "Bearer test-token":
            return httpx.Response(
                403, json={"detail": "Authentication credentials were not provided."}
            )
        if not path.startswith("/api/v3/"):
            return httpx.Response(404)
        path = path.removeprefix("/api/v3")
        query = parse_qs(request.url.query.decode(), keep_blank_values=True)
        body = json.loads(request.content) if request.content else None
        method = request.method.lower()
        self.calls.append(Call(request.method, path, query, body))
        try:
            template, args = self._route(path, method)
            self._check(template, method, query, body)
            status, answer = self._dispatch(template, method, args, query, body)
        except Refused as exc:
            return httpx.Response(exc.status, json=exc.body)
        if answer is None:
            return httpx.Response(status)
        return httpx.Response(status, json=answer)

    def _route(self, path: str, method: str) -> tuple[str, list[str]]:
        for template, pattern in ROUTES:
            if m := pattern.match(path):
                if method not in SPEC["paths"][template]:
                    raise Refused(405, {"detail": f"Method {method} not allowed."})
                return template, list(m.groups())
        raise Refused(404, {"detail": "Not found."})

    def _check(self, template: str, method: str, query: dict[str, Any], body: Any) -> None:
        spec = SPEC["paths"][template][method]
        unknown = sorted(set(query) - set(spec["query"]))
        if unknown:
            raise Refused(400, {"fake": f"unknown query parameters {unknown}"})
        schema = spec["body"]
        if schema is None:
            if body is not None:
                raise Refused(400, {"fake": "this call takes no body"})
            return
        if not isinstance(body, dict):
            raise Refused(400, {"fake": "the body is not an object"})
        props = schema["properties"]
        bad = sorted(k for k in body if k not in props or "readOnly" in props[k])
        if bad:
            raise Refused(400, {"fake": f"fields the request does not have: {bad}"})
        if method in ("post", "put"):
            missing = sorted(set(schema["required"]) - set(body))
            if missing:
                raise Refused(400, {k: ["This field is required."] for k in missing})
        for key, value in body.items():
            if "writeOnly" in props[key] and isinstance(value, str):
                self.secrets_seen.append(value)

    @staticmethod
    def _one(query: dict[str, list[str]], name: str) -> str | None:
        values = query.get(name)
        return values[0] if values else None

    @staticmethod
    def _page(items: list[dict[str, Any]], query: dict[str, list[str]]) -> dict[str, Any]:
        size = int(Fake._one(query, "page_size") or 20)
        page = int(Fake._one(query, "page") or 1)
        start = (page - 1) * size
        chunk = items[start : start + size]
        following = page + 1 if start + size < len(items) else 0
        return {
            "pagination": {
                "next": following,
                "previous": page - 1,
                "count": len(items),
                "current": page,
                "total_pages": max(1, -(-len(items) // size)),
                "start_index": start + 1 if chunk else 0,
                "end_index": start + len(chunk),
            },
            "results": [dict(i) for i in chunk],
            "autocomplete": {},
        }

    def _filter(
        self, items: list[dict[str, Any]], query: dict[str, list[str]], fields: dict[str, str]
    ) -> list[dict[str, Any]]:
        out = items
        for param, key in fields.items():
            if param not in query:
                continue
            values = query[param]
            if param.endswith("__iexact"):
                out = [i for i in out if str(i.get(key) or "").lower() == values[0].lower()]
            elif param.endswith("_startswith"):
                out = [i for i in out if str(i.get(key) or "").startswith(values[0])]
            elif len(values) > 1 or param in ("managed", "type"):
                out = [i for i in out if str(i.get(key)) in values]
            else:
                out = [i for i in out if str(i.get(key)) == values[0]]
        return out

    def _dispatch(
        self,
        template: str,
        method: str,
        args: list[str],
        query: dict[str, list[str]],
        body: Any,
    ) -> tuple[int, Any]:
        handler = getattr(self, "_" + method + re.sub(r"[^a-z0-9]+", "_", template).rstrip("_"))
        result: tuple[int, Any] = handler(args, query, body)
        return result

    # /admin
    def _get_admin_version(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return 200, {"version_current": self.version, "outdated": False}

    # /core/users
    def _get_core_users(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        users = sorted(self.users.values(), key=lambda u: u["pk"])
        users = self._filter(
            users,
            q,
            {"username": "username", "path_startswith": "path", "type": "type", "path": "path"},
        )
        enriched = []
        for u in users:
            groups = [g for g in self.groups.values() if u["pk"] in g["users"]]
            enriched.append(
                {
                    **u,
                    "groups": [g["pk"] for g in groups],
                    "groups_obj": [{"pk": g["pk"], "name": g["name"]} for g in groups],
                }
            )
        return 200, self._page(enriched, q)

    def _post_core_users(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if any(u["username"] == b["username"] for u in self.users.values()):
            raise Refused(400, {"username": ["This field must be unique."]})
        user = self.add_user(b["username"], b["name"], path=b.get("path", "users"))
        user.update({k: v for k, v in b.items() if k not in ("groups",)})
        return 201, dict(user)

    def _delete_core_users_id(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        if self.users.pop(int(a[0]), None) is None:
            raise Refused(404, {"detail": "No User matches the given query."})
        return 204, None

    def _post_core_users_id_set_password(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        user = self.users.get(int(a[0]))
        if user is None:
            raise Refused(404, {"detail": "Not found."})
        user["password"] = b["password"]
        return 204, None

    # /core/groups
    def _get_core_groups(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        groups = sorted(self.groups.values(), key=lambda g: g["name"])
        groups = self._filter(groups, q, {"name": "name"})
        return 200, self._page(groups, q)

    def _post_core_groups(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if any(g["name"] == b["name"] for g in self.groups.values()):
            raise Refused(400, {"name": ["group with this name already exists."]})
        return 201, dict(self.add_group(b["name"]))

    def _delete_core_groups_group_uuid(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        if self.groups.pop(a[0], None) is None:
            raise Refused(404, {"detail": "Not found."})
        return 204, None

    # /core/applications
    def _get_core_applications(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        apps = sorted(self.applications.values(), key=lambda x: x["slug"])
        return 200, self._page(self._filter(apps, q, {"slug": "slug"}), q)

    def _post_core_applications(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if b["slug"] in self.applications:
            raise Refused(400, {"slug": ["Application with this slug already exists."]})
        if not re.fullmatch(r"[-a-zA-Z0-9_]+", b["slug"]):
            raise Refused(400, {"slug": ["Enter a valid slug."]})
        provider = b.get("provider")
        if provider is not None and any(
            x.get("provider") == provider for x in self.applications.values()
        ):
            raise Refused(400, {"provider": ["This provider is assigned already."]})
        app = {"pk": str(uuid.uuid4()), "pbm_uuid": str(uuid.uuid4()), **b}
        app.setdefault("policy_engine_mode", "any")
        self.applications[b["slug"]] = app
        return 201, dict(app)

    def _patch_core_applications_slug(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        app = self.applications.get(a[0])
        if app is None:
            raise Refused(404, {"detail": "Not found."})
        app.update(b)
        return 200, dict(app)

    def _delete_core_applications_slug(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        app = self.applications.pop(a[0], None)
        if app is None:
            raise Refused(404, {"detail": "Not found."})
        for pk in [k for k, v in self.bindings.items() if v["target"] == app["pbm_uuid"]]:
            del self.bindings[pk]
        return 204, None

    # /providers
    def _provider_view(self, provider: dict[str, Any]) -> dict[str, Any]:
        app = next(
            (x for x in self.applications.values() if x.get("provider") == provider["pk"]), None
        )
        return {
            **provider,
            "assigned_application_slug": app["slug"] if app else None,
            "assigned_application_name": app["name"] if app else None,
        }

    def _create_provider(self, store: dict[int, dict[str, Any]], b: dict[str, Any]) -> Any:
        if any(p["name"] == b["name"] for p in [*self.proxy.values(), *self.oauth2.values()]):
            raise Refused(400, {"name": ["provider with this name already exists."]})
        for flow in ("authorization_flow", "invalidation_flow"):
            if b[flow] not in self.flows:
                raise Refused(400, {flow: ["Invalid pk - object does not exist."]})
        pk = next(self._ids)
        provider = {"pk": pk, **{k: v for k, v in b.items() if k != "client_secret"}}
        store[pk] = provider
        return provider

    def _get_providers_proxy(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = [self._provider_view(p) for p in sorted(self.proxy.values(), key=lambda p: p["pk"])]
        items = self._filter(items, q, {"name__iexact": "name", "mode__iexact": "mode"})
        return 200, self._page(items, q)

    def _post_providers_proxy(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        return 201, self._provider_view(self._create_provider(self.proxy, b))

    def _patch_providers_proxy_id(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        provider = self.proxy.get(int(a[0]))
        if provider is None:
            raise Refused(404, {"detail": "Not found."})
        provider.update(b)
        return 200, self._provider_view(provider)

    def _delete_provider(self, store: dict[int, dict[str, Any]], pk: int) -> tuple[int, Any]:
        if store.pop(pk, None) is None:
            raise Refused(404, {"detail": "Not found."})
        for outpost in self.outposts.values():
            outpost["providers"] = [p for p in outpost["providers"] if p != pk]
        for app in self.applications.values():
            if app.get("provider") == pk:
                app["provider"] = None
        return 204, None

    def _delete_providers_proxy_id(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return self._delete_provider(self.proxy, int(a[0]))

    def _get_providers_oauth2(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = [
            self._provider_view(p) for p in sorted(self.oauth2.values(), key=lambda p: p["pk"])
        ]
        return 200, self._page(self._filter(items, q, {"name": "name"}), q)

    def _post_providers_oauth2(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        provider = self._create_provider(self.oauth2, b)
        provider.setdefault("client_id", uuid.uuid4().hex)
        provider["client_secret"] = b.get("client_secret") or uuid.uuid4().hex * 2
        return 201, self._provider_view(provider)

    def _delete_providers_oauth2_id(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return self._delete_provider(self.oauth2, int(a[0]))

    # /outposts
    def _get_outposts_instances(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(list(self.outposts.values()), q, {"managed__iexact": "managed"})
        return 200, self._page(items, q)

    def _patch_outposts_instances_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        outpost = self.outposts.get(a[0])
        if outpost is None:
            raise Refused(404, {"detail": "Not found."})
        if any(p not in self.proxy for p in b.get("providers", [])):
            raise Refused(400, {"providers": ["Invalid pk - object does not exist."]})
        outpost.update(b)
        return 200, dict(outpost)

    # /policies/bindings
    def _get_policies_bindings(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = []
        for binding in sorted(self.bindings.values(), key=lambda x: x["order"]):
            group = self.groups.get(binding.get("group") or "")
            items.append(
                {
                    **binding,
                    "group_obj": {"pk": group["pk"], "name": group["name"]} if group else None,
                }
            )
        return 200, self._page(self._filter(items, q, {"target": "target"}), q)

    def _post_policies_bindings(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if b.get("group") and b["group"] not in self.groups:
            raise Refused(400, {"group": ["Invalid pk - object does not exist."]})
        targets = {x["pbm_uuid"] for x in self.applications.values()}
        targets |= {x["policybindingmodel_ptr_id"] for x in self.flow_bindings.values()}
        if b["target"] not in targets:
            raise Refused(400, {"target": ["Invalid pk - object does not exist."]})
        if b.get("policy") and b["policy"] not in {**self.reputation, **self.expression}:
            raise Refused(400, {"policy": ["Invalid pk - object does not exist."]})
        pk = str(uuid.uuid4())
        self.bindings[pk] = {"pk": pk, "enabled": True, **b}
        return 201, dict(self.bindings[pk])

    def _delete_policies_bindings_policy_binding_uuid(
        self, a: list[str], q: Any, b: Any
    ) -> tuple[int, Any]:
        if self.bindings.pop(a[0], None) is None:
            raise Refused(404, {"detail": "Not found."})
        return 204, None

    # /flows
    def _get_flows_instances(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return 200, self._page(self._filter(list(self.flows.values()), q, {"slug": "slug"}), q)

    def _stage_view(self, stage: dict[str, Any]) -> dict[str, Any]:
        return {
            **{k: v for k, v in stage.items() if k != "kind"},
            "meta_model_name": STAGE_MODELS[stage["kind"]],
            "component": f"ak-stage-{stage['kind']}-form",
        }

    def _binding_view(self, binding: dict[str, Any]) -> dict[str, Any]:
        stage = self.stages[binding["stage"]]
        return {**binding, "stage_obj": self._stage_view(stage)}

    def _get_flows_bindings(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = [
            self._binding_view(x)
            for x in sorted(self.flow_bindings.values(), key=lambda x: x["order"])
        ]
        return 200, self._page(self._filter(items, q, {"target": "target", "stage": "stage"}), q)

    def _post_flows_bindings(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if b["target"] not in self.flows:
            raise Refused(400, {"target": ["Invalid pk - object does not exist."]})
        if b["stage"] not in self.stages:
            raise Refused(400, {"stage": ["Invalid pk - object does not exist."]})
        if any(
            x["target"] == b["target"] and x["order"] == b["order"]
            for x in self.flow_bindings.values()
        ):
            raise Refused(400, {"non_field_errors": ["The fields target, order must be unique."]})
        rest = {k: v for k, v in b.items() if k not in ("target", "stage", "order")}
        binding = self.bind_stage(b["target"], b["stage"], b["order"], **rest)
        return 201, self._binding_view(binding)

    def _patch_flows_bindings_fsb_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        binding = self.flow_bindings.get(a[0])
        if binding is None:
            raise Refused(404, {"detail": "Not found."})
        binding.update(b)
        return 200, self._binding_view(binding)

    # /core/brands
    def _get_core_brands(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = list(self.brands.values())
        if "default" in q:
            items = [i for i in items if str(i["default"]).lower() == q["default"][0]]
        return 200, self._page(items, q)

    # /stages
    def _stages_of(self, kind: str, q: Any) -> tuple[int, Any]:
        items = [self._stage_view(s) for s in self.stages.values() if s["kind"] == kind]
        return 200, self._page(self._filter(items, q, {"name": "name"}), q)

    def _stage(self, kind: str, pk: str) -> dict[str, Any]:
        stage = self.stages.get(pk)
        if stage is None or stage["kind"] != kind:
            raise Refused(404, {"detail": "Not found."})
        return stage

    def _patch_stage(self, kind: str, pk: str, b: dict[str, Any]) -> tuple[int, Any]:
        stage = self._stage(kind, pk)
        for key in ("configuration_stages",):
            if any(x not in self.stages for x in b.get(key, [])):
                raise Refused(400, {key: ["Invalid pk - object does not exist."]})
        stage.update(json.loads(json.dumps(b)))
        return 200, self._stage_view(stage)

    def _get_stages_authenticator_validate_stage_uuid(
        self, a: list[str], q: Any, b: Any
    ) -> tuple[int, Any]:
        return 200, self._stage_view(self._stage("validate", a[0]))

    def _patch_stages_authenticator_validate_stage_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        return self._patch_stage("validate", a[0], b)

    def _get_stages_authenticator_webauthn(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return self._stages_of("webauthn", q)

    def _get_stages_authenticator_totp(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return self._stages_of("totp", q)

    def _get_stages_password_stage_uuid(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return 200, self._stage_view(self._stage("password", a[0]))

    def _patch_stages_password_stage_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        return self._patch_stage("password", a[0], b)

    def _get_stages_deny(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return self._stages_of("deny", q)

    def _post_stages_deny(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if any(s["name"] == b["name"] for s in self.stages.values()):
            raise Refused(400, {"name": ["stage with this name already exists."]})
        return 201, self._stage_view(self.add_stage("deny", **b))

    def _patch_stages_deny_stage_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        return self._patch_stage("deny", a[0], b)

    # /policies/reputation
    def _get_policies_reputation(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(list(self.reputation.values()), q, {"name": "name"})
        return 200, self._page(items, q)

    def _post_policies_reputation(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if any(p["name"] == b["name"] for p in self.reputation.values()):
            raise Refused(400, {"name": ["policy with this name already exists."]})
        pk = str(uuid.uuid4())
        self.reputation[pk] = {
            "pk": pk,
            "check_ip": True,
            "check_username": True,
            "threshold": -5,
            **b,
        }
        return 201, dict(self.reputation[pk])

    def _patch_policies_reputation_policy_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        policy = self.reputation.get(a[0])
        if policy is None:
            raise Refused(404, {"detail": "Not found."})
        policy.update(b)
        return 200, dict(policy)

    def _delete_policies_reputation_policy_uuid(
        self, a: list[str], q: Any, b: Any
    ) -> tuple[int, Any]:
        if self.reputation.pop(a[0], None) is None:
            raise Refused(404, {"detail": "Not found."})
        return 204, None

    # /policies/expression
    def _get_policies_expression(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(list(self.expression.values()), q, {"name": "name"})
        return 200, self._page(items, q)

    def _post_policies_expression(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if any(p["name"] == b["name"] for p in self.expression.values()):
            raise Refused(400, {"name": ["policy with this name already exists."]})
        pk = str(uuid.uuid4())
        self.expression[pk] = {"pk": pk, **b}
        self.expression[pk]["expression"] = str(b["expression"]).rstrip("\n")
        return 201, dict(self.expression[pk])

    def _patch_policies_expression_policy_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        policy = self.expression.get(a[0])
        if policy is None:
            raise Refused(404, {"detail": "Not found."})
        policy.update(b)
        policy["expression"] = str(policy["expression"]).rstrip("\n")
        return 200, dict(policy)

    # /flows/instances (write)
    def _post_flows_instances(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if any(f["slug"] == b["slug"] for f in self.flows.values()):
            raise Refused(400, {"slug": ["flow with this slug already exists."]})
        pk = str(uuid.uuid4())
        self.flows[pk] = {"pk": pk, **b}
        return 201, dict(self.flows[pk])

    def _patch_flows_instances_slug(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        flow = next((f for f in self.flows.values() if f["slug"] == a[0]), None)
        if flow is None:
            raise Refused(404, {"detail": "Not found."})
        flow.update(b)
        return 200, dict(flow)

    # /stages/prompt
    def _prompt_stage_view(self, stage: dict[str, Any]) -> dict[str, Any]:
        view = self._stage_view(stage)
        # authentik answers the lists in an order of its own.
        for key in ("fields", "validation_policies"):
            view[key] = sorted(view.get(key, []), reverse=True)
        return view

    def _get_stages_prompt_stages(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = [self._prompt_stage_view(s) for s in self.stages.values() if s["kind"] == "prompt"]
        return 200, self._page(self._filter(items, q, {"name": "name"}), q)

    def _check_prompt_stage(self, b: dict[str, Any]) -> None:
        if any(p not in self.prompts for p in b.get("fields", [])):
            raise Refused(400, {"fields": ["Invalid pk - object does not exist."]})
        if any(p not in self.expression for p in b.get("validation_policies", [])):
            raise Refused(400, {"validation_policies": ["Invalid pk - object does not exist."]})

    def _post_stages_prompt_stages(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        if any(s["name"] == b["name"] for s in self.stages.values()):
            raise Refused(400, {"name": ["stage with this name already exists."]})
        self._check_prompt_stage(b)
        return 201, self._prompt_stage_view(
            self.add_stage("prompt", **{"validation_policies": [], **b})
        )

    def _patch_stages_prompt_stages_stage_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        self._check_prompt_stage(b)
        self._patch_stage("prompt", a[0], b)
        return 200, self._prompt_stage_view(self.stages[a[0]])

    def _get_stages_prompt_prompts(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        return 200, self._page(self._filter(list(self.prompts.values()), q, {"name": "name"}), q)

    def _post_stages_prompt_prompts(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        if any(p["name"] == b["name"] for p in self.prompts.values()):
            raise Refused(400, {"name": ["prompt with this name already exists."]})
        pk = str(uuid.uuid4())
        self.prompts[pk] = {"pk": pk, "required": True, "order": 0, "initial_value": "", **b}
        return 201, dict(self.prompts[pk])

    def _patch_stages_prompt_prompts_prompt_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        prompt = self.prompts.get(a[0])
        if prompt is None:
            raise Refused(404, {"detail": "Not found."})
        prompt.update(b)
        return 200, dict(prompt)

    # /crypto
    def _get_crypto_certificatekeypairs(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = list(self.keypairs.values())
        items = self._filter(items, q, {"name": "name", "managed": "managed"})
        if self._one(q, "has_key") == "true":
            items = [i for i in items if i["private_key_available"]]
        return 200, self._page(items, q)

    def _post_crypto_certificatekeypairs(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        pk = str(uuid.uuid4())
        self.keypairs[pk] = {
            "pk": pk,
            "name": b["name"],
            "managed": None,
            "private_key_available": bool(b.get("key_data")),
            "fingerprint_sha256": fingerprint_of(b["certificate_data"]),
            "certificate_data": b["certificate_data"],
        }
        return 201, {k: v for k, v in self.keypairs[pk].items() if k != "certificate_data"}

    def _patch_crypto_certificatekeypairs_kp_uuid(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        keypair = self.keypairs.get(a[0])
        if keypair is None:
            raise Refused(404, {"detail": "Not found."})
        keypair.update(b)
        if "certificate_data" in b:
            keypair["fingerprint_sha256"] = fingerprint_of(b["certificate_data"])
        return 200, {k: v for k, v in keypair.items() if k != "certificate_data"}

    # /propertymappings
    def _get_propertymappings_source_ldap(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(list(self.ldap_mappings.values()), q, {"managed": "managed"})
        return 200, self._page(items, q)

    def _get_propertymappings_provider_scope(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(
            list(self.scope_mappings.values()), q, {"managed": "managed", "name": "name"}
        )
        return 200, self._page(items, q)

    def _post_propertymappings_provider_scope(
        self, a: list[str], q: Any, b: dict[str, Any]
    ) -> tuple[int, Any]:
        pk = str(uuid.uuid4())
        self.scope_mappings[pk] = {"pk": pk, "managed": None, **b}
        return 201, self.scope_mappings[pk]

    def _patch_core_users_id(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        user = self.users.get(int(a[0]))
        if user is None:
            raise Refused(404, {"detail": "Not found."})
        user.update(b)
        return 200, dict(user)

    # /sources
    def _check_source(self, source: dict[str, Any]) -> None:
        for kind in ("user", "group"):
            if source.get(f"sync_{kind}s") and not source.get(f"{kind}_property_mappings"):
                raise Refused(400, {f"{kind}_property_mappings": ["cannot be empty"]})

    def _get_sources_ldap(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = [
            {k: v for k, v in s.items() if k != "bind_password"} for s in self.sources.values()
        ]
        return 200, self._page(self._filter(items, q, {"slug": "slug"}), q)

    def _post_sources_ldap(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        if b["slug"] in self.sources:
            raise Refused(400, {"slug": ["Source with this slug already exists."]})
        self._check_source(b)
        source = {"pk": str(uuid.uuid4()), "connectivity": None, **b}
        self.sources[b["slug"]] = source
        self._sync_queue = list(self.sync_after_save)
        return 201, {k: v for k, v in source.items() if k != "bind_password"}

    def _patch_sources_ldap_slug(self, a: list[str], q: Any, b: dict[str, Any]) -> tuple[int, Any]:
        source = self.sources.get(a[0])
        if source is None:
            raise Refused(404, {"detail": "Not found."})
        self._check_source(b)
        source.update(b)
        self._sync_queue = list(self.sync_after_save)
        return 200, {k: v for k, v in source.items() if k != "bind_password"}

    def _get_sources_ldap_slug_sync_status(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        if a[0] not in self.sources:
            raise Refused(404, {"detail": "Not found."})
        if self._sync_queue:
            self.sync_status = self._sync_queue.pop(0)
        return 200, dict(self.sync_status)

    def _get_sources_user_connections_ldap(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(self.user_connections, q, {"source__slug": "source"})
        return 200, self._page(items, q)

    def _get_sources_group_connections_ldap(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        items = self._filter(self.group_connections, q, {"source__slug": "source"})
        return 200, self._page(items, q)

    # /authenticators
    def _get_authenticators_admin_all(self, a: list[str], q: Any, b: Any) -> tuple[int, Any]:
        user = self._one(q, "user")
        found = [d for d in self.devices if user is None or str(d["user"]) == user]
        return 200, [{k: v for k, v in d.items() if k != "user"} for d in found]

    def _delete_device(self, kind: str, pk: str) -> tuple[int, Any]:
        for device in self.devices:
            if device["pk"] == pk and device["type"] == DEVICE_TYPES[kind]:
                self.devices.remove(device)
                return 204, None
        raise Refused(404, {"detail": "Not found."})

    def __getattr__(self, name: str) -> Any:
        m = re.fullmatch(r"_delete_authenticators_admin_([a-z]+)_id", name)
        if m and m.group(1) in DEVICE_TYPES:
            kind = m.group(1)
            return lambda a, q, b: self._delete_device(kind, a[0])
        raise AttributeError(name)


def fingerprint_of(pem: str) -> str:
    """authentik's form of a certificate's SHA-256 fingerprint (lowercase, colons)."""
    import hashlib
    import ssl

    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
