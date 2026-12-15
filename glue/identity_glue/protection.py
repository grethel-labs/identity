"""Sign-in rules the glue keeps in authentik's authentication flow.

- **A second factor for everyone.** The flow's own check of second factors
  (authentik's default `default-authentication-mfa-validation`) no longer skips people
  without one: they set one up at their next sign-in, a passkey (WebAuthn: Face ID,
  Touch ID, Windows Hello, a security key) or an authenticator app (TOTP).
- **A pause after three wrong passwords.** The third wrong password in a row ends the
  attempt. authentik lowers the reputation of the name and of the address with every
  failure; a deny stage between the name and the password stops a name or an address at
  -3 or below with a message. authentik forgets reputation after
  `AUTHENTIK_REPUTATION__EXPIRY` seconds (300 in the adapter), so the pause lasts five
  minutes. A good sign-in earns no credit (authentik's `reputation_upper_limit` is 0):
  authentik adds up the scores of the name and the address, and with credit from earlier
  sign-ins three wrong passwords would not reach -3. authentik's own password lockout
  stays off: only an administrator could lift it.

The flow is the default brand's authentication flow. Every object is looked up by its
fixed name first, and only what differs is written, so a round changes nothing when all
is in place and puts back what was changed by hand.
"""

from __future__ import annotations

from typing import Any

from identity_glue.api import Api
from identity_glue.errors import GlueError

ATTEMPTS = 3
LOCK_POLICY = "opstend-sign-in-pause"
DENY_STAGE = "opstend-sign-in-paused"
MESSAGE = (
    "Zu viele Fehlversuche. Bitte warte 5 Minuten. "
    "/ Too many failed attempts. Please wait 5 minutes."
)
FIRST_FACTOR_MODEL = "authentik_stages_password.passwordstage"
SECOND_FACTOR_MODEL = "authentik_stages_authenticator_validate.authenticatorvalidatestage"
# Setup stages offered to someone without a second factor, in this order.
SETUPS = (
    ("/stages/authenticator/webauthn/", "default-authenticator-webauthn-setup", "passkey"),
    ("/stages/authenticator/totp/", "default-authenticator-totp-setup", "authenticator app"),
)


def _flow(api: Api) -> str:
    brand = api.first("/core/brands/", default="true")
    if brand is None or not brand.get("flow_authentication"):
        raise GlueError("authentik's default brand has no authentication flow.")
    return str(brand["flow_authentication"])


def _binding_of(bindings: list[dict[str, Any]], model: str, what: str) -> dict[str, Any]:
    found = [b for b in bindings if b["stage_obj"]["meta_model_name"] == model]
    if len(found) != 1:
        raise GlueError(
            f"The authentication flow has {len(found)} {what} steps, not one; "
            "the sign-in rules are not set."
        )
    return found[0]


def _setup_stage(api: Api, path: str, name: str, what: str) -> str:
    stages = api.all(path)
    if not stages:
        raise GlueError(f"authentik has no stage to set up a {what}; second factors are not set.")
    named = [s for s in stages if s["name"] == name]
    return str((named or stages)[0]["pk"])


def _patch_if(api: Api, path: str, current: dict[str, Any], wanted: dict[str, Any]) -> bool:
    change = {k: v for k, v in wanted.items() if current.get(k) != v}
    if change:
        api.patch(path, change)
    return bool(change)


def _ensure_named(api: Api, path: str, name: str, wanted: dict[str, Any]) -> tuple[str, bool]:
    found = api.first(path, name=name)
    if found is None:
        made = api.post(path, {"name": name, **wanted})
        return str(made["pk"]), True
    return str(found["pk"]), _patch_if(api, f"{path}{found['pk']}/", found, wanted)


def ensure(api: Api) -> str:
    """Put the rules in place; what happened, in a few words."""
    flow = _flow(api)
    bindings = api.all("/flows/bindings/", target=flow)
    password = _binding_of(bindings, FIRST_FACTOR_MODEL, "password")
    validate = _binding_of(bindings, SECOND_FACTOR_MODEL, "second-factor")
    setups = [_setup_stage(api, path, name, what) for path, name, what in SETUPS]
    changed: list[str] = []

    path = f"/stages/authenticator/validate/{validate['stage']}/"
    wanted: dict[str, Any] = {"not_configured_action": "configure", "configuration_stages": setups}
    if _patch_if(api, path, api.get(path), wanted):
        changed.append("second factor")

    path = f"/stages/password/{password['stage']}/"
    wanted = {"failed_attempts_before_cancel": ATTEMPTS, "failed_attempts_before_lockout": 0}
    if _patch_if(api, path, api.get(path), wanted):
        changed.append("attempts")

    if api.get("/admin/settings/").get("reputation_upper_limit") != 0:
        api.patch("/admin/settings/", {"reputation_upper_limit": 0})
        # Credit earned before would still count until it expires.
        for score in api.all("/policies/reputation/scores/"):
            if int(score.get("score", 0)) > 0:
                api.delete(f"/policies/reputation/scores/{score['reputation_uuid']}/")
        changed.append("no credit")

    policy, made = _ensure_named(
        api,
        "/policies/reputation/",
        LOCK_POLICY,
        {"check_ip": True, "check_username": True, "threshold": -ATTEMPTS},
    )
    if made:
        changed.append("pause rule")
    stage, made = _ensure_named(api, "/stages/deny/", DENY_STAGE, {"deny_message": MESSAGE})
    if made:
        changed.append("pause message")

    wanted = {"evaluate_on_plan": False, "re_evaluate_policies": True}
    pause = next((b for b in bindings if b["stage"] == stage), None)
    if pause is None:
        taken = {b["order"] for b in bindings}
        order = int(password["order"]) - 1
        while order in taken:
            order -= 1
        pause = api.post(
            "/flows/bindings/", {"target": flow, "stage": stage, "order": order, **wanted}
        )
        changed.append("pause step")
    elif _patch_if(api, f"/flows/bindings/{pause['pk']}/", pause, wanted):
        changed.append("pause step")

    target = str(pause["policybindingmodel_ptr_id"])
    rules = api.all("/policies/bindings/", target=target)
    if not any(r.get("policy") == policy and not r.get("negate") for r in rules):
        api.post(
            "/policies/bindings/",
            {"policy": policy, "target": target, "order": 0, "enabled": True, "negate": False},
        )
        changed.append("pause binding")
    return "changed " + ", ".join(changed) if changed else "unchanged"
