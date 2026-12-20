"""Sign-in rules the glue keeps in authentik's authentication flow.

- **A second factor for everyone.** The flow's own check of second factors
  (authentik's default `default-authentication-mfa-validation`) no longer skips people
  without one: they set one up at their next sign-in, a passkey (WebAuthn: Face ID,
  Touch ID, Windows Hello, a security key) or an authenticator app (TOTP).
- **A pause after three wrong passwords.** The third wrong password in a row ends the
  attempt. A deny stage between the name and the password stops a name or an address with
  a message while authentik recorded three or more failed sign-ins (`login_failed`
  events) for it in the last five minutes: the pause ends five minutes after the last of
  them. authentik's reputation scores are not used: a good sign-in earns credit there, and
  a score that has expired still takes new failures without counting them until
  authentik's cleanup removes it. authentik's own password lockout stays off: only an
  administrator could lift it.

The flow is the default brand's authentication flow. Every object is looked up by its
fixed name first, and only what differs is written, so a round changes nothing when all
is in place and puts back what was changed by hand.
"""

from __future__ import annotations

from typing import Any

from identity_glue.api import Api
from identity_glue.errors import GlueError

ATTEMPTS = 3
MINUTES = 5
PAUSE_POLICY = "opstend-sign-in-pause-recent"
# The reputation rule of 0.2.0, removed.
EARLIER_POLICY = "opstend-sign-in-pause"
PAUSE_EXPRESSION = f"""# Written by the OpsTend identity glue; changes are put back.
# {ATTEMPTS} wrong passwords within {MINUTES} minutes, by this address or this name: wait.
from datetime import timedelta

from django.db.models import Q
from django.utils.timezone import now

from authentik.events.models import Event, EventAction

who = Q(client_ip=str(ak_client_ip))
name = getattr(request.user, "username", "")
if name:
    who |= Q(context__username=name)
recent = Event.objects.filter(
    who, action=EventAction.LOGIN_FAILED, created__gte=now() - timedelta(minutes={MINUTES})
)
return recent.count() >= {ATTEMPTS}
""".rstrip("\n")  # authentik stores it without the last newline
DENY_STAGE = "opstend-sign-in-paused"
MESSAGE = (
    f"Zu viele Fehlversuche. Bitte warte {MINUTES} Minuten. "
    f"/ Too many failed attempts. Please wait {MINUTES} minutes."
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

    policy, made = _ensure_named(
        api, "/policies/expression/", PAUSE_POLICY, {"expression": PAUSE_EXPRESSION}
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

    earlier = api.first("/policies/reputation/", name=EARLIER_POLICY)
    if earlier is not None:
        for rule in rules:
            if rule.get("policy") == earlier["pk"]:
                api.delete(f"/policies/bindings/{rule['pk']}/")
        api.delete(f"/policies/reputation/{earlier['pk']}/")
        changed.append("earlier pause rule removed")
    return "changed " + ", ".join(changed) if changed else "unchanged"
