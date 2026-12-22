"""Sign-in rules the glue keeps in authentik's authentication flow.

- **A second factor for everyone.** The flow's own check of second factors
  (authentik's default `default-authentication-mfa-validation`) no longer skips people
  without one: they set one up at their next sign-in, a passkey (WebAuthn: Face ID,
  Touch ID, Windows Hello, a security key) or an authenticator app (TOTP).
- **A pause after three wrong passwords.** The third wrong password in a row ends the
  attempt. A deny stage between the name and the password stops an address with a message
  while authentik recorded three or more failed sign-ins (`login_failed` events) from it
  in the last five minutes: the pause ends five minutes after the last of them. An IPv6
  address counts as its /64. Failures by others under a person's name do not stop the
  person: a stranger cannot lock anybody out. The setting *pause by name* also counts
  failures by name, but not for an address the person has signed in from before.
  authentik's reputation scores are not used: a good sign-in earns credit there, and a
  score that has expired still takes new failures without counting them until
  authentik's cleanup removes it. authentik's own password lockout stays off: only an
  administrator could lift it.
- **No administrator without a second factor.** Who signs in first sets up the second
  factor, so whoever guesses an administrator's password would bind their own. A second
  deny stage refuses a superuser without one before the password, unless OpsTend opened a
  short window for it (action `emergency-enrol`).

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
# Counts the failed sign-ins of the last minutes. Used by the pause and by the step that
# changes a password (`first_password`); `__BY_NAME__` is filled in.
PAUSED_FUNCTION = """def paused(address, name):
    import ipaddress
    from datetime import timedelta

    from django.utils.timezone import now

    from authentik.events.models import Event, EventAction

    def network(value):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return value
        if ip.version == 4:
            return str(ip)
        return str(ipaddress.ip_network((ip, 64), strict=False))

    since = now() - timedelta(minutes=__MINUTES__)
    failed = Event.objects.filter(action=EventAction.LOGIN_FAILED, created__gte=since)
    rows = failed.values_list("client_ip", "context__username")
    here = network(address)
    if sum(1 for ip, _ in rows if network(ip) == here) >= __ATTEMPTS__:
        return True
    if not __BY_NAME__ or not name:
        return False
    if sum(1 for _, who in rows if who == name) < __ATTEMPTS__:
        return False
    # An address the person signed in from before is not stopped by what others tried.
    return not Event.objects.filter(
        action=EventAction.LOGIN, user__username=name, client_ip=address
    ).exists()
"""


def paused_function(*, by_name: bool) -> str:
    return (
        PAUSED_FUNCTION.replace("__MINUTES__", str(MINUTES))
        .replace("__ATTEMPTS__", str(ATTEMPTS))
        .replace("__BY_NAME__", str(by_name))
    )


def pause_expression(*, by_name: bool) -> str:
    return (
        "# Written by the OpsTend identity glue; changes are put back.\n"
        f"# {ATTEMPTS} wrong passwords within {MINUTES} minutes from this address: wait.\n"
        + paused_function(by_name=by_name)
        + '\nreturn paused(str(ak_client_ip), getattr(request.user, "username", ""))'
    )


ENROL_UNTIL = "opstend_enrol_until"
ADMIN_POLICY = "opstend-administrator-needs-factor"
ADMIN_EXPRESSION = """# Written by the OpsTend identity glue; changes are put back.
# True: an administrator without a second factor, whom a password alone must not let in
# (they would set up their own factor). A window opened from OpsTend lets them.
from datetime import datetime

from django.utils.timezone import now

from authentik.stages.authenticator import devices_for_user

NEEDS = __NEEDS__
user = request.user
if not NEEDS or not getattr(user, "is_superuser", False):
    return False
if any(True for _ in devices_for_user(user, confirmed=True)):
    return False
until = (user.attributes or {}).get("__ENROL_UNTIL__")
try:
    return not until or datetime.fromisoformat(until) <= now()
except (TypeError, ValueError):
    return True
"""


def admin_expression(*, needs: bool) -> str:
    text = ADMIN_EXPRESSION.replace("__NEEDS__", str(needs))
    return text.replace("__ENROL_UNTIL__", ENROL_UNTIL).rstrip("\n")


DENY_STAGE = "opstend-sign-in-paused"
MESSAGE = (
    f"Zu viele Fehlversuche. Bitte warte {MINUTES} Minuten. "
    f"/ Too many failed attempts. Please wait {MINUTES} minutes."
)
ADMIN_STAGE = "opstend-administrator-no-factor"
ADMIN_MESSAGE = (
    "Dieses Verwalterkonto hat noch keinen zweiten Faktor. Richte ihn über OpsTend ein. "
    "/ This administrator account has no second factor yet. Set it up through OpsTend."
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


def _deny_step(
    api: Api,
    flow: str,
    bindings: list[dict[str, Any]],
    password: dict[str, Any],
    *,
    policy_name: str,
    expression: str,
    stage_name: str,
    message: str,
    what: str,
    changed: list[str],
) -> tuple[str, str]:
    """A deny stage before the password, shown when the policy says so: (policy, binding
    target)."""
    policy, made = _ensure_named(
        api, "/policies/expression/", policy_name, {"expression": expression}
    )
    if made:
        changed.append(f"{what} rule")
    stage, made = _ensure_named(api, "/stages/deny/", stage_name, {"deny_message": message})
    if made:
        changed.append(f"{what} message")
    wanted = {"evaluate_on_plan": False, "re_evaluate_policies": True}
    step = next((b for b in bindings if b["stage"] == stage), None)
    if step is None:
        taken = {b["order"] for b in bindings}
        order = int(password["order"]) - 1
        while order in taken:
            order -= 1
        step = api.post(
            "/flows/bindings/", {"target": flow, "stage": stage, "order": order, **wanted}
        )
        bindings.append({**step, "stage_obj": {"meta_model_name": "deny", "name": stage_name}})
        changed.append(f"{what} step")
    elif _patch_if(api, f"/flows/bindings/{step['pk']}/", step, wanted):
        changed.append(f"{what} step")
    target = str(step["policybindingmodel_ptr_id"])
    rules = api.all("/policies/bindings/", target=target)
    if not any(r.get("policy") == policy and not r.get("negate") for r in rules):
        api.post(
            "/policies/bindings/",
            {"policy": policy, "target": target, "order": 0, "enabled": True, "negate": False},
        )
        changed.append(f"{what} binding")
    return policy, target


def ensure(api: Api, *, by_name: bool = False, admin_needs_factor: bool = True) -> str:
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

    _, target = _deny_step(
        api,
        flow,
        bindings,
        password,
        policy_name=PAUSE_POLICY,
        expression=pause_expression(by_name=by_name).rstrip("\n"),
        stage_name=DENY_STAGE,
        message=MESSAGE,
        what="pause",
        changed=changed,
    )
    _deny_step(
        api,
        flow,
        bindings,
        password,
        policy_name=ADMIN_POLICY,
        expression=admin_expression(needs=admin_needs_factor),
        stage_name=ADMIN_STAGE,
        message=ADMIN_MESSAGE,
        what="administrator",
        changed=changed,
    )

    earlier = api.first("/policies/reputation/", name=EARLIER_POLICY)
    if earlier is not None:
        for rule in api.all("/policies/bindings/", target=target):
            if rule.get("policy") == earlier["pk"]:
                api.delete(f"/policies/bindings/{rule['pk']}/")
        api.delete(f"/policies/reputation/{earlier['pk']}/")
        changed.append("earlier pause rule removed")
    return "changed " + ", ".join(changed) if changed else "unchanged"
