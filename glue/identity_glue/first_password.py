"""A first password that must be changed, and a link to set one.

FreeIPA marks a password that an administrator set as expired, and lets the person bind
with it all the same: authentik's password stage would let them in. The glue closes that
and gives people the way Red Hat IdM has:

- **Start password.** In authentik's authentication flow, between the password and the
  second factor, a step *Choose a new password* appears for everyone from the Directory
  whose password has expired (`krbPasswordExpiration`, read with the source's bind
  account; unreadable counts as expired). It asks for the current password and twice the
  new one and makes the change as the person's own, with the LDAP password modify
  operation over the source's LDAPS connection. That is a change by the person, so
  FreeIPA applies its password policy and does not mark the new password as expired. The
  step is a validation of the prompt: nobody gets past it before FreeIPA took the change.
- **Setup link.** The flow `opstend-set-password` is open without sign-in. Its link
  carries the person and the start password (`?uid=...&code=...`); the person only
  chooses a new password. It is the same change as above, so a link is used up when the
  password is changed, and a new link or start password (a reset) ends the old one. Only
  a password the Directory marks as expired is changed: without the second factor, a
  current password alone is not enough.
- **How long.** When the Directory panel hands out a start password it writes the
  deadline into the person's FreeIPA entry (`userClass`:
  `opstend-until=<UTC time>;issued=<UTC time>`). The deadline counts only while the
  password is still the one that was handed out (`krbLastPwdChange` is not later than
  `issued`); after that the marker means nothing.
- **Wrong passwords** count as failed sign-ins (`login_failed` events by name and
  address) like those of the password stage, and the pause of `protection` then applies:
  three of them within five minutes and the person or address waits.

Passwords are only in the request of the prompt; neither the expressions nor the glue
write one into an event, a log or a message.

Every object is looked up by its fixed name first and only what differs is written, so a
round changes nothing when all is in place and puts back what was changed by hand.
"""

from __future__ import annotations

from typing import Any

from identity_glue import directory, protection
from identity_glue.api import Api
from identity_glue.errors import GlueError

FLOW_SLUG = "opstend-set-password"
CHANGE_STAGE = "opstend-change-password"
SET_STAGE = "opstend-set-password"
EXPIRED_POLICY = "opstend-password-expired"
APPLY_POLICY = "opstend-password-change"
MARK = "opstend-until"
TOLERANCE_SECONDS = 120  # between handing out a password and the marker's `issued`

# The expressions run inside authentik. `FORCE` and `SOURCE` are the only things filled in.
EXPIRED_EXPRESSION = """# Written by the OpsTend identity glue; changes are put back.
# True: the person's password in the Directory has expired, so the step to choose a new
# one is shown. A Directory that cannot be asked counts as expired (nobody passes by a
# failed check); people outside the Directory are not asked.
import ldap3
from django.utils.timezone import now
from ldap3.utils.conv import escape_filter_chars

from authentik.sources.ldap.models import LDAPSource

FORCE = __FORCE__
user = request.user
if not FORCE or getattr(user, "path", "") != "goauthentik.io/sources/__SOURCE__":
    return False
try:
    source = LDAPSource.objects.get(slug="__SOURCE__", enabled=True)
    connection = source.connection()
    connection.search(
        "cn=users,cn=accounts," + source.base_dn,
        "(uid=" + escape_filter_chars(user.username) + ")",
        attributes=["krbPasswordExpiration"],
    )
    if len(connection.entries) != 1:
        return True
    expires = connection.entries[0].krbPasswordExpiration.value
    return expires is not None and expires <= now()
except Exception:
    return True
"""

APPLY_EXPRESSION = """# Written by the OpsTend identity glue; changes are put back.
# The person's own change of the Directory password: current password, new password twice.
# It runs as the validation of the prompt, so the step is passed only when FreeIPA took it.
from datetime import datetime, timedelta, timezone

import ldap3
from django.db.models import Q
from django.utils.timezone import now
from ldap3.utils.conv import escape_filter_chars

from authentik.events.models import Event, EventAction
from authentik.sources.ldap.models import LDAPSource

ATTEMPTS = __ATTEMPTS__
MINUTES = __MINUTES__
MARK = "__MARK__"
TOLERANCE = __TOLERANCE__
PAUSED = (
    "Zu viele Fehlversuche. Bitte warte __MINUTES__ Minuten. "
    "/ Too many failed attempts. Please wait __MINUTES__ minutes."
)
WRONG = (
    "Das aktuelle Passwort (oder der Link) stimmt nicht. "
    "/ The current password (or the link) is not right."
)
DIFFERENT = (
    "Die beiden neuen Passwörter sind nicht gleich. / The two new passwords differ."
)
EXPIRED = (
    "Das Startpasswort oder der Link ist abgelaufen. Bitte lass dir einen neuen geben. "
    "/ The start password or the link has expired. Please ask for a new one."
)
UNAVAILABLE = (
    "Das Verzeichnis antwortet gerade nicht. Bitte versuche es später noch einmal. "
    "/ The Directory does not answer. Please try again later."
)

data = request.context.get("prompt_data") or {}
user = request.user
if getattr(user, "is_authenticated", False) and getattr(user, "username", ""):
    name = user.username
else:
    name = str(data.get("uid") or "")
old = str(data.get("old") or data.get("code") or "")
new = str(data.get("new") or "")
repeat = str(data.get("repeat") or "")


def refuse(message, failed=True):
    if failed:
        event = Event.new(
            EventAction.LOGIN_FAILED,
            app="authentik.stages.password",
            username=name,
            message="password change",
        )
        event.from_http(request.http_request)
        event.save()
    ak_message(message)
    return False


who = Q(client_ip=str(ak_client_ip))
if name:
    who |= Q(context__username=name)
recent = Event.objects.filter(
    who, action=EventAction.LOGIN_FAILED, created__gte=now() - timedelta(minutes=MINUTES)
)
if recent.count() >= ATTEMPTS:
    return refuse(PAUSED, failed=False)
if not name or not old or not new:
    return refuse(WRONG)
if new != repeat:
    return refuse(DIFFERENT, failed=False)

try:
    source = LDAPSource.objects.get(slug="__SOURCE__", enabled=True)
    admin = source.connection()
    admin.search(
        "cn=users,cn=accounts," + source.base_dn,
        "(uid=" + escape_filter_chars(name) + ")",
        attributes=["userClass", "krbLastPwdChange", "krbPasswordExpiration"],
    )
    found = admin.entries
except Exception:
    return refuse(UNAVAILABLE, failed=False)
if len(found) != 1:
    return refuse(WRONG)
entry = found[0]
# Only a password the Directory marks as expired (a start password) is changed here: the
# link needs no second factor, so a current password alone must not be enough. Said like a
# wrong password, so that the answer tells nothing about the person.
expires = entry.krbPasswordExpiration.value
if expires is None or expires > now():
    return refuse(WRONG)

until = issued = None
for value in entry.userClass.values:
    if str(value).startswith(MARK + "="):
        fields = dict(part.split("=", 1) for part in str(value).split(";") if "=" in part)
        try:
            until = datetime.fromisoformat(fields[MARK].replace("Z", "+00:00"))
            issued = datetime.fromisoformat(fields["issued"].replace("Z", "+00:00"))
        except (KeyError, ValueError):
            until = issued = None
changed = entry.krbLastPwdChange.value
if until is not None and changed is not None and changed <= issued + timedelta(seconds=TOLERANCE):
    if now() > until:
        return refuse(EXPIRED, failed=False)

connection = ldap3.Connection(source.server(), user=entry.entry_dn, password=old)
try:
    try:
        if source.start_tls:  # an ldap:// source: the password goes only over TLS
            connection.open(read_server_info=False)
            connection.start_tls(read_server_info=False)
        bound = connection.bind()
    except Exception:
        return refuse(UNAVAILABLE, failed=False)
    if not bound:
        return refuse(WRONG)
    if not connection.extend.standard.modify_password(entry.entry_dn, old, new):
        reason = str(connection.result.get("message") or connection.result.get("description"))
        return refuse("Das Verzeichnis lehnt das neue Passwort ab: " + reason +
                      " / The Directory refuses the new password: " + reason, failed=False)
finally:
    connection.unbind()
return True
"""

PROMPTS: dict[str, tuple[str, str, dict[str, Any]]] = {}


def _prompt(key: str, label: str, kind: str, order: int, **extra: Any) -> dict[str, Any]:
    return {
        "field_key": key,
        "label": label,
        "type": kind,
        "required": True,
        "order": order,
        **extra,
    }


NEW = _prompt("new", "Neues Passwort / New password", "password", 10)
REPEAT = _prompt("repeat", "Neues Passwort noch einmal / New password again", "password", 20)
CHANGE_FIELDS = {
    "opstend-change-password-old": _prompt(
        "old", "Aktuelles Passwort (Startpasswort) / Current password", "password", 0
    ),
    "opstend-change-password-new": NEW,
    "opstend-change-password-repeat": REPEAT,
}
QUERY = (
    "from urllib.parse import parse_qs\n"
    "query = request.http_request.GET.get('query', '')\n"
    "return parse_qs(query).get('%s', [''])[0]"
)
SET_FIELDS = {
    "opstend-set-password-uid": _prompt(
        "uid", "User", "hidden", 0, initial_value=QUERY % "uid", initial_value_expression=True
    ),
    "opstend-set-password-code": _prompt(
        "code", "Code", "hidden", 1, initial_value=QUERY % "code", initial_value_expression=True
    ),
    "opstend-set-password-new": {**NEW, "order": 10},
    "opstend-set-password-repeat": {**REPEAT, "order": 20},
}


def expired_expression(force: bool) -> str:
    text = EXPIRED_EXPRESSION.replace("__FORCE__", str(force))
    return text.replace("__SOURCE__", directory.SLUG).rstrip("\n")


def apply_expression() -> str:
    return (
        APPLY_EXPRESSION.replace("__ATTEMPTS__", str(protection.ATTEMPTS))
        .replace("__MINUTES__", str(protection.MINUTES))
        .replace("__MARK__", MARK)
        .replace("__TOLERANCE__", str(TOLERANCE_SECONDS))
        .replace("__SOURCE__", directory.SLUG)
        .rstrip("\n")
    )


_patch_if = protection._patch_if
_ensure_named = protection._ensure_named


def _place(
    bindings: list[dict[str, Any]], password: dict[str, Any], validate: dict[str, Any]
) -> int:
    """The order of the step: ours when it exists, else the first free one after the password."""
    low, high = int(password["order"]), int(validate["order"])
    between = {int(b["order"]): b for b in bindings if low < int(b["order"]) < high}
    for order, binding in between.items():
        if binding["stage_obj"]["name"] == CHANGE_STAGE:
            return order
    free = [o for o in range(low + 1, high) if o not in between]
    if not free:
        raise GlueError(
            "There is no free place between the password and the second factor of the "
            "authentication flow; the first-password rules are not set."
        )
    return free[0]


def _ensure_prompts(api: Api, fields: dict[str, dict[str, Any]]) -> tuple[list[str], bool]:
    pks: list[str] = []
    changed = False
    for name, wanted in fields.items():
        pk, made = _ensure_named(api, "/stages/prompt/prompts/", name, wanted)
        pks.append(pk)
        changed = changed or made
    return pks, changed


def _ensure_prompt_stage(
    api: Api, name: str, fields: dict[str, dict[str, Any]], policies: list[str]
) -> tuple[str, bool]:
    pks, changed = _ensure_prompts(api, fields)
    found = api.first("/stages/prompt/stages/", name=name)
    if found is None:
        made = api.post(
            "/stages/prompt/stages/",
            {"name": name, "fields": pks, "validation_policies": policies},
        )
        return str(made["pk"]), True
    # authentik answers the lists in an order of its own.
    same = sorted(found["fields"]) == sorted(pks)
    same = same and sorted(found["validation_policies"]) == sorted(policies)
    if not same:
        api.patch(
            f"/stages/prompt/stages/{found['pk']}/",
            {"fields": pks, "validation_policies": policies},
        )
    return str(found["pk"]), changed or not same


def _ensure_flow(api: Api) -> tuple[str, bool]:
    wanted = {
        "title": "Passwort festlegen / Set your password",
        "designation": "recovery",
        "authentication": "none",
        "layout": "stacked",
    }
    found = api.first("/flows/instances/", slug=FLOW_SLUG)
    if found is None:
        made = api.post("/flows/instances/", {"name": FLOW_SLUG, "slug": FLOW_SLUG, **wanted})
        return str(made["pk"]), True
    return str(found["pk"]), _patch_if(api, f"/flows/instances/{FLOW_SLUG}/", found, wanted)


def _ensure_binding(
    api: Api, flow: str, stage: str, order: int, extra: dict[str, Any] | None = None
) -> tuple[dict[str, Any], bool]:
    wanted = {"order": order, **(extra or {})}
    found = next((b for b in api.all("/flows/bindings/", target=flow) if b["stage"] == stage), None)
    if found is None:
        return api.post("/flows/bindings/", {"target": flow, "stage": stage, **wanted}), True
    return found, _patch_if(api, f"/flows/bindings/{found['pk']}/", found, wanted)


def _bind_policy(api: Api, target: str, policy: str) -> bool:
    rules = api.all("/policies/bindings/", target=target)
    if any(r.get("policy") == policy and not r.get("negate") for r in rules):
        return False
    api.post(
        "/policies/bindings/",
        {"policy": policy, "target": target, "order": 0, "enabled": True, "negate": False},
    )
    return True


def ensure(api: Api, *, force: bool) -> str:
    """Put the first-password rules in place; what happened, in a few words."""
    flow = protection._flow(api)
    bindings = api.all("/flows/bindings/", target=flow)
    password = protection._binding_of(bindings, protection.FIRST_FACTOR_MODEL, "password")
    validate = protection._binding_of(bindings, protection.SECOND_FACTOR_MODEL, "second-factor")
    order = _place(bindings, password, validate)
    changed: list[str] = []

    expired, made = _ensure_named(
        api, "/policies/expression/", EXPIRED_POLICY, {"expression": expired_expression(force)}
    )
    apply, made_apply = _ensure_named(
        api, "/policies/expression/", APPLY_POLICY, {"expression": apply_expression()}
    )
    if made or made_apply:
        changed.append("rules")

    stage, stage_changed = _ensure_prompt_stage(api, CHANGE_STAGE, CHANGE_FIELDS, [apply])
    if stage_changed:
        changed.append("password step")
    binding, made = _ensure_binding(
        api, flow, stage, order, {"evaluate_on_plan": False, "re_evaluate_policies": True}
    )
    if made:
        changed.append("step in the sign-in")
    if _bind_policy(api, str(binding["policybindingmodel_ptr_id"]), expired):
        changed.append("step condition")

    link, flow_changed = _ensure_flow(api)
    if flow_changed:
        changed.append("link flow")
    set_stage, stage_changed = _ensure_prompt_stage(api, SET_STAGE, SET_FIELDS, [apply])
    if stage_changed:
        changed.append("link steps")
    _, bound = _ensure_binding(api, link, set_stage, 10)
    if bound:
        changed.append("link order")
    return "changed " + ", ".join(changed) if changed else "unchanged"
