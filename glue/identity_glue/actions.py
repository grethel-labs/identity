"""Every action of the glue, by the id the adapter gives it."""

from __future__ import annotations

from identity_glue import clients, directory, guards, people, status, sync
from identity_glue.core import Action

ACTIONS: dict[str, Action] = {
    "status": Action(status.status),
    "admin-password": Action(status.admin_password, uses_api=False),
    "source-status": Action(directory.source_status),
    "source-sync": Action(sync.source_sync),
    "groups-list": Action(directory.groups_list),
    "guard-add": Action(guards.guard_add, arguments=(1, 2)),
    "guard-remove": Action(guards.guard_remove, arguments=(1, 1)),
    "guard-list": Action(guards.guard_list),
    "client-key-add": Action(clients.client_key_add, takes_input=True, arguments=(0, 5)),
    "client-key-revoke": Action(clients.client_key_revoke, arguments=(1, 1)),
    "client-key-remove": Action(clients.client_key_remove, takes_input=True),
    "people": Action(people.people),
    "person-known": Action(people.person_known, takes_input=True),
    "guest-add": Action(people.guest_add, takes_input=True),
    "guest-remove": Action(people.guest_remove, takes_input=True),
    "mfa-reset": Action(people.mfa_reset, takes_input=True),
    "emergency-enrol": Action(people.emergency_enrol),
}
