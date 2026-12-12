"""Every action of the glue, by the id the adapter gives it."""

from __future__ import annotations

from identity_glue import directory, status
from identity_glue.core import Action

ACTIONS: dict[str, Action] = {
    "status": Action(status.status),
    "admin-password": Action(status.admin_password, uses_api=False),
    "source-status": Action(directory.source_status),
    "groups-list": Action(directory.groups_list),
}
