"""Load the adapter with OpsTend's own model, as OpsTend does when it is imported.

    python scripts/opstend_check.py integration/opstend/adapter.yaml

Run with the Python of an environment that has OpsTend installed (CI installs its main
branch). Parts of the contracts that OpsTend's main branch does not know yet (the
forward-auth block, the panel, the panel fields of actions, the Directory as a used
slot) are named and left out before the check, so that everything else is still held
to OpsTend's model; once OpsTend knows them, they are checked like the rest.
"""

from __future__ import annotations

import copy
import sys
import typing
from pathlib import Path
from typing import Any

import yaml
from opstend.deploy import spec
from opstend.workloads import catalog, models

PANEL_ACTION_FIELDS = ("read", "input", "role", "preview", "secret")


def known_slots() -> set[str]:
    return set(typing.get_args(models.UsableSlot))


def without_the_unknown(data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    out = copy.deepcopy(data)
    notes: list[str] = []
    fields = catalog.Adapter.model_fields
    for name in ("forward_auth", "panel"):
        if name in out and name not in fields:
            del out[name]
            notes.append(f"OpsTend's main branch has no `{name}` yet; it is not checked")
    action_fields = catalog.ControlAction.model_fields
    unknown = [f for f in PANEL_ACTION_FIELDS if f not in action_fields]
    if unknown:
        for action in out.get("actions", []):
            for f in unknown:
                action.pop(f, None)
        notes.append(f"OpsTend's main branch has no action fields {', '.join(unknown)} yet")
    slots = known_slots()
    kept = [u for u in out.get("uses", []) if u["slot"] in slots]
    if len(kept) != len(out.get("uses", [])):
        dropped = sorted({u["slot"] for u in out["uses"]} - slots)
        notes.append(f"OpsTend's main branch cannot use the slots {', '.join(dropped)} yet")
        out["uses"] = kept
    return out, notes


def main() -> int:
    path = Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    # OpsTend's import refuses anchors and aliases: they could expand a small file.
    if any(isinstance(t, (yaml.AnchorToken, yaml.AliasToken)) for t in yaml.scan(text)):
        print("::error title=YAML anchors::OpsTend refuses adapters with anchors or aliases")
        return 1
    data = yaml.safe_load(text)
    checked, notes = without_the_unknown(data)
    for note in notes:
        print(f"::notice title=not in OpsTend yet::{note}")
    adapter = catalog.Adapter.model_validate(checked)
    problems = spec.validate(spec.WorkloadSpec(name=adapter.id, services=adapter.services))
    for problem in problems:
        kind = "error" if problem.blocking else "warning"
        print(f"::{kind} title={problem.rule}::{problem.service}: {problem.message}")
    if any(p.blocking for p in problems):
        return 1
    workload = adapter.instantiate(
        "identity-ci", "identity", {"base_url": "https://auth.example.org"}, {}
    )
    print(
        f"ok: OpsTend reads {path} as {adapter.id} {adapter.version} "
        f"with the services {', '.join(s.name for s in workload.services)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
