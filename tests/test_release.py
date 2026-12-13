"""The adapter a release publishes, and the glue the repository's adapter builds."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from release_adapter import released

ROOT = Path(__file__).resolve().parents[1]

ADAPTER = (ROOT / "integration/opstend/adapter.yaml").read_text(encoding="utf-8")
IMAGE = "ghcr.io/grethel-labs/identity-glue@sha256:" + "ab" * 32


def test_a_release_names_the_glue_image_by_digest() -> None:
    text = released(ADAPTER, "0.2.0", IMAGE)
    data = yaml.safe_load(text)
    glue = next(s for s in data["services"] if s["name"] == "glue")
    assert glue["image"] == "ghcr.io/grethel-labs/identity-glue:0.2.0@sha256:" + "ab" * 32
    assert "build_context" not in glue
    assert "dockerfile" not in glue
    assert "build" not in data
    assert data["version"] == "0.2.0"
    original = yaml.safe_load(ADAPTER)
    for key in set(original) - {"build", "version", "services"}:
        assert data[key] == original[key], key
    others = [s for s in original["services"] if s["name"] != "glue"]
    assert [s for s in data["services"] if s["name"] != "glue"] == others


@pytest.mark.parametrize(
    ("version", "image"),
    [("v0.2.0", IMAGE), ("0.2.0", "ghcr.io/grethel-labs/identity-glue:0.2.0"), ("0.2.0", "x")],
)
def test_wrong_release_values_are_refused(version: str, image: str) -> None:
    with pytest.raises(ValueError, match="not"):
        released(ADAPTER, version, image)


def test_the_fake_speaks_the_authentik_the_adapter_runs() -> None:
    spec = json.loads((ROOT / "tests/authentik_api.json").read_text())
    match = re.search(r"ghcr\.io/goauthentik/server:([0-9.]+)@", ADAPTER)
    assert match is not None
    assert spec["version"] == match.group(1)


def git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)


def test_the_adapter_builds_the_glue_of_this_tree() -> None:
    """OpsTend builds the glue from the commit in `build`: its glue/ is this one."""
    build = yaml.safe_load(ADAPTER).get("build")
    if build is None:
        pytest.skip("the glue is named by its image")
    commit = build["commit"]
    if git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        if os.environ.get("CI"):
            pytest.fail(f"the commit {commit} the adapter builds is not in the repository")
        pytest.skip(f"{commit} is not here; CI fetches it")
    diff = git("diff", "--stat", commit, "HEAD", "--", "glue/")
    assert diff.returncode == 0, diff.stderr
    changed = git("diff", "--stat", "HEAD", "--", "glue/").stdout
    assert diff.stdout == "", f"glue/ changed since {commit}; point `build.commit` at the newest"
    assert changed == "", "glue/ has changes that are not committed"
