"""The adapter of a release: the glue as the signed image of that release.

    python scripts/release_adapter.py VERSION IMAGE@DIGEST < adapter.yaml > opstend-adapter.yaml

The adapter in the repository builds the glue from source (`build`, `build_context`,
`dockerfile`); a release publishes the glue image and an adapter that names it by tag
and digest instead, with the release's version. Everything else stays as it is,
comments included.
"""

from __future__ import annotations

import re
import sys

DIGEST = re.compile(r"^ghcr\.io/grethel-labs/identity-glue@sha256:[0-9a-f]{64}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$")


def released(text: str, version: str, image: str) -> str:
    if not VERSION.match(version):
        raise ValueError(f"not a version: {version}")
    if not DIGEST.match(image):
        raise ValueError(f"not the glue image by digest: {image}")
    name, digest = image.split("@")
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    skip_block = False
    for line in lines:
        if skip_block:
            if line.startswith((" ", "\t")) or not line.strip():
                continue
            skip_block = False
        if line.startswith("build:"):
            skip_block = True
            continue
        if line.startswith("version: "):
            out.append(f'version: "{version}"\n')
            continue
        if re.match(r"^    build_context: glue\s*$", line):
            out.append(f"    image: {name}:{version}@{digest}\n")
            continue
        if re.match(r"^    dockerfile: Containerfile\s*$", line):
            continue
        out.append(line)
    result = "".join(out)
    if f"image: {name}:{version}@{digest}" not in result or "build_context" in result:
        raise ValueError("the adapter's glue service is not where it was expected")
    return result


def main() -> int:
    sys.stdout.write(released(sys.stdin.read(), sys.argv[1], sys.argv[2]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
