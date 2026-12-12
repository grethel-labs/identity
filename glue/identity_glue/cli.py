"""The command `identity-glue <action> [arguments]`."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    print(f"identity-glue: {' '.join(args) or 'no action'} is not implemented yet", file=sys.stderr)
    return 2
