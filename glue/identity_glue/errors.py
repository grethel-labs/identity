"""Errors the glue reports to a person."""


class GlueError(Exception):
    """Something the person can read and act on; printed as the envelope's `error`."""
