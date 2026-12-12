"""Configures authentik through its REST API (v3) for OpsTend.

Every OpsTend-facing action of the identity application is a command of this package
(`identity-glue <action>`), run in the glue container beside authentik. authentik is
configured only through its API, by these commands, never by hand.
"""

__version__ = "0.1.0"
