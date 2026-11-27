"""Local forge: a tiny GitHub-like pull-request service used by Nightshift.

* :mod:`nightshift.forge.server` -- the HTTP service (JSON API, docs host, web view).
* :mod:`nightshift.forge.client` -- a stdlib-only client with retry/backoff.
* :mod:`nightshift.forge.seed`   -- the deterministic demo seeder.
"""

from .client import ForgeClient, ForgeError

__all__ = ["ForgeClient", "ForgeError", "make_server", "serve"]


def make_server(*args, **kwargs):
    """Lazy wrapper around :func:`nightshift.forge.server.make_server`."""
    from .server import make_server as _make_server

    return _make_server(*args, **kwargs)


def serve(*args, **kwargs):
    """Lazy wrapper around :func:`nightshift.forge.server.serve`."""
    from .server import serve as _serve

    return _serve(*args, **kwargs)
