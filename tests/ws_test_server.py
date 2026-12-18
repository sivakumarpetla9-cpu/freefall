"""Cross-platform WebSocket test transport.

POSIX tests use real unix sockets under /tmp (short paths, as before).
Windows has no asyncio unix-server support, so there the tests bind an
ephemeral 127.0.0.1 TCP port instead, keeping the requested ws:// path.
"""

from __future__ import annotations

import sys
from contextlib import asynccontextmanager
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit, urlunsplit

from websockets.asyncio.client import connect, unix_connect
from websockets.asyncio.server import serve, unix_serve


def socket_dir() -> TemporaryDirectory:
    """A temporary directory for test sockets: /tmp on POSIX keeps paths short."""
    return TemporaryDirectory(dir=None if sys.platform == "win32" else "/tmp")


@asynccontextmanager
async def ws_endpoint(handler, path, *, process_request=None):
    """Serve `handler` and yield a connect(uri, **kwargs) factory."""
    hub = getattr(handler, "__self__", None)
    if process_request is None and hasattr(hub, "process_request"):
        process_request = hub.process_request

    if sys.platform != "win32":
        async with unix_serve(handler, str(path), process_request=process_request):
            def unix_connect_to(uri: str, **kwargs):
                if "additional_headers" not in kwargs and hasattr(hub, "auth_headers"):
                    kwargs["additional_headers"] = hub.auth_headers()
                return unix_connect(str(path), uri=uri, **kwargs)

            yield unix_connect_to
        return

    async with serve(handler, "127.0.0.1", 0, origins=[None], process_request=process_request) as server:
        port = server.sockets[0].getsockname()[1]

        def connect_to(uri: str, **kwargs):
            parts = urlsplit(uri)
            if "additional_headers" not in kwargs and hasattr(hub, "auth_headers"):
                kwargs["additional_headers"] = hub.auth_headers()
            return connect(
                urlunsplit((parts.scheme, f"127.0.0.1:{port}", parts.path, parts.query, parts.fragment)),
                proxy=None,
                **kwargs,
            )

        yield connect_to


@asynccontextmanager
async def ws_connection(handler, path, uri="ws://localhost/v1/session", **kwargs):
    """Serve `handler` and yield one connected client websocket."""
    async with ws_endpoint(handler, path) as connect_to:
        async with connect_to(uri, **kwargs) as ws:
            yield ws
