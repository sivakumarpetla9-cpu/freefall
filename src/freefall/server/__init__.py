"""WebSocket sessions and an owner-only local control channel.

POSIX uses a unix socket in ~/.freefall (0700). Windows has no asyncio unix
server, so there the control channel is a loopback TCP port; its port and a
random per-run token go to ~/.freefall/control-<port>.json, protected by the
user profile's ACLs, and every request must carry that token.
"""

import asyncio
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import weakref
from collections.abc import Callable
from contextlib import suppress
from http import HTTPStatus
from pathlib import Path
from urllib.parse import urlsplit

from websockets.asyncio.server import serve as listen
from websockets.exceptions import ConnectionClosed, InvalidMessage, InvalidUpgrade

from ..redact import remember_secret
from .dispatch import DryRunOnly
from .session import Session, loads_strict, validate_c2b_envelope


def _is_loopback_host(host_header: str) -> bool:
    """True when an HTTP Host header or bind address names a loopback host."""
    if not isinstance(host_header, str):
        return False
    raw = host_header.strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return False
    try:
        parts = urlsplit(f"ws://{raw}")
    except ValueError:
        return False
    if parts.username is not None or parts.password is not None or parts.path or parts.query or parts.fragment:
        return False
    host = (parts.hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "::1"} or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _single_header(headers, name: str) -> str | None:
    if hasattr(headers, "get_all"):
        values = headers.get_all(name)
        if len(values) != 1:
            return None
        return values[0]
    val = headers.get(name)
    return val if isinstance(val, str) else None


def auth_headers(
    token: str, *, timestamp: float | None = None, nonce: str | None = None
) -> dict[str, str]:
    """Build single-use authentication headers for a /v1/session WebSocket upgrade."""
    ts = time.time() if timestamp is None else float(timestamp)
    return {
        "Authorization": f"Bearer {token}",
        "X-Freefall-Timestamp": f"{ts:.6f}",
        "X-Freefall-Nonce": nonce if nonce is not None else secrets.token_hex(16),
    }


def session_token_path(port: int) -> Path:
    """Owner-only per-launch WebSocket session token file alongside the control endpoint."""
    return socket_path(port).with_name(f"session-{port}.json")


_WIN_PERMISSIVE_ACE_RE = re.compile(
    r"(?:^|[\s\\])(?:everyone|authenticated users|builtin\\users|users):", re.I
)
_WIN_SID_RE = re.compile(r"\bS-1-\d+(?:-\d+)+\b")


def _ensure_private_windows_dir(directory: Path) -> None:
    """Verify ~/.freefall is not a symlink and holds private per-user ACLs."""
    if directory.exists() and directory.is_symlink():
        raise PermissionError("~/.freefall must not be a symlink")
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise PermissionError("~/.freefall must be a real directory")

    acl = subprocess.run(
        ["icacls", str(directory)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if acl.returncode != 0:
        raise PermissionError("unable to verify ~/.freefall permissions")
    if not any(_WIN_PERMISSIVE_ACE_RE.search(line) for line in acl.stdout.splitlines()):
        return

    who = subprocess.run(
        ["whoami", "/user"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    sid_match = _WIN_SID_RE.search(who.stdout)
    if who.returncode != 0 or sid_match is None:
        raise PermissionError("unable to determine current Windows user SID for ~/.freefall")
    user_sid = sid_match.group(0)

    tighten = subprocess.run(
        [
            "icacls",
            str(directory),
            "/inheritance:r",
            "/remove",
            "*S-1-1-0",
            "/remove",
            "*S-1-5-11",
            "/remove",
            "*S-1-5-32-545",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            f"*{user_sid}:(OI)(CI)F",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if tighten.returncode != 0:
        raise PermissionError("failed to apply private per-user ACLs on ~/.freefall")

    recheck = subprocess.run(
        ["icacls", str(directory)],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if recheck.returncode != 0 or any(_WIN_PERMISSIVE_ACE_RE.search(line) for line in recheck.stdout.splitlines()):
        raise PermissionError("~/.freefall must have private per-user ACLs")


def socket_path(port):
    directory = Path.home() / ".freefall"
    if sys.platform == "win32":
        _ensure_private_windows_dir(directory)
        return directory / f"control-{port}.json"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.stat()
    if info.st_uid == os.getuid() and info.st_mode & 0o077 and not info.st_mode & 0o022:
        # Made earlier under the default umask: others could read it but never
        # write to it, so nothing can have been planted and tightening is safe.
        directory.chmod(0o700)
        info = directory.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError("~/.freefall must be private (0700)")
    return directory / f"control-{port}.sock"


class Hub:
    def __init__(
        self,
        cfg,
        *,
        auth_token: str | None = None,
        token_ttl_s: float = 86400.0,
        replay_window_s: float = 300.0,
        clock: Callable[[], float] | None = None,
    ):
        self.cfg = cfg
        self.sessions = set()
        if auth_token is None:
            self.auth_token = secrets.token_hex(32)
        else:
            if not isinstance(auth_token, str) or len(auth_token) < 32:
                raise ValueError("auth_token must be at least 32 characters")
            self.auth_token = auth_token
        remember_secret(self.auth_token)
        self._clock = clock or time.time
        self.token_issued_at = self._clock()
        self.token_ttl_s = float(token_ttl_s)
        self.replay_window_s = float(replay_window_s)
        self._seen_nonces: dict[str, float] = {}
        self._authed_connections: weakref.WeakSet = weakref.WeakSet()

    def auth_headers(self) -> dict[str, str]:
        """Single-use valid auth headers for tests and local clients."""
        return auth_headers(self.auth_token, timestamp=self._clock())

    def _authenticate_request(self, headers) -> tuple[int, str] | None:
        auth = _single_header(headers, "Authorization")
        if auth is None or not auth.startswith("Bearer "):
            return (HTTPStatus.UNAUTHORIZED, "unauthorized")
        token = auth[7:]
        if not token or not hmac.compare_digest(token, self.auth_token):
            return (HTTPStatus.UNAUTHORIZED, "unauthorized")
        now = self._clock()
        if self.token_ttl_s > 0 and now > self.token_issued_at + self.token_ttl_s:
            return (HTTPStatus.UNAUTHORIZED, "expired session token")
        ts_raw = _single_header(headers, "X-Freefall-Timestamp")
        nonce = _single_header(headers, "X-Freefall-Nonce")
        if ts_raw is None or nonce is None:
            return (HTTPStatus.UNAUTHORIZED, "missing replay headers")
        try:
            ts = float(ts_raw)
        except ValueError:
            return (HTTPStatus.UNAUTHORIZED, "invalid credential timestamp")
        if not math.isfinite(ts) or abs(now - ts) > self.replay_window_s:
            return (HTTPStatus.UNAUTHORIZED, "expired credential")
        if not (16 <= len(nonce) <= 128) or not nonce.isascii() or any(c.isspace() for c in nonce):
            return (HTTPStatus.UNAUTHORIZED, "invalid credential nonce")
        cutoff = now - self.replay_window_s
        stale = [k for k, seen_at in self._seen_nonces.items() if seen_at < cutoff]
        for k in stale:
            del self._seen_nonces[k]
        if nonce in self._seen_nonces:
            return (HTTPStatus.UNAUTHORIZED, "replayed credential")
        if len(self._seen_nonces) >= 4096:
            oldest = next(iter(self._seen_nonces))
            del self._seen_nonces[oldest]
        self._seen_nonces[nonce] = now
        return None

    async def process_request(self, conn, request):
        has_origin = (
            bool(request.headers.get_all("Origin"))
            if hasattr(request.headers, "get_all")
            else request.headers.get("Origin") is not None
        )
        if has_origin:
            return conn.respond(HTTPStatus.FORBIDDEN, "forbidden origin\n")
        if (_single_header(request.headers, "Upgrade") or "").lower() != "websocket":
            return None
        host_header = _single_header(request.headers, "Host") or ""
        if not getattr(self.cfg, "allow_remote", False) and not _is_loopback_host(host_header):
            return conn.respond(HTTPStatus.FORBIDDEN, "non-loopback Host rejected\n")
        if request.path != "/v1/session":
            return conn.respond(HTTPStatus.NOT_FOUND, "expected /v1/session\n")
        err = self._authenticate_request(request.headers)
        if err is not None:
            return conn.respond(HTTPStatus(err[0]), err[1] + "\n")
        self._authed_connections.add(conn)
        return None

    async def websocket(self, ws):
        if ws.request.path != "/v1/session":
            await ws.close(1008, "expected /v1/session")
            return
        if ws not in self._authed_connections:
            host_header = _single_header(ws.request.headers, "Host") or ""
            if not getattr(self.cfg, "allow_remote", False) and not _is_loopback_host(host_header):
                await ws.close(1008, "non-loopback Host rejected")
                return
            err = self._authenticate_request(ws.request.headers)
            if err is not None:
                await ws.close(1008, err[1])
                return
        self._authed_connections.discard(ws)
        s = Session(self.cfg, ws)
        try:
            raw = await asyncio.wait_for(ws.recv(), 10)
            if not isinstance(raw, str):
                raise ValueError
            first = loads_strict(raw)
            if not isinstance(first, dict) or not isinstance(first.get("data"), dict):
                raise ValueError
            validate_c2b_envelope(first)
            if first["type"] != "session.create":
                raise ValueError
            await s.create(first["data"])
            self.sessions.add(s)
            async for msg in ws:
                try:
                    await s.receive(msg)
                except DryRunOnly as exc:
                    await s.emit("error", code="dry_run_only", message=str(exc))
                except (
                    ValueError,
                    TypeError,
                    KeyError,
                    AttributeError,
                    RecursionError,
                    OverflowError,
                    SyntaxError,
                    struct.error,
                    OSError,
                ):
                    await s.emit(
                        "error",
                        code="bad_event",
                        message="Invalid event or busy session",
                    )
        except (ValueError, TypeError, KeyError, IndexError, RecursionError, TimeoutError):
            await ws.close(1008, "invalid session.create or missing consent")
        except ConnectionClosed:
            pass
        finally:
            self.sessions.discard(s)
            await s.close()

    async def control(self, reader, writer, *, token=None):
        try:
            req = json.loads(await asyncio.wait_for(reader.readline(), 5))
            if token is not None:  # Windows loopback port: anyone local can connect
                presented = req.pop("token", None) if isinstance(req, dict) else None
                if not isinstance(presented, str) or not hmac.compare_digest(presented, token):
                    raise ValueError("unauthorized")
            if not self.sessions:
                result = {"offline": True}
            elif len(self.sessions) > 1:
                raise ValueError("connect only one app for MCP control")
            else:
                result = {"value": await next(iter(self.sessions)).call(**req)}
        except ValueError as exc:
            result = {"error": str(exc)}
        except Exception:
            result = {"error": "control request failed"}
        try:
            writer.write(json.dumps(result).encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()
            with suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 1.0)


class _WindowsControl:
    """Loopback control server plus its endpoint file, removed on exit."""

    def __init__(self, server, path):
        self.server = server
        self.path = path

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        self.path.unlink(missing_ok=True)
        self.server.close()
        await self.server.wait_closed()
        return False


async def _start_windows_control(hub, path):
    token = secrets.token_hex(32)
    server = await asyncio.start_server(lambda r, w: hub.control(r, w, token=token), "127.0.0.1", 0, limit=256 << 10)
    path = Path(path)
    tmp = None
    try:
        fd, name = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
        tmp = Path(name)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"port": server.sockets[0].getsockname()[1], "token": token}))
        os.replace(tmp, path)
    except BaseException:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        server.close()
        await server.wait_closed()
        raise
    return _WindowsControl(server, path)


class _ProbeFilter(logging.Filter):
    """Drop websockets' "opening handshake failed" traceback when the peer was
    only checking the port: the macOS app connects and closes to see whether a
    brain is listening, and plain HTTP clients send `Connection: close`. Any
    other handshake failure keeps its traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        if record.getMessage() != "opening handshake failed" or not record.exc_info:
            return True
        exc = record.exc_info[1]
        probe = isinstance(exc, InvalidUpgrade) or (
            isinstance(exc, InvalidMessage) and isinstance(exc.__cause__, EOFError)
        )
        return not probe


def ws_logger() -> logging.Logger:
    log = logging.getLogger("freefall.server.ws")
    if not any(isinstance(f, _ProbeFilter) for f in log.filters):
        log.addFilter(_ProbeFilter())
    return log


class _SessionTokenFile:
    """Owner-only per-launch session token file, removed cleanly on server exit."""

    def __init__(self, path: Path, port: int, token: str):
        self.path = path
        self.port = port
        self.token = token

    async def __aenter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = None
        try:
            fd, name = tempfile.mkstemp(dir=str(self.path.parent), prefix=self.path.name + ".", suffix=".tmp")
            tmp = Path(name)
            if sys.platform != "win32":
                os.chmod(tmp, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"port": self.port, "token": self.token, "pid": os.getpid()}))
            os.replace(tmp, self.path)
        except BaseException:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
            raise
        return self

    async def __aexit__(self, *exc):
        self.path.unlink(missing_ok=True)
        return False


async def serve(host, port, cfg, *, auth_token: str | None = None):
    if not getattr(cfg, "allow_remote", False) and not _is_loopback_host(host):
        raise ValueError("non-loopback bind host requires allow_remote")
    hub = Hub(cfg, auth_token=auth_token)
    path = socket_path(port)
    async with listen(
        hub.websocket,
        host,
        port,
        max_size=8 << 20,
        origins=[None],
        process_request=hub.process_request,
        logger=ws_logger(),
    ) as ws_server:
        actual_port = ws_server.sockets[0].getsockname()[1]
        async with _SessionTokenFile(session_token_path(actual_port), actual_port, hub.auth_token):
            if sys.platform == "win32":
                control = await _start_windows_control(hub, path)
            else:
                control = await asyncio.start_unix_server(hub.control, path)
            async with control:
                await asyncio.Future()
