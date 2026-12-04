"""SudoDesk isolated terminal gateway.

Bridges an authenticated backend WebSocket to a PTY-backed bash process inside
this container. The gateway:

* verifies the HMAC token minted by the backend (session, user, expiry),
* runs each session in its own temporary workspace,
* applies CPU, memory, process and file-descriptor limits in the child,
* enforces idle and absolute session timeouts,
* never mounts the host filesystem, Docker socket or backend secrets.

It is intentionally minimal and has no shell command parser of its own: the
shell's stdin/stdout is forwarded verbatim.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import hmac
import json
import os
import pty
import re
import resource
import signal
import struct
import termios
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from websockets.exceptions import ConnectionClosed
from websockets.server import serve

SECRET = (os.environ.get("TERMINAL_GATEWAY_SECRET") or os.environ.get("SECRET_KEY") or "").encode("utf-8")
HOST = os.environ.get("TERMINAL_GATEWAY_HOST", "0.0.0.0")
PORT = int(os.environ.get("TERMINAL_GATEWAY_PORT", "8081"))
HEALTH_PORT = int(os.environ.get("TERMINAL_GATEWAY_HEALTH_PORT", "8082"))
IDLE_SECONDS = int(os.environ.get("TERMINAL_GATEWAY_IDLE_SECONDS", "1800"))
WORKSPACE_ROOT = Path(os.environ.get("TERMINAL_WORKSPACE_ROOT", "/workspaces"))
MEMORY_LIMIT_BYTES = int(os.environ.get("TERMINAL_MEMORY_LIMIT_BYTES", str(256 * 1024 * 1024)))
CPU_SECONDS = int(os.environ.get("TERMINAL_CPU_SECONDS", "120"))
PROCESS_LIMIT = int(os.environ.get("TERMINAL_PROCESS_LIMIT", "64"))
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def verify_token(token: str, session_id: str) -> tuple[str, int] | None:
    """Return (user_id, expiry) when the token is valid for this session."""
    if not SECRET:
        return None
    parts = token.split(":")
    if len(parts) != 4:
        return None
    token_session, user_id, expiry_raw, signature = parts
    if token_session != session_id or not user_id:
        return None
    if not SAFE_ID_RE.fullmatch(token_session) or not SAFE_ID_RE.fullmatch(user_id):
        return None
    try:
        expiry = int(expiry_raw)
    except ValueError:
        return None
    if expiry <= int(time.time()):
        return None
    payload = f"{token_session}:{user_id}:{expiry_raw}"
    expected = hmac.new(SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return None
    return user_id, expiry


def _tasks_owned_by_current_uid() -> int:
    """Count processes/threads owned by this UID via /proc.

    Linux enforces RLIMIT_NPROC per *task*, not per process, so thread-heavy
    processes must be included or the limit is computed too low.
    """
    uid = os.getuid()
    count = 0
    try:
        entries = os.listdir("/proc")
    except OSError:
        return 0
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            if os.stat(f"/proc/{entry}").st_uid != uid:
                continue
            try:
                count += len(os.listdir(f"/proc/{entry}/task"))
            except OSError:
                count += 1
        except OSError:
            continue
    return count


def _limit_child_resources() -> None:
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES))
    # RLIMIT_NPROC counts every process owned by the UID, not just this shell.
    # A fixed 64 would make fork() fail immediately whenever the UID already
    # owns more processes (for example when running outside a dedicated
    # container). Allow the configured headroom above the current count instead.
    current = _tasks_owned_by_current_uid()
    target = current + PROCESS_LIMIT
    _, hard = resource.getrlimit(resource.RLIMIT_NPROC)
    if hard != resource.RLIM_INFINITY:
        target = min(target, int(hard))
    resource.setrlimit(resource.RLIMIT_NPROC, (target, target))
    resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _spawn_shell(workspace: Path) -> tuple[int, int]:
    workspace.mkdir(parents=True, exist_ok=True)
    try:
        workspace.chmod(0o700)
    except OSError:
        pass

    pid, fd = pty.fork()
    if pid == 0:  # child
        try:
            _limit_child_resources()
            os.chdir(workspace)
            env = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": str(workspace),
                "TERM": "xterm-256color",
                "LANG": "C.UTF-8",
                "PS1": "\\u@sudodesk:\\w$ ",
                "HISTFILE": str(workspace / ".bash_history"),
            }
            os.execvpe("/bin/bash", ["/bin/bash", "--noprofile", "--norc", "-i"], env)
        except Exception:
            os._exit(127)
    else:
        return pid, fd


def _set_window_size(fd: int, cols: int, rows: int) -> None:
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", max(1, rows), max(1, cols), 0, 0))
    except OSError:
        pass


async def _read_pty(fd: int, websocket) -> None:
    while True:
        try:
            data = await asyncio.to_thread(os.read, fd, 65536)
        except OSError:
            return
        if not data:
            return
        await websocket.send(data.decode("utf-8", errors="replace"))


async def _write_pty(fd: int, websocket, deadline: float) -> None:
    while True:
        remaining = min(IDLE_SECONDS, max(1, int(deadline - time.time())))
        try:
            message = await asyncio.wait_for(websocket.recv(), timeout=remaining)
        except asyncio.TimeoutError:
            await websocket.send("\r\n\x1b[33mSession timed out.\x1b[0m\r\n")
            return
        if isinstance(message, bytes):
            message = message.decode("utf-8", errors="ignore")
        if message.startswith("{"):
            try:
                control = json.loads(message)
            except json.JSONDecodeError:
                control = None
            if isinstance(control, dict) and control.get("type") == "resize":
                try:
                    cols = int(control.get("cols", 80))
                    rows = int(control.get("rows", 24))
                except (TypeError, ValueError):
                    continue
                _set_window_size(fd, cols, rows)
                continue
        try:
            await asyncio.to_thread(os.write, fd, message.encode("utf-8"))
        except OSError:
            return


async def handle(websocket, path: str | None = None) -> None:
    request_path = (
        path
        or getattr(getattr(websocket, "request", None), "path", "")
        or getattr(websocket, "path", "")
        or ""
    )
    parsed = urlsplit(request_path)
    components = [part for part in parsed.path.split("/") if part]
    if len(components) != 2 or components[0] != "ws":
        await websocket.close(code=4404, reason="Unknown gateway route")
        return
    session_id = components[1]
    token = parse_qs(parsed.query).get("token", [""])[0]
    verified = verify_token(token, session_id)
    if verified is None:
        await websocket.close(code=4401, reason="Invalid or expired terminal token")
        return

    user_id, expiry = verified
    workspace = WORKSPACE_ROOT / user_id.replace("/", "_")[:80] / session_id.replace("/", "_")[:80]
    pid, fd = _spawn_shell(workspace)
    _set_window_size(fd, 100, 30)
    await websocket.send(
        "\x1b[38;5;42mSudoDesk isolated shell\x1b[0m\r\n"
        "\x1b[38;5;244mRestricted container · no host access · session is audited\x1b[0m\r\n\r\n"
    )

    read_task = asyncio.create_task(_read_pty(fd, websocket))
    write_task = asyncio.create_task(_write_pty(fd, websocket, float(expiry)))
    try:
        done, pending = await asyncio.wait(
            {read_task, write_task}, return_when=asyncio.FIRST_COMPLETED
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            try:
                task.result()
            except (ConnectionClosed, asyncio.CancelledError):
                pass
    except ConnectionClosed:
        pass
    finally:
        # The shell must not outlive the WebSocket, even when one of the pump
        # tasks returns first (idle timeout, absolute expiry or client close).
        for task in (read_task, write_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(read_task, write_task, return_exceptions=True)
        try:
            os.kill(pid, signal.SIGHUP)
        except ProcessLookupError:
            pass
        try:
            await asyncio.to_thread(os.close, fd)
        except OSError:
            pass
        try:
            await websocket.close()
        except Exception:
            pass


async def health_server() -> None:
    async def respond(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b'{"status":"ok","service":"terminal-gateway"}'
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(respond, HOST, HEALTH_PORT)
    async with server:
        await server.serve_forever()


async def main() -> None:
    if not SECRET:
        raise SystemExit("TERMINAL_GATEWAY_SECRET (or SECRET_KEY) must be configured")
    WORKSPACE_ROOT.mkdir(parents=True, exist_ok=True)
    health = asyncio.create_task(health_server())
    async with serve(handle, HOST, PORT, ping_interval=20, ping_timeout=20, max_size=1_000_000):
        await asyncio.Future()
    health.cancel()


if __name__ == "__main__":
    asyncio.run(main())
