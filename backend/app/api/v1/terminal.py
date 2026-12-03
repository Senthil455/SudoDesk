from __future__ import annotations

import asyncio
import time
from datetime import timedelta
from urllib.parse import quote

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import CurrentUser, DBSession
from app.core.config import settings
from app.core.constants import TerminalStatus
from app.core.database import AsyncSessionLocal, utcnow
from app.core.errors import ConflictError, ForbiddenError, NotFoundError
from app.core.security import hash_token, sign_terminal_token
from app.models import AuthSession, TerminalSession, User
from app.schemas.common import Message
from app.schemas.terminal import TerminalCreateRequest, TerminalSessionListOut, TerminalSessionOut
from app.services.audit import record_audit, record_audit_standalone
from app.services.config_service import get_bool_config
from app.services.terminal_emulator import (
    banner,
    execute_command,
    initialize_shell,
    prompt_for,
)

router = APIRouter(prefix="/terminal", tags=["Terminal"])


def _ws_origin_allowed(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return True  # Non-browser clients still require the session cookie.
    allowed = set(settings.origins)
    if origin in allowed:
        return True
    host = websocket.headers.get("host", "")
    return bool(host and origin.replace("http://", "https://").split("://")[-1] == host)


async def _get_session_for_user(db: AsyncSession, session_id: str, user_id: str) -> TerminalSession:
    row = await db.get(TerminalSession, session_id)
    if row is None or row.user_id != user_id:
        raise NotFoundError("Terminal session not found")
    return row


def _out(row: TerminalSession) -> TerminalSessionOut:
    return TerminalSessionOut(
        id=row.id,
        name=row.name,
        status=row.status,
        mode=row.mode,
        created_at=row.created_at,
        last_active_at=row.last_active_at,
        expires_at=row.expires_at,
        ws_url=f"/api/v1/terminal/sessions/{row.id}/ws",
    )


@router.post("/sessions", response_model=TerminalSessionOut, status_code=201)
async def create_terminal_session(
    payload: TerminalCreateRequest,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> TerminalSessionOut:
    enabled = await get_bool_config(db, "terminal_enabled", settings.terminal_enabled)
    if not enabled:
        raise ForbiddenError("Terminal access is disabled by an administrator")
    now = utcnow()
    # Expire stale sessions and enforce a per-user concurrent limit.
    stale = (
        await db.execute(
            select(TerminalSession).where(
                TerminalSession.status == TerminalStatus.ACTIVE.value,
                TerminalSession.expires_at <= now,
            )
        )
    ).scalars().all()
    for row in stale:
        row.status = TerminalStatus.EXPIRED.value
        row.closed_at = now
    active = (
        await db.execute(
            select(TerminalSession).where(
                TerminalSession.user_id == user.id,
                TerminalSession.status == TerminalStatus.ACTIVE.value,
            )
        )
    ).scalars().all()
    if len(active) >= 3:
        raise ConflictError("You already have three active terminal sessions. Close one first.")
    mode = "gateway" if settings.terminal_gateway_url else "local-emulator"
    session = TerminalSession(
        id=str(__import__("uuid").uuid4()),
        user_id=user.id,
        name=payload.name.strip()[:80] or "Terminal",
        status=TerminalStatus.ACTIVE.value,
        mode=mode,
        last_active_at=now,
        expires_at=now + timedelta(minutes=settings.terminal_session_ttl_minutes),
    )
    db.add(session)
    await record_audit(
        db,
        action="terminal.opened",
        request=request,
        user_id=user.id,
        resource_type="terminal",
        resource_id=session.id,
        metadata={"mode": mode},
    )
    await db.commit()
    return _out(session)


@router.get("/sessions", response_model=TerminalSessionListOut)
async def list_terminal_sessions(user: CurrentUser, db: DBSession) -> TerminalSessionListOut:
    rows = (
        await db.execute(
            select(TerminalSession)
            .where(TerminalSession.user_id == user.id)
            .order_by(TerminalSession.created_at.desc())
            .limit(20)
        )
    ).scalars().all()
    return TerminalSessionListOut(items=[_out(row) for row in rows], total=len(rows))


@router.delete("/sessions/{session_id}", response_model=Message)
async def close_terminal_session(
    session_id: str,
    request: Request,
    user: CurrentUser,
    db: DBSession,
) -> Message:
    row = await _get_session_for_user(db, session_id, user.id)
    if row.status == TerminalStatus.ACTIVE.value:
        row.status = TerminalStatus.CLOSED.value
        row.closed_at = utcnow()
        await record_audit(
            db,
            action="terminal.closed",
            request=request,
            user_id=user.id,
            resource_type="terminal",
            resource_id=row.id,
        )
        await db.commit()
    return Message(message="Terminal session closed")


async def _authenticate_terminal_ws(websocket: WebSocket) -> tuple[User, TerminalSession] | None:
    if not _ws_origin_allowed(websocket):
        await websocket.close(code=4403, reason="Origin not allowed")
        return None
    token = websocket.cookies.get(settings.session_cookie_name)
    if not token:
        await websocket.close(code=4401, reason="Authentication required")
        return None
    async with AsyncSessionLocal() as db:
        auth_row = (
            await db.execute(
                select(AuthSession, User)
                .join(User, User.id == AuthSession.user_id)
                .where(AuthSession.token_hash == hash_token(token))
            )
        ).first()
        if auth_row is None:
            await websocket.close(code=4401, reason="Authentication required")
            return None
        auth_session, user = auth_row
        expires = auth_session.expires_at if auth_session.expires_at.tzinfo else auth_session.expires_at.replace(
            tzinfo=utcnow().tzinfo
        )
        if auth_session.revoked_at is not None or expires <= utcnow() or not user.is_active:
            await websocket.close(code=4401, reason="Session expired")
            return None
        # URL path session id is parsed by the caller; retrieve here from scope.
        session_id = websocket.path_params.get("session_id", "")
        terminal = await db.get(TerminalSession, session_id)
        if terminal is None or terminal.user_id != user.id:
            await websocket.close(code=4404, reason="Session not found")
            return None
        if terminal.status != TerminalStatus.ACTIVE.value:
            await websocket.close(code=4409, reason="Session is closed")
            return None
        terminal_expires = terminal.expires_at if terminal.expires_at.tzinfo else terminal.expires_at.replace(
            tzinfo=utcnow().tzinfo
        )
        if terminal_expires <= utcnow():
            terminal.status = TerminalStatus.EXPIRED.value
            await db.commit()
            await websocket.close(code=4409, reason="Session expired")
            return None
        return user, terminal


async def _mark_session_closed(session_id: str) -> None:
    async with AsyncSessionLocal() as db:
        row = await db.get(TerminalSession, session_id)
        if row is not None and row.status == TerminalStatus.ACTIVE.value:
            row.status = TerminalStatus.CLOSED.value
            row.closed_at = utcnow()
            await db.commit()


async def _local_terminal(websocket: WebSocket, user: User, terminal: TerminalSession) -> None:
    await websocket.accept()
    root = (settings.terminal_workspace_dir / user.id / terminal.id).resolve()
    workspace_root = settings.terminal_workspace_dir.resolve()
    if not root.is_relative_to(workspace_root):
        await websocket.close(code=1011)
        return
    shell = initialize_shell(root)
    await websocket.send_text(banner("local-emulator"))
    await websocket.send_text(prompt_for(shell))
    buffer = ""
    skip_escape = 0
    idle_seconds = max(60, settings.terminal_idle_timeout_minutes * 60)
    try:
        while True:
            remaining = idle_seconds
            expires = terminal.expires_at if terminal.expires_at.tzinfo else terminal.expires_at.replace(
                tzinfo=utcnow().tzinfo
            )
            seconds_to_expiry = max(1, int((expires - utcnow()).total_seconds()))
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=min(remaining, seconds_to_expiry))
            except asyncio.TimeoutError:
                await websocket.send_text("\r\n\x1b[33mSession timed out.\x1b[0m\r\n")
                break
            for char in data:
                if skip_escape:
                    skip_escape -= 1
                    continue
                if char == "\x1b":
                    skip_escape = 2
                    continue
                if char in {"\r", "\n"}:
                    await websocket.send_text("\r\n")
                    line = buffer.strip()
                    buffer = ""
                    if line:
                        await record_audit_standalone(
                            action="terminal.command",
                            user_id=user.id,
                            resource_type="terminal",
                            resource_id=terminal.id,
                            metadata={"command": line[:500]},
                        )
                    output, should_exit = await execute_command(line, shell)
                    if output:
                        await websocket.send_text(output)
                    if should_exit:
                        await websocket.close()
                        return
                    await websocket.send_text(prompt_for(shell))
                elif char in {"\x7f", "\b"}:
                    if buffer:
                        buffer = buffer[:-1]
                        await websocket.send_text("\b \b")
                elif char == "\x03":
                    buffer = ""
                    await websocket.send_text("^C\r\n")
                    await websocket.send_text(prompt_for(shell))
                elif char == "\x0c":
                    await websocket.send_text("\x1b[2J\x1b[H")
                    await websocket.send_text(prompt_for(shell) + buffer)
                elif char.isprintable():
                    if len(buffer) >= 1000:
                        continue
                    buffer += char
                    await websocket.send_text(char)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        await _mark_session_closed(terminal.id)


async def _gateway_terminal(websocket: WebSocket, user: User, terminal: TerminalSession) -> None:
    import websockets

    secret = settings.terminal_gateway_secret or settings.secret_key
    expires = terminal.expires_at if terminal.expires_at.tzinfo else terminal.expires_at.replace(
        tzinfo=utcnow().tzinfo
    )
    token = sign_terminal_token(terminal.id, user.id, secret, expires)
    url = settings.terminal_gateway_url.rstrip("/") + f"/ws/{terminal.id}?token={quote(token)}"
    await websocket.accept()
    try:
        async with websockets.connect(url, ping_interval=20, ping_timeout=20, max_size=1_000_000) as gateway:
            await record_audit_standalone(
                action="terminal.gateway_connected",
                user_id=user.id,
                resource_type="terminal",
                resource_id=terminal.id,
            )

            async def client_to_gateway() -> None:
                while True:
                    message = await websocket.receive()
                    if message["type"] == "websocket.disconnect":
                        return
                    if message.get("text") is not None:
                        await gateway.send(message["text"])
                    elif message.get("bytes") is not None:
                        await gateway.send(message["bytes"])

            async def gateway_to_client() -> None:
                async for message in gateway:
                    if isinstance(message, bytes):
                        await websocket.send_bytes(message)
                    else:
                        await websocket.send_text(message)

            tasks = {
                asyncio.create_task(client_to_gateway()),
                asyncio.create_task(gateway_to_client()),
            }
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for task in done:
                try:
                    task.result()
                except Exception:
                    pass
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        try:
            await websocket.send_text(
                "\r\n\x1b[31mTerminal gateway unavailable. Contact your administrator.\x1b[0m\r\n"
            )
        except Exception:
            pass
    finally:
        await _mark_session_closed(terminal.id)
        try:
            await websocket.close()
        except Exception:
            pass


@router.websocket("/sessions/{session_id}/ws")
async def terminal_websocket(websocket: WebSocket, session_id: str) -> None:
    auth = await _authenticate_terminal_ws(websocket)
    if auth is None:
        return
    user, terminal = auth
    if terminal.mode == "gateway":
        await _gateway_terminal(websocket, user, terminal)
    else:
        await _local_terminal(websocket, user, terminal)
