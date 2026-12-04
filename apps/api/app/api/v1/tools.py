from __future__ import annotations

from fastapi import APIRouter, Query
from sqlalchemy import select

from app.api.deps import CurrentUser, DBSession
from app.core.database import utcnow
from app.core.errors import ConflictError, NotFoundError
from app.models import Favorite, Tool, ToolCategory
from app.schemas.common import Message
from app.schemas.tool import FavoriteCreate, ToolCategoryOut, ToolOut, ToolStatusOut
from app.services.health_service import worker_capabilities
from app.services.tool_service import (
    compute_availability,
    favorite_ids,
    get_tool_out,
    list_categories,
    list_tools,
    serialize_tool,
)

router = APIRouter(tags=["Tools"])


@router.get("/tools", response_model=list[ToolOut])
async def tools_endpoint(
    user: CurrentUser,
    db: DBSession,
    category: str | None = Query(None, max_length=60),
    search: str | None = Query(None, max_length=100),
    status: str | None = Query(None, pattern="^(available|unavailable|planned|disabled)$"),
    available: bool = Query(False),
    favorites: bool = Query(False),
) -> list[ToolOut]:
    return await list_tools(
        db,
        user.id,
        category=category,
        search=search,
        status=status,
        available_only=available,
        favorites_only=favorites,
    )


@router.get("/tools/categories", response_model=list[ToolCategoryOut])
async def categories_endpoint(user: CurrentUser, db: DBSession) -> list[ToolCategoryOut]:
    return await list_categories(db, user.id)


@router.get("/tools/{tool_id}", response_model=ToolOut)
async def tool_detail_endpoint(tool_id: str, user: CurrentUser, db: DBSession) -> ToolOut:
    tool = await get_tool_out(db, user.id, tool_id)
    if tool is None:
        raise NotFoundError("Tool not found")
    return tool


@router.get("/tools/{tool_id}/status", response_model=ToolStatusOut)
async def tool_status_endpoint(tool_id: str, user: CurrentUser, db: DBSession) -> ToolStatusOut:
    tool = await db.get(Tool, tool_id)
    if tool is None:
        raise NotFoundError("Tool not found")
    _, capabilities, _ = await worker_capabilities(db)
    status, available, reason = compute_availability(tool, capabilities)
    return ToolStatusOut(
        id=tool.id,
        status=status,
        available=available,
        reason=reason,
        checked_at=utcnow(),
    )


@router.get("/favorites", response_model=list[ToolOut])
async def favorites_endpoint(user: CurrentUser, db: DBSession) -> list[ToolOut]:
    return await list_tools(db, user.id, favorites_only=True)


@router.post("/favorites", response_model=Message, status_code=201)
async def add_favorite(payload: FavoriteCreate, user: CurrentUser, db: DBSession) -> Message:
    tool = await db.get(Tool, payload.tool_id)
    if tool is None:
        raise NotFoundError("Tool not found")
    existing = await db.get(Favorite, (user.id, payload.tool_id))
    if existing is not None:
        return Message(message="Tool is already a favorite")
    db.add(Favorite(user_id=user.id, tool_id=payload.tool_id, created_at=utcnow()))
    await db.commit()
    return Message(message="Added to favorites")


@router.delete("/favorites/{tool_id}", response_model=Message)
async def remove_favorite(tool_id: str, user: CurrentUser, db: DBSession) -> Message:
    existing = await db.get(Favorite, (user.id, tool_id))
    if existing is None:
        raise NotFoundError("Favorite not found")
    await db.delete(existing)
    await db.commit()
    return Message(message="Removed from favorites")
