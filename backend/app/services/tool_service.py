from __future__ import annotations

import shutil
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.constants import JobStatus
from app.models import Favorite, Tool, ToolCategory
from app.schemas.tool import ToolCategoryOut, ToolOut
from app.services.health_service import worker_capabilities
from app.tools.registry import get_tool, public_tool
from app.tools.validation import normalize_params


def compute_availability(tool: Tool, capabilities: list[str]) -> tuple[str, bool, str]:
    definition = get_tool(tool.id)
    if not tool.enabled:
        return "disabled", False, "Disabled by an administrator"
    if definition is None:
        return "unavailable", False, "This tool is not present in the server registry"
    if definition.runtime == "planned":
        return (
            "planned",
            False,
            definition.notes or "This integration is planned and not available in the current release",
        )
    if definition.runtime == "binary":
        if tool.id in capabilities:
            return "available", True, "Installed in the execution worker"
        return (
            "unavailable",
            False,
            "The required binary is not installed in the execution worker. An administrator can extend the worker image.",
        )
    if definition.runtime == "service":
        if tool.id == "cyberchef":
            if not settings.cyberchef_url.strip():
                return (
                    "unavailable",
                    False,
                    "Set CYBERCHEF_URL to a CyberChef-compatible /bake service to enable this tool.",
                )
            return "available", True, "Configured CyberChef service"
        return "unavailable", False, "This service integration is not configured"
    return "available", True, "Native execution is available"


async def list_capabilities(db: AsyncSession) -> list[str]:
    _, capabilities, _ = await worker_capabilities(db)
    return capabilities


def serialize_tool(
    tool: Tool,
    definition_key: str | None,
    category_name: str,
    capabilities: list[str],
    favorites: set[str] | None = None,
) -> ToolOut:
    definition = get_tool(tool.id)
    status, available, reason = compute_availability(tool, capabilities)
    registry_public = public_tool(definition) if definition else {}
    return ToolOut(
        id=tool.id,
        name=tool.name,
        description=tool.description,
        category=tool.category_slug,
        category_name=category_name,
        icon=tool.icon,
        version=tool.version,
        runtime=tool.runtime,
        enabled=tool.enabled,
        available=available,
        availability_reason=reason,
        status=status,
        favorite=tool.id in (favorites or set()),
        requires_authorization=tool.requires_authorization,
        requires_file=tool.requires_file,
        requires_network=tool.requires_network,
        danger_level=tool.danger_level,
        tags=tool.tags or [],
        launch_route=tool.launch_route,
        supports_jobs=bool(registry_public.get("supports_jobs", True)) if definition else False,
        output_format=str(registry_public.get("output_format", "text")),
        docs_markdown=str(registry_public.get("docs_markdown", tool.docs)),
        notes=tool.notes,
        network_policy=str(registry_public.get("network_policy", "none")),
        parameters=registry_public.get("parameters", []),
        profiles=registry_public.get("profiles", []),
    )


async def favorite_ids(db: AsyncSession, user_id: str) -> set[str]:
    rows = (await db.execute(select(Favorite.tool_id).where(Favorite.user_id == user_id))).scalars().all()
    return set(rows)


async def get_tool_out(
    db: AsyncSession,
    user_id: str,
    tool_id: str,
    capabilities: list[str] | None = None,
) -> ToolOut | None:
    row = await db.get(Tool, tool_id)
    if row is None:
        return None
    category = await db.get(ToolCategory, row.category_slug)
    favorites = await favorite_ids(db, user_id)
    if capabilities is None:
        capabilities = await list_capabilities(db)
    return serialize_tool(row, tool_id, category.name if category else row.category_slug, capabilities, favorites)


async def list_tools(
    db: AsyncSession,
    user_id: str,
    *,
    category: str | None = None,
    search: str | None = None,
    status: str | None = None,
    available_only: bool = False,
    favorites_only: bool = False,
) -> list[ToolOut]:
    capabilities = await list_capabilities(db)
    categories = {
        c.slug: c.name for c in (await db.execute(select(ToolCategory))).scalars().all()
    }
    favorites = await favorite_ids(db, user_id)
    query = select(Tool).order_by(Tool.sort_order, Tool.name)
    if category:
        query = query.where(Tool.category_slug == category)
    rows = (await db.execute(query)).scalars().all()
    result = [
        serialize_tool(row, row.id, categories.get(row.category_slug, row.category_slug), capabilities, favorites)
        for row in rows
    ]
    if search:
        needle = search.strip().lower()
        result = [
            t
            for t in result
            if needle in t.name.lower()
            or needle in t.description.lower()
            or needle in t.category_name.lower()
            or any(needle in tag.lower() for tag in t.tags)
        ]
    if status:
        result = [t for t in result if t.status == status]
    if available_only:
        result = [t for t in result if t.available]
    if favorites_only:
        result = [t for t in result if t.favorite]
    return result


async def list_categories(db: AsyncSession, user_id: str, capabilities: list[str] | None = None) -> list[ToolCategoryOut]:
    if capabilities is None:
        capabilities = await list_capabilities(db)
    categories = (
        await db.execute(select(ToolCategory).order_by(ToolCategory.sort_order))
    ).scalars().all()
    tools = (await db.execute(select(Tool))).scalars().all()
    by_category: dict[str, list[Tool]] = {}
    for tool in tools:
        by_category.setdefault(tool.category_slug, []).append(tool)
    output = []
    for category in categories:
        category_tools = by_category.get(category.slug, [])
        available = sum(
            1 for tool in category_tools if compute_availability(tool, capabilities)[1]
        )
        output.append(
            ToolCategoryOut(
                slug=category.slug,
                name=category.name,
                description=category.description,
                icon=category.icon,
                tool_count=len(category_tools),
                available_count=available,
            )
        )
    return output


async def validate_tool_for_job(
    db: AsyncSession,
    tool_id: str,
) -> tuple[Tool, str, list[str]]:
    row = await db.get(Tool, tool_id)
    if row is None:
        from app.core.errors import NotFoundError

        raise NotFoundError("Tool not found")
    capabilities = await list_capabilities(db)
    status, available, reason = compute_availability(row, capabilities)
    if not available:
        from app.core.errors import ValidationAppError

        raise ValidationAppError(f"{row.name} is not available: {reason}")
    definition = get_tool(tool_id)
    if definition is None or not definition.supports_jobs:
        from app.core.errors import ValidationAppError

        raise ValidationAppError("This tool uses a dedicated interface and does not accept job submissions")
    return row, definition.executor, capabilities


def local_binary_available(tool: Tool) -> bool:
    definition = get_tool(tool.id)
    return bool(definition and definition.binary and shutil.which(definition.binary))


def clamp_finding(item: dict[str, Any]) -> dict[str, Any]:
    severity = str(item.get("severity", "info")).lower()
    if severity not in {"critical", "high", "medium", "low", "info"}:
        severity = "info"
    return {
        "id": item.get("id"),
        "title": str(item.get("title", "Finding"))[:300],
        "severity": severity,
        "description": str(item.get("description", ""))[:4000],
        "recommendation": str(item.get("recommendation", ""))[:4000],
        "evidence": (str(item.get("evidence"))[:2000] if item.get("evidence") is not None else None),
    }


async def normalize_and_validate(db: AsyncSession, definition, raw_params: dict) -> dict[str, Any]:
    params = normalize_params(definition, raw_params)
    if definition.requires_file:
        from app.models import UploadedFile
        from app.core.errors import ValidationAppError

        file_id = params.get("file_id")
        file_row = await db.get(UploadedFile, file_id) if file_id else None
        if file_row is None:
            raise ValidationAppError("The selected upload was not found or has expired")
        params["_owner_user_id"] = file_row.user_id
        params["_original_name"] = file_row.original_name
    return params


def public_params(params: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in params.items() if not k.startswith("_")}
