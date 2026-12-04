from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.security import hash_password, validate_password_strength
from app.models import Tool, ToolCategory, User, UserSettings
from app.schemas.validators import normalize_email
from app.tools.registry import TOOLS
from app.core.constants import CATEGORY_SEED, Role
from app.services.config_service import seed_configs

logger = logging.getLogger("sudodesk.seed")


async def seed_registry(db: AsyncSession) -> None:
    categories = {
        c["slug"]: c for c in CATEGORY_SEED
    }
    existing_categories = {
        row.slug: row for row in (await db.execute(select(ToolCategory))).scalars().all()
    }
    for slug, data in categories.items():
        category = existing_categories.get(slug)
        if category is None:
            category = ToolCategory(**data)
            db.add(category)
        else:
            category.name = data["name"]
            category.description = data["description"]
            category.icon = data["icon"]
            category.sort_order = data["sort_order"]

    existing_tools = {row.id: row for row in (await db.execute(select(Tool))).scalars().all()}
    for index, definition in enumerate(TOOLS, start=1):
        tool = existing_tools.get(definition.id)
        if tool is None:
            tool = Tool(
                id=definition.id,
                category_slug=definition.category,
                name=definition.name,
                description=definition.description,
                icon=definition.icon,
                version=definition.version,
                runtime=definition.runtime,
                binary=definition.binary,
                enabled=True,
                requires_network=definition.network_policy in {"lab", "public-info", "fixed"},
                requires_file=definition.requires_file,
                requires_authorization=definition.requires_authorization,
                danger_level=definition.danger_level,
                execution_profile=definition.executor,
                launch_route=definition.launch_route,
                tags=definition.tags,
                docs=definition.docs,
                notes=definition.notes,
                sort_order=index,
            )
            db.add(tool)
        else:
            # Preserve admin-controlled fields: enabled and notes.
            tool.name = definition.name
            tool.category_slug = definition.category
            tool.description = definition.description
            tool.icon = definition.icon
            tool.version = definition.version
            tool.runtime = definition.runtime
            tool.binary = definition.binary
            tool.requires_network = definition.network_policy in {"lab", "public-info", "fixed"}
            tool.requires_file = definition.requires_file
            tool.requires_authorization = definition.requires_authorization
            tool.danger_level = definition.danger_level
            tool.execution_profile = definition.executor
            tool.launch_route = definition.launch_route
            tool.tags = definition.tags
            tool.docs = definition.docs
            tool.sort_order = index
    await seed_configs(db)
    await db.commit()


async def bootstrap_admin(db: AsyncSession) -> None:
    if not settings.bootstrap_admin_email or not settings.bootstrap_admin_password:
        return
    existing = (await db.execute(select(User).limit(1))).scalar_one_or_none()
    if existing is not None:
        return
    errors = validate_password_strength(settings.bootstrap_admin_password)
    if errors:
        logger.warning("bootstrap admin not created: %s", ", ".join(errors))
        return
    try:
        bootstrap_email = normalize_email(settings.bootstrap_admin_email)
    except ValueError:
        logger.warning(
            "bootstrap admin not created: BOOTSTRAP_ADMIN_EMAIL is not a valid email address"
        )
        return
    user = User(
        email=bootstrap_email,
        full_name=settings.bootstrap_admin_name,
        password_hash=await asyncio.to_thread(hash_password, settings.bootstrap_admin_password),
        role=Role.ADMIN.value,
    )
    db.add(user)
    await db.flush()
    db.add(UserSettings(user_id=user.id, preferences={}))
    await db.commit()
    logger.info("bootstrap administrator created: %s", user.email)


async def initialize_database() -> None:
    async with AsyncSessionLocal() as db:
        await seed_registry(db)
        await bootstrap_admin(db)
        await seed_configs(db)
        await db.commit()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)
