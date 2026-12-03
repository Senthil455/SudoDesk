from __future__ import annotations

from typing import Any

from sqlalchemy import Boolean, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin


class ToolCategory(Base):
    __tablename__ = "tool_categories"

    slug: Mapped[str] = mapped_column(String(60), primary_key=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    icon: Mapped[str] = mapped_column(String(50), nullable=False, default="terminal")
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    tools: Mapped[list["Tool"]] = relationship(back_populates="category")


class Tool(Base, TimestampMixin):
    __tablename__ = "tools"

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    category_slug: Mapped[str] = mapped_column(
        String(60), ForeignKey("tool_categories.slug", ondelete="RESTRICT"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    icon: Mapped[str] = mapped_column(String(50), nullable=False, default="terminal")
    version: Mapped[str] = mapped_column(String(40), nullable=False, default="n/a")
    runtime: Mapped[str] = mapped_column(String(20), nullable=False, default="planned")
    binary: Mapped[str | None] = mapped_column(String(60), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_network: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requires_file: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    requires_authorization: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    danger_level: Mapped[str] = mapped_column(String(20), default="low", nullable=False)
    execution_profile: Mapped[str | None] = mapped_column(String(60), nullable=True)
    launch_route: Mapped[str | None] = mapped_column(String(120), nullable=True)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    docs: Mapped[str] = mapped_column(Text, default="", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    category: Mapped[ToolCategory] = relationship(back_populates="tools")
