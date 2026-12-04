from __future__ import annotations

import argparse
import asyncio
import getpass
import sys

from sqlalchemy import inspect, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal, engine
from app.core.logging import configure_logging, logger
from app.core.security import hash_password, validate_password_strength
from app.models import Base, User, UserSettings
from app.schemas.validators import normalize_email
from app.services.seed import bootstrap_admin, seed_registry


def _email(value: str) -> str:
    try:
        return normalize_email(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


async def _has_tables() -> bool:
    async with engine.connect() as connection:
        names = await connection.run_sync(lambda sync: inspect(sync).get_table_names())
    return "users" in names


async def _create_tables() -> None:
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    logger.info("database tables created")


async def _init(create_tables: bool) -> None:
    if not await _has_tables():
        if not create_tables:
            raise SystemExit(
                "Database tables are missing. Run `alembic upgrade head` first, "
                "or pass --create-tables for local development only."
            )
        if settings.environment == "production":
            raise SystemExit("Refusing to create tables automatically in production; run Alembic migrations")
        await _create_tables()
    async with AsyncSessionLocal() as db:
        await seed_registry(db)
        await bootstrap_admin(db)
    logger.info("registry and configuration seeded")


async def _create_admin(email: str, full_name: str, password: str, update: bool) -> None:
    errors = validate_password_strength(password)
    if errors:
        raise SystemExit("; ".join(errors))
    if not await _has_tables():
        raise SystemExit("Database tables are missing. Run `alembic upgrade head` first.")
    async with AsyncSessionLocal() as db:
        user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
        if user is not None and not update:
            raise SystemExit("An account with that email already exists; pass --update to reset its password")
        if user is None:
            user = User(
                email=email,
                full_name=full_name or "Administrator",
                password_hash=await asyncio.to_thread(hash_password, password),
                role="admin",
                is_active=True,
            )
            db.add(user)
            await db.flush()
            db.add(UserSettings(user_id=user.id, preferences={}))
        else:
            user.password_hash = await asyncio.to_thread(hash_password, password)
            user.role = "admin"
            user.is_active = True
            user.failed_login_count = 0
            user.locked_until = None
        await db.commit()
        logger.info("administrator %s %s", email, "updated" if update else "created")


async def _check() -> None:
    async with AsyncSessionLocal() as db:
        await db.execute(select(1))
        if await _has_tables():
            users = await db.execute(select(User.id))
            logger.info("database reachable; %d user(s) present", len(users.scalars().all()))
        else:
            logger.warning("database reachable but tables are missing; run alembic upgrade head")


async def _seed() -> None:
    if not await _has_tables():
        raise SystemExit("Database tables are missing. Run `alembic upgrade head` first.")
    async with AsyncSessionLocal() as db:
        await seed_registry(db)


async def _run(args: argparse.Namespace) -> None:
    if args.command == "create-tables":
        if settings.environment == "production" and not args.force:
            raise SystemExit(
                "Refusing to create tables automatically in production. Use Alembic, or pass --force."
            )
        await _create_tables()
    elif args.command == "init":
        await _init(args.create_tables)
    elif args.command == "seed":
        await _seed()
    elif args.command == "check":
        await _check()
    elif args.command == "create-admin":
        password = args.password
        if not password:
            first = getpass.getpass("Admin password: ")
            second = getpass.getpass("Confirm password: ")
            if first != second:
                raise SystemExit("Passwords do not match")
            password = first
        await _create_admin(args.email, args.name, password, args.update)
    else:
        raise SystemExit(f"Unknown command: {args.command}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="SudoDesk administrative CLI. Credentials are never printed.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init_parser = sub.add_parser("init", help="Seed tool registry, configs and optional bootstrap admin")
    init_parser.add_argument(
        "--create-tables",
        action="store_true",
        help="Create tables directly (local development only; prefer Alembic)",
    )

    sub.add_parser("seed", help="Seed or refresh the tool registry and default configuration")
    sub.add_parser("check", help="Check database connectivity")

    create_tables = sub.add_parser("create-tables", help="Create tables from SQLAlchemy metadata (development)")
    create_tables.add_argument("--force", action="store_true", help="Allow in production (not recommended)")

    admin = sub.add_parser("create-admin", help="Create or update an administrator")
    admin.add_argument("--email", required=True, type=_email)
    admin.add_argument("--name", default="SudoDesk Administrator")
    admin.add_argument(
        "--password",
        default="",
        help="Prefer omitting this so the password is prompted instead of stored in shell history",
    )
    admin.add_argument("--update", action="store_true", help="Reset the password if the account exists")

    return parser


async def main_async() -> None:
    configure_logging(settings.environment, settings.debug)
    args = build_parser().parse_args()
    try:
        await _run(args)
    finally:
        await engine.dispose()


def main() -> None:
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
