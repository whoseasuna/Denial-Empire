"""SQLAlchemy models: website users, Instagram accounts, logs and bulk jobs."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    inspect,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker


def utcnow() -> datetime:
    """Timezone-naive UTC timestamp suitable for SQLite DateTime columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


DATA_DIR = Path(os.getenv("DATA_DIR", str(Path(__file__).resolve().parent / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)


def normalize_database_url(url: str) -> str:
    """Accept Render/Heroku-style postgres URLs and pin the psycopg2 driver.

    SQLAlchemy 2.x rejects the bare ``postgres://`` and ``postgresql://`` schemes
    that hosting providers (including Render's ``fromDatabase`` connection
    string) hand out. Everything after the scheme — host, credentials, query
    string such as ``sslmode=require`` — is preserved.
    """
    if not url:
        return url
    for scheme in ("postgres://", "postgresql://"):
        if url.startswith(scheme):
            return "postgresql+psycopg2://" + url[len(scheme) :]
    return url


DATABASE_URL = normalize_database_url(
    os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'igpanel.db'}")
)

if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(
        DATABASE_URL, connect_args={"check_same_thread": False}
    )
else:
    # Postgres on Render: survive idle disconnects and long-lived web processes.
    engine = create_engine(
        DATABASE_URL,
        pool_pre_ping=True,
        pool_recycle=300,
        pool_size=5,
        max_overflow=10,
    )
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    """Declarative base for all application models."""


class User(Base):
    """A user of this web panel (not an Instagram account)."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(Text)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class IGAccount(Base):
    """An Instagram account with an encrypted instagrapi session."""

    __tablename__ = "ig_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, index=True)
    # Owner of this Instagram account; admins may use every account.
    owner_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("users.id"), nullable=True, index=True
    )
    owner: Mapped[User | None] = relationship("User", lazy="joined")
    user_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Fernet token of json.dumps(client.get_settings()); no raw password is stored.
    enc_settings: Mapped[str] = mapped_column(Text)
    proxy: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_mode: Mapped[str] = mapped_column(String(32), default="manual")
    delay_min: Mapped[int] = mapped_column(Integer, default=2)
    delay_max: Mapped[int] = mapped_column(Integer, default=8)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active/expired/banned
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # Per-account daily action counters and configurable limits.
    counter_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    like_count: Mapped[int] = mapped_column(Integer, default=0)
    comment_count: Mapped[int] = mapped_column(Integer, default=0)
    follow_count: Mapped[int] = mapped_column(Integer, default=0)
    daily_like_limit: Mapped[int] = mapped_column(Integer, default=200)
    daily_comment_limit: Mapped[int] = mapped_column(Integer, default=50)
    daily_follow_limit: Mapped[int] = mapped_column(Integer, default=30)


class ActionLog(Base):
    """One row per attempted Instagram action (never contains secrets)."""

    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    account_id: Mapped[int] = mapped_column(Integer, ForeignKey("ig_accounts.id"), index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    target_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(20))  # ok / error
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class Job(Base):
    """A queued bulk operation processed sequentially by the in-process worker."""

    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    account_id: Mapped[int] = mapped_column(Integer, ForeignKey("ig_accounts.id"), index=True)
    action: Mapped[str] = mapped_column(String(64))
    targets_json: Mapped[str] = mapped_column(Text)
    params_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued/running/done/failed
    total: Mapped[int] = mapped_column(Integer, default=0)
    processed: Mapped[int] = mapped_column(Integer, default=0)
    succeeded: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


def get_db():
    """Yield a per-request SQLAlchemy session and always close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create tables and add owner_id to databases from earlier versions."""
    Base.metadata.create_all(bind=engine)
    columns = {c["name"] for c in inspect(engine).get_columns("ig_accounts")}
    if "owner_id" not in columns:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE ig_accounts ADD COLUMN owner_id INTEGER"))
            admin_id = conn.execute(
                text("SELECT id FROM users WHERE is_admin = :flag ORDER BY id LIMIT 1"),
                {"flag": True},
            ).scalar()
            first_id = conn.execute(
                text("SELECT id FROM users ORDER BY id LIMIT 1")
            ).scalar()
            owner_id = admin_id or first_id
            if owner_id is not None:
                conn.execute(
                    text("UPDATE ig_accounts SET owner_id = :owner_id"),
                    {"owner_id": owner_id},
                )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_ig_accounts_owner_id "
                    "ON ig_accounts (owner_id)"
                )
            )
