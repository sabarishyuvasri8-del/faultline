"""SQLAlchemy 2.x async schema & engine (Postgres+JSONB/pgvector in prod, SQLite zero-Docker in dev)."""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from packages.core.config import get_settings
from packages.core.contracts import utc_now

# Native JSONB on PostgreSQL, portable JSON on SQLite dev/CI
PortableJSON = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class RunRow(Base):
    __tablename__ = "runs"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    target_id: Mapped[str] = mapped_column(String(64), index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(200))
    mode: Mapped[str] = mapped_column(String(20), default="mock")  # mock | live | snapshot
    posture: Mapped[str] = mapped_column(String(40), default="unprotected")
    state: Mapped[str] = mapped_column(String(32), default="QUEUED", index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    parent_run_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    forked_from_node_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    seed: Mapped[int] = mapped_column(Integer, default=42)
    chaos_profile_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    patch_bundle_json: Mapped[dict[str, Any] | None] = mapped_column(PortableJSON, nullable=True)
    budget_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    usage_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    summary_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    is_judge_snapshot: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class RunNodeRow(Base):
    __tablename__ = "run_nodes"
    __table_args__ = (UniqueConstraint("run_id", "node_key", name="uq_run_node_key"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    node_key: Mapped[str] = mapped_column(String(80))
    label: Mapped[str] = mapped_column(String(160))
    role: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32), default="PENDING", index=True)
    attempt: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    version: Mapped[int] = mapped_column(Integer, default=1)
    depends_on_json: Mapped[list[str]] = mapped_column(PortableJSON, default=list)
    capability_scope_json: Mapped[list[str]] = mapped_column(PortableJSON, default=list)
    input_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    output_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    attempts_history_json: Mapped[list[dict[str, Any]]] = mapped_column(PortableJSON, default=list)
    output_schema_valid: Mapped[bool] = mapped_column(Boolean, default=True)
    critique_json: Mapped[dict[str, Any] | None] = mapped_column(PortableJSON, nullable=True)
    policy_decisions_json: Mapped[list[dict[str, Any]]] = mapped_column(PortableJSON, default=list)
    faults_injected_json: Mapped[list[dict[str, Any]]] = mapped_column(PortableJSON, default=list)
    model_id: Mapped[str] = mapped_column(String(100), default="deterministic")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class RunEventRow(Base):
    __tablename__ = "run_events"
    __table_args__ = (Index("ix_run_events_run_seq", "run_id", "seq"),)

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    payload_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    idempotency_key: Mapped[str | None] = mapped_column(String(128), unique=True, nullable=True)
    trace_id: Mapped[str] = mapped_column(String(64), default="")
    span_id: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SpanRow(Base):
    __tablename__ = "spans"

    span_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_span_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    trace_id: Mapped[str] = mapped_column(String(64), index=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    op_name: Mapped[str] = mapped_column(String(64))
    attrs_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="OK")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    ended_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ApprovalRow(Base):
    __tablename__ = "approvals"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[str] = mapped_column(String(64))
    action_summary: Mapped[str] = mapped_column(Text)
    proposed_tool_call_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    risk_tier: Mapped[str] = mapped_column(String(32), default="irreversible")
    decision_nonce_hash: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(24), default="pending", index=True)
    decided_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class DLQItemRow(Base):
    __tablename__ = "dlq_items"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[str] = mapped_column(String(64))
    node_key: Mapped[str] = mapped_column(String(80))
    error_class: Mapped[str] = mapped_column(String(32))
    last_error: Mapped[str] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    payload_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)
    replay_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class MemoryItemRow(Base):
    __tablename__ = "memory_items"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    layer: Mapped[str] = mapped_column(String(24), index=True)  # episodic | semantic | procedural
    content: Mapped[str] = mapped_column(Text)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    embedding_json: Mapped[list[float]] = mapped_column(PortableJSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class IdempotencyKeyRow(Base):
    __tablename__ = "idempotency_keys"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    request_hash: Mapped[str] = mapped_column(String(128))
    response_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class SpendLedgerRow(Base):
    __tablename__ = "spend_ledger"

    day_utc: Mapped[str] = mapped_column(String(16), primary_key=True)
    spent_usd: Mapped[float] = mapped_column(Float, default=0.0)
    reserved_usd: Mapped[float] = mapped_column(Float, default=0.0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)


class SyntheticExampleRow(Base):
    __tablename__ = "synthetic_examples"

    example_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_run_id: Mapped[str] = mapped_column(String(64), index=True)
    target_id: Mapped[str] = mapped_column(String(64), index=True)
    failure_type: Mapped[str] = mapped_column(String(64), index=True)
    mast_code: Mapped[str] = mapped_column(String(24), index=True)
    split: Mapped[str] = mapped_column(String(16), index=True)  # train | val | holdout_eval
    record_json: Mapped[dict[str, Any]] = mapped_column(PortableJSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class ConnectedAppRow(Base):
    __tablename__ = "connected_apps"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    name: Mapped[str] = mapped_column(String(120))
    endpoint: Mapped[str] = mapped_column(String(512))
    status: Mapped[str] = mapped_column(String(24), default="unreachable")  # connected | reachable | unreachable
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    tools_count: Mapped[int] = mapped_column(Integer, default=0)
    tools_json: Mapped[list[str]] = mapped_column(PortableJSON, default=list)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _normalize_async_db_url(url: str) -> str:
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


def _configure_sqlite_engine(eng: AsyncEngine) -> None:
    if eng.dialect.name != "sqlite":
        return

    @event.listens_for(eng.sync_engine, "connect")
    def _set_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


def get_engine(database_url: str | None = None) -> AsyncEngine:
    global _engine
    if database_url is not None:
        norm = _normalize_async_db_url(database_url)
        if norm.startswith("sqlite") and ":///" in norm and ":memory:" not in norm:
            path = norm.split(":///", 1)[1]
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
        eng = create_async_engine(norm, pool_pre_ping=True, future=True)
        _configure_sqlite_engine(eng)
        return eng

    if _engine is None:
        url = _normalize_async_db_url(get_settings().database_url)
        if url.startswith("sqlite") and ":///" in url and ":memory:" not in url:
            path = url.split(":///", 1)[1]
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
        _engine = create_async_engine(url, pool_pre_ping=True, future=True)
        _configure_sqlite_engine(_engine)
    return _engine


def get_session_factory(engine: AsyncEngine | None = None) -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if engine is not None:
        return async_sessionmaker(engine, expire_on_commit=False)
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _session_factory


async def init_db(engine: AsyncEngine | None = None) -> None:
    eng = engine or get_engine()
    async with eng.begin() as conn:
        if eng.dialect.name == "postgresql":
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.run_sync(Base.metadata.create_all)
        if eng.dialect.name == "sqlite":
            await conn.execute(text("PRAGMA journal_mode=WAL"))
            await conn.execute(text("PRAGMA foreign_keys=ON"))
