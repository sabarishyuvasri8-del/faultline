"""Optional DBOS Transact durable execution bridge.

Automatically wraps workflow execution with DBOS checkpointing when deployed on PostgreSQL
with ENABLE_DBOS=true. In SQLite dev/CI mode, FAULTLINE's explicit Postgres/SQLite CAS FSM
table provides equivalent deterministic step durability without requiring an external cluster.
"""

from __future__ import annotations

import logging
from typing import Any

from packages.core.config import get_settings

logger = logging.getLogger(__name__)
_dbos_launched = False


def maybe_launch_dbos() -> bool:
    """Launch in-process DBOS runtime only on Postgres with ENABLE_DBOS=true."""
    global _dbos_launched
    if _dbos_launched:
        return True
    settings = get_settings()
    if not (settings.enable_dbos and settings.is_postgres):
        return False
    try:
        from dbos import DBOS, DBOSConfig

        sync_url = (
            settings.database_url.replace("postgresql+psycopg://", "postgresql://")
            .replace("postgresql+asyncpg://", "postgresql://")
        )
        config: DBOSConfig = {
            "name": "faultline-control-plane",
            "system_database_url": sync_url,
        }
        DBOS(config=config)
        DBOS.launch()
        _dbos_launched = True
        logger.info("DBOS Transact durable runtime launched against PostgreSQL")
        return True
    except Exception as exc:
        logger.warning("DBOS launch skipped (falling back to explicit CAS FSM): %s", exc)
        return False


def durable_runtime_status() -> dict[str, Any]:
    settings = get_settings()
    return {
        "explicit_cas_fsm": True,
        "dbos_enabled": _dbos_launched,
        "dbos_configured": settings.enable_dbos and settings.is_postgres,
        "dialect": "postgresql" if settings.is_postgres else "sqlite",
    }
