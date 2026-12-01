"""Versioned, additive database schema migrations."""

from __future__ import annotations

import threading
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

from core.database import get_engine
from models.schema import Base

_migration_lock = threading.Lock()


def _apply_v1(connection: Connection) -> None:
    """Create durable consent and break-glass records without altering old tables."""
    metadata = Base.metadata
    for name in ("consent_events", "break_glass_sessions"):
        table = metadata.tables[name]
        table.create(connection, checkfirst=True)
        for index in table.indexes:
            index.create(connection, checkfirst=True)


_MIGRATIONS = {1: _apply_v1}


def migrate_schema(engine: Engine | None = None) -> int:
    """Apply unapplied additive migrations and return the latest schema version.

    Migration state is recorded transactionally. Existing tables are never rebuilt;
    each migration creates only its explicitly declared new tables and indexes.
    """
    target_engine = engine or get_engine()
    with _migration_lock, target_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE IF NOT EXISTS datalife_schema_versions "
            "(version INTEGER PRIMARY KEY, applied_at TIMESTAMP NOT NULL)"
        )
        current = connection.execute(
            text("SELECT MAX(version) FROM datalife_schema_versions")
        ).scalar_one()
        current_version = int(current or 0)

        for version in sorted(_MIGRATIONS):
            if version <= current_version:
                continue
            migration = _MIGRATIONS[version]
            migration(connection)
            connection.execute(
                text(
                    "INSERT INTO datalife_schema_versions (version, applied_at) "
                    "VALUES (:version, :applied_at)"
                ),
                {
                    "version": version,
                    "applied_at": datetime.now(timezone.utc).isoformat(),
                },
            )
            current_version = version

    return current_version
