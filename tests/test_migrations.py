"""Versioned schema migration regression tests."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import Mock

from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.orm import Session

from core.migrations import (
    _MIGRATION_ADVISORY_LOCK_KEY,
    _acquire_database_migration_lock,
    migrate_schema,
)
from models.schema import Base, Document


def test_database_migration_lock_uses_dialect_specific_locking():
    postgres_connection = Mock()
    postgres_connection.dialect.name = "postgresql"
    _acquire_database_migration_lock(postgres_connection)
    postgres_connection.exec_driver_sql.assert_called_once_with(
        f"SELECT pg_advisory_xact_lock({_MIGRATION_ADVISORY_LOCK_KEY})"
    )

    sqlite_connection = Mock()
    sqlite_connection.dialect.name = "sqlite"
    _acquire_database_migration_lock(sqlite_connection)
    sqlite_connection.exec_driver_sql.assert_called_once_with("BEGIN IMMEDIATE")


def test_sqlite_migration_acquires_write_lock_before_version_table(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'migration.sqlite'}")
    statements: list[str] = []

    def capture_statement(*args):
        statements.append(args[2])

    event.listen(engine, "before_cursor_execute", capture_statement)
    try:
        assert migrate_schema(engine) == 1
    finally:
        event.remove(engine, "before_cursor_execute", capture_statement)

    lock_index = next(
        index
        for index, statement in enumerate(statements)
        if "BEGIN IMMEDIATE" in statement
    )
    version_table_index = next(
        index
        for index, statement in enumerate(statements)
        if "CREATE TABLE IF NOT EXISTS datalife_schema_versions" in statement
    )
    assert lock_index < version_table_index


def test_migration_upgrades_a_legacy_sqlite_schema_idempotently(tmp_path):
    database_path = tmp_path / "legacy.sqlite"
    engine = create_engine(f"sqlite:///{database_path}")
    old_names = {"users", "projects", "documents", "crisis_records", "merkle_blocks"}
    old_tables = [
        table for table in Base.metadata.sorted_tables if table.name in old_names
    ]
    Base.metadata.create_all(engine, tables=old_tables)

    with Session(engine) as session, session.begin():
        session.add(
            Document(
                subject_key="syn-0123456789abcdef",
                kind="json",
                object_key="a" * 32,
                payload_sha256="b" * 64,
                media_type="application/json",
                created_at=datetime.now(UTC),
            )
        )

    assert "consent_events" not in inspect(engine).get_table_names()
    assert migrate_schema(engine) == 1
    assert migrate_schema(engine) == 1
    tables = set(inspect(engine).get_table_names())
    assert {
        "consent_events",
        "break_glass_sessions",
        "datalife_schema_versions",
    } <= tables
    consent_indexes = {
        index["name"] for index in inspect(engine).get_indexes("consent_events")
    }
    assert "ix_consent_subject_purpose_time" in consent_indexes

    with Session(engine) as session:
        assert session.scalar(select(Document.subject_key)) == "syn-0123456789abcdef"
        assert (
            session.scalar(text("SELECT COUNT(*) FROM datalife_schema_versions")) == 1
        )

    engine.dispose()
