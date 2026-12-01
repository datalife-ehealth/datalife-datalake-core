"""Versioned schema migration regression tests."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session

from core.migrations import migrate_schema
from models.schema import Base, Document


def test_migration_upgrades_a_legacy_sqlite_schema_idempotently(tmp_path):
    database_path = tmp_path / "legacy.sqlite"
    engine = create_engine(f"sqlite:///{database_path}")
    old_names = {"users", "projects", "documents", "crisis_records", "merkle_blocks"}
    old_tables = [table for table in Base.metadata.sorted_tables if table.name in old_names]
    Base.metadata.create_all(engine, tables=old_tables)

    with Session(engine) as session, session.begin():
        session.add(
            Document(
                subject_key="syn-0123456789abcdef",
                kind="json",
                object_key="a" * 32,
                payload_sha256="b" * 64,
                media_type="application/json",
                created_at=datetime.now(timezone.utc),
            )
        )

    assert "consent_events" not in inspect(engine).get_table_names()
    assert migrate_schema(engine) == 1
    assert migrate_schema(engine) == 1
    tables = set(inspect(engine).get_table_names())
    assert {"consent_events", "break_glass_sessions", "datalife_schema_versions"} <= tables
    consent_indexes = {index["name"] for index in inspect(engine).get_indexes("consent_events")}
    assert "ix_consent_subject_purpose_time" in consent_indexes

    with Session(engine) as session:
        assert session.scalar(select(Document.subject_key)) == "syn-0123456789abcdef"
        assert session.scalar(text("SELECT COUNT(*) FROM datalife_schema_versions")) == 1

    engine.dispose()
