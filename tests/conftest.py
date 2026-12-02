"""Shared test fixtures.

Point the process at a temporary file-backed SQLite database for the whole session
(no PostgreSQL needed) and clear durable state between tests.
"""

from __future__ import annotations

import pytest

from core import database
from core.database import session_scope
from core.migrations import migrate_schema
from models.schema import BreakGlassSession, ConsentEventRecord, MerkleBlock
from services import documents as documents_service


@pytest.fixture(scope="session")
def sqlite_url(tmp_path_factory: pytest.TempPathFactory) -> str:
    return f"sqlite:///{tmp_path_factory.mktemp('db') / 'test.sqlite'}"


@pytest.fixture(autouse=True)
def database_isolation(sqlite_url: str):
    """Configure the SQLite engine, ensure tables exist, and start each test clean.

    Reconfiguring per test keeps isolation robust even if a test swaps the engine to
    its own database file, because the next test resets it here.
    """
    database.configure_engine(sqlite_url)
    migrate_schema()
    database.create_all()
    with session_scope() as session:
        documents_service.delete_all(session)
        session.query(ConsentEventRecord).delete()
        session.query(BreakGlassSession).delete()
        session.query(MerkleBlock).delete()
    yield
    database.configure_engine(sqlite_url)
