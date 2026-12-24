"""Restart, tamper, and fail-closed tests for the persisted audit chain."""

from __future__ import annotations

import json
import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from api.routes.access import audit_log
from core import database
from core.database import session_scope
from main import app
from models.schema import ConsentEventRecord, MerkleBlock
from services.audit import AuditChainError, verify_persisted_chain

SUBJECT = "syn-0123456789abcdef"
CANARY = "canary-record-content"


def _issue_otp(client: TestClient):
    return client.post(
        "/api/v1/access/otp",
        json={"subject_key": SUBJECT, "physician_id": "PHY-0001"},
    )


def _populate(count: int = 3) -> None:
    client = TestClient(app)
    for _ in range(count):
        assert _issue_otp(client).status_code == 200


def _set_block(at: int, **values) -> None:
    with session_scope() as session:
        row = session.execute(select(MerkleBlock).where(MerkleBlock.height == at)).scalar_one()
        for name, value in values.items():
            setattr(row, name, value)


def _snapshot() -> list[tuple]:
    with session_scope() as session:
        rows = session.execute(select(MerkleBlock).order_by(MerkleBlock.height)).scalars()
        return [(r.height, r.previous_hash, r.merkle_root, r.block_hash, r.body) for r in rows]


TAMPERING = [
    pytest.param({"body": json.dumps([{"note": CANARY}])}, "hash_mismatch", id="body"),
    pytest.param({"merkle_root": "f" * 64}, "hash_mismatch", id="merkle_root"),
    pytest.param({"block_hash": "f" * 64}, "hash_mismatch", id="block_hash"),
    pytest.param({"previous_hash": "f" * 64}, "broken_link", id="previous_hash"),
    pytest.param({"height": 7}, "height_gap", id="height"),
    pytest.param({"body": "{" + CANARY}, "malformed_body", id="invalid_json"),
    pytest.param({"body": json.dumps({"note": CANARY})}, "malformed_body", id="not_a_list"),
    pytest.param({"body": '["\\ud800"]'}, "malformed_body", id="lone_surrogate"),
]


def test_restart_preserves_height_and_verification(tmp_path):
    url = f"sqlite:///{tmp_path / 'restart.sqlite'}"
    database.configure_engine(url)
    with TestClient(app) as client:
        for _ in range(3):
            assert _issue_otp(client).status_code == 200
        before = audit_log()

    database.dispose_engine()
    database.configure_engine(url)

    with TestClient(app) as client:
        assert audit_log() == before
        assert client.get("/api/v1/audit/verify").json() == {"ok": True, "height": 3}
        assert _issue_otp(client).status_code == 200
        assert client.get("/api/v1/audit/verify").json() == {"ok": True, "height": 4}


@pytest.mark.parametrize(("values", "reason"), TAMPERING)
def test_tampering_fails_verification_and_startup(values, reason, caplog):
    _populate()
    _set_block(1, **values)

    with session_scope() as session, pytest.raises(AuditChainError) as error:
        verify_persisted_chain(session)
    assert (error.value.reason, error.value.at_height) == (reason, 1)

    response = TestClient(app).get("/api/v1/audit/verify")
    assert response.status_code == 200
    assert response.json() == {
        "ok": False,
        "height": 3,
        "reason": reason,
        "failed_at_height": 1,
    }

    with caplog.at_level(logging.INFO), pytest.raises(AuditChainError):
        with TestClient(app):
            pass
    assert "startup aborted" in caplog.text
    assert CANARY not in caplog.text


@pytest.mark.parametrize(("values", "_reason"), TAMPERING)
def test_damaged_tip_is_never_extended(values, _reason):
    _populate()
    _set_block(2, **values)
    before = _snapshot()

    response = _issue_otp(TestClient(app))

    assert response.status_code == 503
    assert response.json() == {"detail": "audit ledger failed integrity verification"}
    assert _snapshot() == before


def test_refused_append_rolls_back_related_state():
    _populate(1)
    _set_block(0, block_hash="f" * 64)

    response = TestClient(app).post(
        "/api/v1/access/consent",
        json={"subject_key": SUBJECT, "purpose": "care", "action": "grant"},
    )

    assert response.status_code == 503
    with session_scope() as session:
        assert session.query(ConsentEventRecord).count() == 0
