from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.dialects import postgresql

from api.routes.access import audit_log
from core import database
from core.database import session_scope
from main import app
from models.schema import BreakGlassSession, ConsentEventRecord
from services.access_control import AccessController, GovernanceAccessService


def test_otp_expires_and_rejects_the_wrong_subject():
    clock = {"now": 1_700_000_000.0}
    controller = AccessController(
        "test-secret", {"PHY-0001"}, clock=lambda: clock["now"]
    )
    grant = controller.issue_otp("subj-1", "PHY-0001", ttl_seconds=60)
    assert controller.validate_otp(grant.token, "subj-1")
    assert controller.validate_otp(grant.token, "subj-2") is False
    clock["now"] += 61
    assert controller.validate_otp(grant.token, "subj-1") is False


def test_glass_break_requires_a_master_physician_id():
    controller = AccessController("test-secret", {"PHY-0001"}, clock=lambda: 10.0)
    with pytest.raises(PermissionError):
        controller.glass_break("PHY-9999", "subj-1", "unconscious")
    grant = controller.glass_break("PHY-0001", "subj-1", "unconscious")
    assert grant.kind == "GLASS_BREAK"
    assert grant.subject_key == "subj-1"


def test_consent_and_governed_access_persist_across_engine_reconfiguration(sqlite_url):
    client = TestClient(app)
    subject_key = "syn-0123456789abcdef"
    response = client.post(
        "/api/v1/access/consent",
        json={"subject_key": subject_key, "purpose": "research", "action": "grant"},
    )
    assert response.status_code == 200
    effective_at = response.json()["effective_at"]

    database.configure_engine(sqlite_url)
    with session_scope() as session:
        consent = session.query(ConsentEventRecord).one()
        assert consent.subject_key == subject_key
        assert consent.purpose == "research"
        assert consent.action == "grant"

    decision = client.post(
        "/api/v1/access/evaluate",
        json={
            "subject_key": subject_key,
            "purpose": "research",
            "access_mode": "standard",
            "event_time": effective_at,
            "requested_level": "M3",
            "metadata": {
                "authorized_queue": "triage-east",
                "queue_counts": {"urgent": 2},
                "gate_reason_counts": {"missing_consent": 1},
                "age_band": "35-44",
                "sex": "female",
                "condition_group": "E11.9",
                "risk_score": 0.7,
            },
        },
    )
    assert decision.status_code == 200
    assert decision.json()["verdict"] == "downgrade"
    assert decision.json()["disclosure_level"] == "M1"
    assert decision.json()["metadata"] == {
        "authorized_queue": "triage-east",
        "queue_counts": {"urgent": 2},
    }


def test_consent_revocation_denies_without_metadata_or_m0_shell():
    client = TestClient(app)
    subject_key = "syn-fedcba9876543210"
    grant = client.post(
        "/api/v1/access/consent",
        json={"subject_key": subject_key, "purpose": "research", "action": "grant"},
    )
    revoked = client.post(
        "/api/v1/access/consent",
        json={"subject_key": subject_key, "purpose": "research", "action": "revoke"},
    )
    assert grant.status_code == revoked.status_code == 200

    response = client.post(
        "/api/v1/access/evaluate",
        json={
            "subject_key": subject_key,
            "purpose": "research",
            "event_time": grant.json()["effective_at"],
            "requested_level": "M1",
            "metadata": {"authorized_queue": "triage-east"},
        },
    )
    assert response.status_code == 200
    assert response.json() == {"verdict": "deny", "reason_code": "CONSENT_REVOKED"}


def test_break_glass_confirmation_persists_and_research_stays_locked_until_consent(
    sqlite_url,
):
    client = TestClient(app)
    subject_key = "syn-aabbccddeeff0011"
    event_time = datetime.now(UTC).isoformat()
    opened = client.post(
        "/api/v1/access/glass-break",
        json={
            "subject_key": subject_key,
            "physician_id": "PHY-0001",
            "reason": "urgent clinical review",
        },
    )
    assert opened.status_code == 200
    token = opened.json()["token"]

    locked = client.post(
        "/api/v1/access/evaluate",
        json={
            "subject_key": subject_key,
            "purpose": "research",
            "access_mode": "standard",
            "event_time": event_time,
            "break_glass_token": token,
            "metadata": {"authorized_queue": "triage-east"},
        },
    )
    assert locked.status_code == 200
    assert locked.json() == {
        "verdict": "deny",
        "reason_code": "POST_EVENT_CONFIRMATION_LOCKED",
    }

    confirmed = client.post("/api/v1/access/glass-break/confirm", json={"token": token})
    assert confirmed.status_code == 200
    database.configure_engine(sqlite_url)
    with session_scope() as session:
        stored = session.query(BreakGlassSession).one()
        assert stored.confirmed_at is not None

    after_confirmation = client.post(
        "/api/v1/access/evaluate",
        json={
            "subject_key": subject_key,
            "purpose": "research",
            "access_mode": "standard",
            "event_time": event_time,
            "break_glass_token": token,
            "metadata": {"authorized_queue": "triage-east"},
        },
    )
    assert after_confirmation.status_code == 200
    assert after_confirmation.json()["reason_code"] == "RESEARCH_CONSENT_REQUIRED"

    research_grant = client.post(
        "/api/v1/access/consent",
        json={"subject_key": subject_key, "purpose": "research", "action": "grant"},
    )
    assert research_grant.status_code == 200
    unlocked = client.post(
        "/api/v1/access/evaluate",
        json={
            "subject_key": subject_key,
            "purpose": "research",
            "access_mode": "standard",
            "event_time": research_grant.json()["effective_at"],
            "break_glass_token": token,
            "metadata": {"authorized_queue": "triage-east"},
        },
    )
    assert unlocked.status_code == 200
    assert unlocked.json() == {
        "verdict": "allow",
        "reason_code": "CONSENT_ACTIVE",
        "disclosure_level": "M1",
        "metadata": {"authorized_queue": "triage-east"},
    }


def test_repeated_break_glass_confirmation_is_idempotent_and_audited_once():
    client = TestClient(app)
    opened = client.post(
        "/api/v1/access/glass-break",
        json={
            "subject_key": "syn-1234567890abcdef",
            "physician_id": "PHY-0001",
            "reason": "urgent clinical review",
        },
    )
    assert opened.status_code == 200
    token = opened.json()["token"]

    first = client.post("/api/v1/access/glass-break/confirm", json={"token": token})
    assert first.status_code == 200
    audit_after_first = audit_log()

    second = client.post("/api/v1/access/glass-break/confirm", json={"token": token})
    assert second.status_code == 200
    assert second.json() == first.json()
    assert audit_log() == audit_after_first


def test_break_glass_confirmation_select_compiles_to_postgresql_row_lock():
    confirmed_at = datetime.now(UTC)
    session = Mock()
    session.execute.return_value.scalar_one_or_none.return_value = Mock(
        confirmed_at=confirmed_at
    )

    assert (
        GovernanceAccessService("test-secret").confirm_break_glass(session, "token")
        == confirmed_at
    )
    statement = session.execute.call_args.args[0]
    assert "FOR UPDATE" in str(statement.compile(dialect=postgresql.dialect()))


def test_invalid_metadata_is_denied_without_returning_values():
    client = TestClient(app)
    subject_key = "syn-0011223344556677"
    grant = client.post(
        "/api/v1/access/consent",
        json={"subject_key": subject_key, "purpose": "research", "action": "grant"},
    )
    private_value = "patient@example.org"

    response = client.post(
        "/api/v1/access/evaluate",
        json={
            "subject_key": subject_key,
            "purpose": "research",
            "event_time": grant.json()["effective_at"],
            "metadata": {"authorized_queue": private_value},
        },
    )

    assert response.status_code == 200
    assert response.json()["verdict"] == "deny"
    assert "metadata" not in response.json()
    assert response.json()["reason_code"] in {"PII_REJECTED", "SCHEMA_INVALID"}
    assert private_value not in response.text
    assert private_value not in str(audit_log())
