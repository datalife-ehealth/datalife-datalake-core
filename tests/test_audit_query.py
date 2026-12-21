"""Tests for the OTP-scoped audit event query service and endpoint."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from api.routes.access import controller, reset_access_store
from core.database import session_scope
from main import app
from services.audit import (
    MAX_LIMIT,
    append_audit_record,
    audit_transaction,
    query_audit_events,
    set_audit_clock,
)

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
client = TestClient(app)


class FakeClock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture(autouse=True)
def clock():
    reset_access_store()
    fake = FakeClock()
    set_audit_clock(fake)
    yield fake
    set_audit_clock(None)
    reset_access_store()


def _event(ref: str, reason: str = "OTP_ISSUED", verdict: str = "allow") -> dict:
    return {
        "subject_ref": ref,
        "purpose": "care",
        "event_time": None,
        "query_time": None,
        "access_mode": "standard",
        "verdict": verdict,
        "reason_code": reason,
        "disclosure_level": None,
    }


def _append(clock: FakeClock, ref: str, minutes: int, reason: str = "OTP_ISSUED") -> None:
    clock.now = T0 + timedelta(minutes=minutes)
    with audit_transaction() as session:
        append_audit_record(session, _event(ref, reason))


def _ref(subject_key: str) -> str:
    from api.routes.access import _governance

    return _governance.subject_reference(subject_key)


def _token(subject_key: str, ttl: int = 900) -> str:
    return controller().issue_otp(subject_key, "PHY-0001", ttl).token


def _get(subject_key: str, token: str | None, **params):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return client.get(
        "/api/v1/audit/events", params={"subject_key": subject_key, **params}, headers=headers
    )


def test_occurred_at_is_server_assigned_utc(clock):
    _append(clock, _ref("subj-a"), 0)
    with session_scope() as session:
        rows = query_audit_events(session, _ref("subj-a"))
    assert rows[0]["occurred_at"] == T0.isoformat()


def test_caller_cannot_supply_occurred_at(clock):
    event = _event(_ref("subj-a")) | {"occurred_at": "2000-01-01T00:00:00+00:00"}
    with pytest.raises(ValueError):
        with audit_transaction() as session:
            append_audit_record(session, event)


def test_naive_clock_rejected(clock):
    clock.now = datetime(2026, 1, 1)
    with pytest.raises(ValueError):
        with audit_transaction() as session:
            append_audit_record(session, _event(_ref("subj-a")))


def test_filters_individually_and_combined(clock):
    a = _ref("subj-a")
    _append(clock, a, 0, "OTP_ISSUED")
    _append(clock, _ref("subj-b"), 1)
    _append(clock, a, 10, "CONSENT_GRANT")
    _append(clock, a, 20, "OTP_ISSUED")
    with session_scope() as session:
        assert [r["height"] for r in query_audit_events(session, a)] == [0, 2, 3]
        assert [r["height"] for r in query_audit_events(session, a, event_type="OTP_ISSUED")] == [0, 3]
        assert [r["height"] for r in query_audit_events(session, a, after_height=0)] == [2, 3]
        assert [r["height"] for r in query_audit_events(session, a, limit=2)] == [0, 2]
        window = dict(occurred_from=T0 + timedelta(minutes=10), occurred_to=T0 + timedelta(minutes=20))
        assert [r["height"] for r in query_audit_events(session, a, **window)] == [2, 3]
        combined = query_audit_events(session, a, event_type="OTP_ISSUED", after_height=0, **window)
        assert [r["height"] for r in combined] == [3]


def test_service_rejects_bad_arguments(clock):
    with session_scope() as session:
        with pytest.raises(ValueError):
            query_audit_events(session, "x", limit=0)
        with pytest.raises(ValueError):
            query_audit_events(session, "x", limit=MAX_LIMIT + 1)
        with pytest.raises(ValueError):
            query_audit_events(session, "x", event_type="NOPE")
        with pytest.raises(ValueError):
            query_audit_events(session, "x", occurred_from=T0 + timedelta(1), occurred_to=T0)


def test_endpoint_returns_only_own_subject_and_minimal_projection(clock):
    _append(clock, _ref("subj-a"), 0)
    _append(clock, _ref("subj-b"), 1)
    response = _get("subj-a", _token("subj-a"))
    assert response.status_code == 200
    events = response.json()["events"]
    assert len(events) == 1
    assert set(events[0]) == {
        "height", "block_hash", "event_type", "subject_key", "occurred_at",
        "state", "purpose", "access_mode", "disclosure_level",
    }
    assert events[0]["subject_key"] == "subj-a"


def test_token_failures_are_identical(clock, monkeypatch):
    _append(clock, _ref("subj-a"), 0)
    good = _token("subj-a")
    other = _token("subj-b")
    expired = _token("subj-a", ttl=1)
    monkeypatch.setattr(controller(), "_now", lambda: 10**12)  # force expiry
    responses = [
        _get("subj-a", None),
        _get("subj-a", "garbage"),
        _get("subj-a", other),
        _get("subj-a", expired),
        _get("subj-a", good),
    ]
    assert {r.status_code for r in responses} == {401}
    assert len({r.text for r in responses}) == 1
    bad_scheme = client.get(
        "/api/v1/audit/events",
        params={"subject_key": "subj-a"},
        headers={"Authorization": f"Basic {good}"},
    )
    assert bad_scheme.status_code == 401


def test_invalid_params_return_422(clock):
    token = _token("subj-a")
    assert _get("subj-a", token, event_type="NOPE").status_code == 422
    assert _get("subj-a", token, limit=MAX_LIMIT + 1).status_code == 422
    assert _get("subj-a", token, limit=0).status_code == 422
    reversed_range = {"from": "2026-02-01T00:00:00+00:00", "to": "2026-01-01T00:00:00+00:00"}
    assert _get("subj-a", token, **reversed_range).status_code == 422
    assert _get("subj-a", token, **{"from": "2026-01-01T00:00:00"}).status_code == 422


def test_query_is_read_only(clock):
    _append(clock, _ref("subj-a"), 0)
    before = client.get("/api/v1/audit/verify").json()
    assert _get("subj-a", _token("subj-a")).status_code == 200
    after = client.get("/api/v1/audit/verify").json()
    assert before == after
