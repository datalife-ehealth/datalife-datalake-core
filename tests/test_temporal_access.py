"""Boundary tests for the pure temporal access state machine."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from governance import (
    AccessEvaluationRequest,
    AccessMode,
    AccessPurpose,
    ConsentAction,
    ConsentEvent,
    GovernanceDecision,
    decide_access,
    project_governed_metadata,
)
from governance.disclosure_contracts import DisclosureLevel

UTC = timezone.utc
BASE = datetime(2026, 1, 1, tzinfo=UTC)
EVENT = BASE + timedelta(days=2)
QUERY = EVENT + timedelta(days=2)


def _consent(
    purpose: AccessPurpose = AccessPurpose.RESEARCH,
    action: ConsentAction = ConsentAction.GRANT,
    effective_at: datetime | None = BASE,
    subject_key: str = "syn-0123456789abcdef",
) -> ConsentEvent:
    return ConsentEvent(subject_key, purpose, action, effective_at)


def _request(**overrides) -> AccessEvaluationRequest:
    values = {
        "subject_key": "syn-0123456789abcdef",
        "purpose": AccessPurpose.RESEARCH,
        "access_mode": AccessMode.STANDARD,
        "event_time": EVENT,
        "requested_level": DisclosureLevel.M1,
    }
    values.update(overrides)
    return AccessEvaluationRequest(**values)


def _decide(
    request: AccessEvaluationRequest | None = None,
    events: tuple[ConsentEvent, ...] | list[ConsentEvent] | None = None,
    now: datetime | None = QUERY,
    approved_level: DisclosureLevel | None = DisclosureLevel.M3,
) -> GovernanceDecision:
    return decide_access(
        request or _request(),
        [_consent()] if events is None else events,
        now,
        approved_level,
    )


@pytest.mark.parametrize(
    ("access_request", "events", "now"),
    [
        (_request(event_time=None), [_consent()], QUERY),
        (_request(event_time=datetime(2026, 1, 3)), [_consent()], QUERY),
        (
            _request(event_time=EVENT.astimezone(timezone(timedelta(hours=1)))),
            [_consent()],
            QUERY,
        ),
        (_request(), [_consent(effective_at=None)], QUERY),
        (
            _request(),
            [_consent(effective_at=datetime(2026, 1, 1))],
            QUERY,
        ),
        (
            _request(),
            [_consent(effective_at=BASE.astimezone(timezone(timedelta(hours=1))))],
            QUERY,
        ),
        (_request(has_care_break_glass=True, confirmed_at=datetime(2026, 1, 3)), [], QUERY),
        (
            _request(
                has_care_break_glass=True,
                confirmed_at=BASE.astimezone(timezone(timedelta(hours=-1))),
            ),
            [],
            QUERY,
        ),
        (_request(), [_consent()], QUERY.astimezone(timezone(timedelta(hours=1)))),
        (_request(), [_consent()], None),
    ],
)
def test_invalid_or_missing_times_fail_closed(access_request, events, now):
    decision = _decide(access_request, events, now)

    assert decision.verdict == "deny"
    assert decision.reason_code == "INVALID_TIME"
    assert decision.disclosure_level is None


@pytest.mark.parametrize(
    ("access_request", "events"),
    [
        (_request(purpose="research"), [_consent()]),
        (_request(access_mode="standard"), [_consent()]),
        (_request(), [_consent(action="grant")]),
    ],
)
def test_unknown_enum_values_fail_closed(access_request, events):
    decision = _decide(access_request, events)

    assert decision.verdict == "deny"
    assert decision.reason_code == "UNKNOWN_STATE"
    assert decision.disclosure_level is None


@pytest.mark.parametrize(
    ("event_time", "reason"),
    [
        (QUERY + timedelta(microseconds=1), "FUTURE_EVENT"),
        (QUERY, "TIME_NOT_STRICTLY_PRIOR"),
    ],
)
def test_event_must_be_strictly_before_query(event_time, reason):
    decision = _decide(_request(event_time=event_time))

    assert decision.verdict == "deny"
    assert decision.reason_code == reason
    assert decision.disclosure_level is None


def test_event_at_grant_boundary_is_authorized():
    decision = _decide(events=[_consent(effective_at=EVENT)])

    assert decision.verdict == "allow"
    assert decision.reason_code == "CONSENT_ACTIVE"


def test_event_before_grant_is_not_authorized():
    decision = _decide(events=[_consent(effective_at=EVENT + timedelta(microseconds=1))])

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_NOT_ACTIVE_AT_EVENT"


@pytest.mark.parametrize(
    "revoke_at",
    [QUERY, QUERY - timedelta(microseconds=1)],
)
def test_revocation_at_or_before_query_is_effective(revoke_at):
    decision = _decide(
        events=[_consent(), _consent(action=ConsentAction.REVOKE, effective_at=revoke_at)]
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REVOKED"
    assert decision.disclosure_level is None


def test_revocation_between_event_and_query_breaks_continuity():
    decision = _decide(
        events=[
            _consent(),
            _consent(action=ConsentAction.REVOKE, effective_at=EVENT + timedelta(hours=1)),
        ]
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REVOKED"


def test_regrant_before_event_restores_a_continuous_interval():
    decision = _decide(
        events=[
            _consent(),
            _consent(action=ConsentAction.REVOKE, effective_at=BASE + timedelta(days=1)),
            _consent(action=ConsentAction.GRANT, effective_at=EVENT - timedelta(hours=1)),
        ]
    )

    assert decision.verdict == "allow"
    assert decision.reason_code == "CONSENT_ACTIVE"


def test_regrant_after_event_does_not_bridge_an_intervening_revocation():
    decision = _decide(
        events=[
            _consent(),
            _consent(action=ConsentAction.REVOKE, effective_at=EVENT + timedelta(hours=1)),
            _consent(action=ConsentAction.GRANT, effective_at=EVENT + timedelta(hours=2)),
        ]
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REVOKED"


def test_same_timestamp_grant_and_revoke_resolves_to_revoke():
    decision = _decide(
        events=[
            _consent(),
            _consent(action=ConsentAction.REVOKE),
        ]
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REVOKED"


def test_missing_research_consent_is_required():
    decision = _decide(events=[])

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REQUIRED"


def test_care_consent_does_not_authorize_research():
    decision = _decide(events=[_consent(purpose=AccessPurpose.CARE)])

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REQUIRED"


def test_standard_care_request_uses_care_consent():
    decision = _decide(
        _request(purpose=AccessPurpose.CARE),
        events=[_consent(purpose=AccessPurpose.CARE)],
    )

    assert decision.verdict == "allow"
    assert decision.reason_code == "CONSENT_ACTIVE"
    assert decision.disclosure_level is None


def test_consent_for_another_subject_does_not_authorize_request():
    decision = _decide(
        events=[_consent(subject_key="syn-fedcba9876543210")]
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REQUIRED"


def test_glass_break_is_not_an_analytics_research_mode():
    decision = _decide(
        _request(access_mode=AccessMode.GLASS_BREAK),
        events=[],
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "BREAK_GLASS_CARE_ONLY"
    assert decision.disclosure_level is None


def test_care_glass_break_allows_without_an_analytics_level():
    decision = _decide(
        _request(purpose=AccessPurpose.CARE, access_mode=AccessMode.GLASS_BREAK),
        events=[],
    )

    assert decision.verdict == "allow"
    assert decision.reason_code == "CARE_BREAK_GLASS"
    assert decision.disclosure_level is None


@pytest.mark.parametrize(
    "confirmed_at",
    [None, QUERY, QUERY + timedelta(microseconds=1)],
)
def test_post_break_research_remains_locked_until_confirmation(confirmed_at):
    decision = _decide(
        _request(has_care_break_glass=True, confirmed_at=confirmed_at),
        events=[],
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "POST_EVENT_CONFIRMATION_LOCKED"


def test_confirmation_alone_does_not_authorize_research():
    decision = _decide(
        _request(has_care_break_glass=True, confirmed_at=BASE),
        events=[],
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "RESEARCH_CONSENT_REQUIRED"


def test_research_grant_after_event_is_not_retroactive_after_confirmation():
    decision = _decide(
        _request(has_care_break_glass=True, confirmed_at=BASE),
        events=[_consent(effective_at=EVENT + timedelta(hours=1))],
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_NOT_ACTIVE_AT_EVENT"


def test_confirmed_post_break_request_needs_continuous_research_consent():
    decision = _decide(
        _request(has_care_break_glass=True, confirmed_at=BASE),
        events=[_consent()],
    )

    assert decision.verdict == "allow"
    assert decision.reason_code == "CONSENT_ACTIVE"


def test_post_break_research_reports_revocation_after_confirmation():
    decision = _decide(
        _request(has_care_break_glass=True, confirmed_at=BASE),
        events=[
            _consent(),
            _consent(action=ConsentAction.REVOKE, effective_at=EVENT + timedelta(hours=1)),
        ],
    )

    assert decision.verdict == "deny"
    assert decision.reason_code == "CONSENT_REVOKED"


@pytest.mark.parametrize("level", list(DisclosureLevel))
def test_each_approved_research_disclosure_level_is_available(level):
    decision = _decide(_request(requested_level=level), approved_level=level)

    assert decision.verdict == "allow"
    assert decision.disclosure_level is level


def test_missing_requested_level_uses_the_approved_level():
    decision = _decide(_request(requested_level=None), approved_level=DisclosureLevel.M2)

    assert decision.verdict == "allow"
    assert decision.disclosure_level is DisclosureLevel.M2


def test_requested_level_above_approval_is_downgraded():
    decision = _decide(
        _request(requested_level=DisclosureLevel.M3), approved_level=DisclosureLevel.M1
    )

    assert decision.verdict == "downgrade"
    assert decision.reason_code == "DISCLOSURE_CAPPED"
    assert decision.disclosure_level is DisclosureLevel.M1


@pytest.mark.parametrize(
    "approved_level",
    [None, "M3"],
)
def test_missing_or_unknown_approved_level_fails_closed(approved_level):
    decision = _decide(approved_level=approved_level)

    assert decision.verdict == "deny"
    assert decision.reason_code == "UNKNOWN_STATE"
    assert decision.disclosure_level is None


def test_denied_decision_cannot_project_metadata():
    denied = GovernanceDecision("deny", "CONSENT_REVOKED", None, EVENT, QUERY)

    with pytest.raises(PermissionError, match="projection denied"):
        project_governed_metadata(denied, {"authorized_queue": "triage-east"})


def test_projection_removes_fields_above_decided_level():
    decision = GovernanceDecision(
        "downgrade", "DISCLOSURE_CAPPED", DisclosureLevel.M1, EVENT, QUERY
    )
    payload = {
        "authorized_queue": "triage-east",
        "queue_counts": {"urgent": 2},
        "gate_reason_counts": {"missing_consent": 1},
        "age_band": "35-44",
        "sex": "female",
        "condition_group": "E11.9",
        "risk_score": 0.7,
    }

    projected = project_governed_metadata(decision, payload)

    assert projected.level is DisclosureLevel.M1
    assert projected.metadata == {
        "authorized_queue": "triage-east",
        "queue_counts": {"urgent": 2},
    }


@pytest.mark.parametrize(
    "payload",
    [
        {"authorized_queue": "team@example.org"},
        {"authorized_queue": "triage-east", "name": "sensitive-value"},
    ],
)
def test_projection_rejects_pii_or_unknown_fields(payload):
    decision = GovernanceDecision("allow", "CONSENT_ACTIVE", DisclosureLevel.M1, EVENT, QUERY)

    with pytest.raises(ValueError):
        project_governed_metadata(decision, payload)


def test_non_analytics_allow_decision_cannot_project_metadata():
    care_decision = GovernanceDecision("allow", "CARE_BREAK_GLASS", None, EVENT, QUERY)

    with pytest.raises(ValueError, match="analytics disclosure level"):
        project_governed_metadata(care_decision, {})


def test_request_and_events_are_immutable():
    request = _request()
    consent = _consent()

    with pytest.raises(FrozenInstanceError):
        request.subject_key = "other"
    with pytest.raises(FrozenInstanceError):
        consent.action = ConsentAction.REVOKE


def test_matching_consent_event_time_is_normalized_to_utc():
    plus_zero = timezone(timedelta(0), name="UTC+00")
    decision = _decide(
        _request(event_time=EVENT.astimezone(plus_zero)),
        events=[_consent(effective_at=BASE.astimezone(plus_zero))],
        now=QUERY.astimezone(plus_zero),
    )

    assert decision.verdict == "allow"
    assert decision.event_time == EVENT
    assert decision.query_time == QUERY
