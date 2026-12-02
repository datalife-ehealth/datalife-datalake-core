"""Pure temporal and purpose-based governance access decisions."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Literal

from governance.disclosure_contracts import (
    DisclosureLevel,
    GovernanceMetadataContract,
    validate_export_fields,
)


class AccessPurpose(str, Enum):
    """Purpose for which a governed record is requested."""

    CARE = "care"
    RESEARCH = "research"


class AccessMode(str, Enum):
    """Authorization mode associated with a request."""

    STANDARD = "standard"
    GLASS_BREAK = "glass_break"


class ConsentAction(str, Enum):
    """State-changing event in a purpose-scoped consent timeline."""

    GRANT = "grant"
    REVOKE = "revoke"


@dataclass(frozen=True, slots=True)
class ConsentEvent:
    """A purpose-scoped consent transition effective at one UTC instant.

    ``effective_at`` is optional in the type so malformed external input can be
    represented and rejected by :func:`decide_access` without raising.
    """

    subject_key: str
    purpose: AccessPurpose
    action: ConsentAction
    effective_at: datetime | None


@dataclass(frozen=True, slots=True)
class AccessEvaluationRequest:
    """Immutable inputs for evaluating one governed access request."""

    subject_key: str
    purpose: AccessPurpose
    access_mode: AccessMode
    event_time: datetime | None
    requested_level: DisclosureLevel | None = None
    has_care_break_glass: bool = False
    confirmed_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class GovernanceDecision:
    """Fail-closed outcome for a request, with normalized UTC timestamps."""

    verdict: Literal["allow", "downgrade", "deny"]
    reason_code: str
    disclosure_level: DisclosureLevel | None
    event_time: datetime | None
    query_time: datetime | None


_LEVEL_RANK = {
    DisclosureLevel.M0: 0,
    DisclosureLevel.M1: 1,
    DisclosureLevel.M2: 2,
    DisclosureLevel.M3: 3,
}


def _utc_instant(value: object) -> datetime | None:
    """Return a timezone-aware UTC instant, or ``None`` for invalid input."""
    if not isinstance(value, datetime) or value.tzinfo is None:
        return None
    try:
        if value.utcoffset() != timedelta(0):
            return None
        return value.astimezone(timezone.utc)
    except (OverflowError, TypeError, ValueError):
        return None


def _decision(
    verdict: Literal["allow", "downgrade", "deny"],
    reason_code: str,
    level: DisclosureLevel | None,
    event_time: datetime | None,
    query_time: datetime | None,
) -> GovernanceDecision:
    """Construct a decision while enforcing the no-level-on-denial invariant."""
    if verdict == "deny":
        level = None
    return GovernanceDecision(verdict, reason_code, level, event_time, query_time)


def _state_at(
    events: list[tuple[datetime, ConsentAction]], instant: datetime
) -> ConsentAction | None:
    """Return the last effective action at ``instant``, if one exists."""
    state: ConsentAction | None = None
    for effective_at, action in events:
        if effective_at > instant:
            break
        state = action
    return state


def _collapse_events(
    events: list[tuple[datetime, ConsentAction]],
) -> list[tuple[datetime, ConsentAction]]:
    """Sort transitions and let revocation win timestamp ties."""
    actions_by_time: dict[datetime, set[ConsentAction]] = {}
    for effective_at, action in events:
        actions_by_time.setdefault(effective_at, set()).add(action)
    return [
        (instant, ConsentAction.REVOKE if ConsentAction.REVOKE in actions else ConsentAction.GRANT)
        for instant, actions in sorted(actions_by_time.items())
    ]


def _consent_denial(
    events: list[tuple[datetime, ConsentAction]],
    event_time: datetime,
    query_time: datetime,
    has_grant_by_query: bool,
) -> str | None:
    """Return the applicable consent denial code, or ``None`` when continuously active."""
    if not has_grant_by_query:
        return "CONSENT_REQUIRED"

    if _state_at(events, query_time) is ConsentAction.REVOKE:
        return "CONSENT_REVOKED"

    if _state_at(events, event_time) is not ConsentAction.GRANT:
        return "CONSENT_NOT_ACTIVE_AT_EVENT"

    # A later re-grant does not bridge a revocation during the requested interval.
    if any(
        action is ConsentAction.REVOKE and event_time < instant <= query_time
        for instant, action in events
    ):
        return "CONSENT_REVOKED"
    return None


def decide_access(
    request: AccessEvaluationRequest,
    consent_events: Iterable[ConsentEvent],
    now: datetime | None,
    approved_level: DisclosureLevel | None = None,
) -> GovernanceDecision:
    """Evaluate temporal access, consent continuity, purpose, and disclosure cap.

    Care break-glass requests pass only through the care path and never receive an
    analytics disclosure level. Research requests require uninterrupted consent over
    ``[event_time, now]``; those derived from care break-glass also require completed
    post-event confirmation and a separate research consent grant.
    """
    if not isinstance(request, AccessEvaluationRequest):
        return _decision("deny", "UNKNOWN_STATE", None, None, None)

    event_time = _utc_instant(request.event_time)
    query_time = _utc_instant(now)
    confirmed_at = _utc_instant(request.confirmed_at) if request.confirmed_at is not None else None
    if event_time is None or query_time is None or (
        request.confirmed_at is not None and confirmed_at is None
    ):
        return _decision("deny", "INVALID_TIME", None, event_time, query_time)

    if (
        not isinstance(request.subject_key, str)
        or not request.subject_key
        or not isinstance(request.purpose, AccessPurpose)
        or not isinstance(request.access_mode, AccessMode)
        or not isinstance(request.has_care_break_glass, bool)
        or (
            request.requested_level is not None
            and not isinstance(request.requested_level, DisclosureLevel)
        )
        or (approved_level is not None and not isinstance(approved_level, DisclosureLevel))
    ):
        return _decision("deny", "UNKNOWN_STATE", None, event_time, query_time)

    try:
        supplied_events = tuple(consent_events)
    except TypeError:
        return _decision("deny", "UNKNOWN_STATE", None, event_time, query_time)

    for consent in supplied_events:
        if (
            not isinstance(consent, ConsentEvent)
            or not isinstance(consent.subject_key, str)
            or not isinstance(consent.purpose, AccessPurpose)
            or not isinstance(consent.action, ConsentAction)
        ):
            return _decision("deny", "UNKNOWN_STATE", None, event_time, query_time)

    if event_time > query_time:
        return _decision("deny", "FUTURE_EVENT", None, event_time, query_time)
    if event_time == query_time:
        return _decision("deny", "TIME_NOT_STRICTLY_PRIOR", None, event_time, query_time)

    matching_events: list[tuple[datetime, ConsentAction]] = []
    for consent in supplied_events:
        if consent.subject_key != request.subject_key or consent.purpose is not request.purpose:
            continue
        effective_at = _utc_instant(consent.effective_at)
        if effective_at is None:
            return _decision("deny", "INVALID_TIME", None, event_time, query_time)
        matching_events.append((effective_at, consent.action))
    timeline = _collapse_events(matching_events)

    if request.access_mode is AccessMode.GLASS_BREAK:
        if request.purpose is not AccessPurpose.CARE:
            return _decision("deny", "BREAK_GLASS_CARE_ONLY", None, event_time, query_time)
        return _decision("allow", "CARE_BREAK_GLASS", None, event_time, query_time)

    post_break_research = (
        request.has_care_break_glass and request.purpose is AccessPurpose.RESEARCH
    )
    if post_break_research and (confirmed_at is None or query_time <= confirmed_at):
        return _decision(
            "deny", "POST_EVENT_CONFIRMATION_LOCKED", None, event_time, query_time
        )

    has_grant_by_query = any(
        action is ConsentAction.GRANT and effective_at <= query_time
        for effective_at, action in matching_events
    )
    consent_denial = _consent_denial(
        timeline, event_time, query_time, has_grant_by_query
    )
    if consent_denial is not None:
        if post_break_research and consent_denial == "CONSENT_REQUIRED":
            consent_denial = "RESEARCH_CONSENT_REQUIRED"
        return _decision("deny", consent_denial, None, event_time, query_time)

    if request.purpose is AccessPurpose.CARE:
        return _decision("allow", "CONSENT_ACTIVE", None, event_time, query_time)

    if approved_level is None:
        return _decision("deny", "UNKNOWN_STATE", None, event_time, query_time)

    output_level = request.requested_level or approved_level
    if _LEVEL_RANK[output_level] > _LEVEL_RANK[approved_level]:
        return _decision(
            "downgrade", "DISCLOSURE_CAPPED", approved_level, event_time, query_time
        )
    return _decision("allow", "CONSENT_ACTIVE", output_level, event_time, query_time)


def project_governed_metadata(
    decision: GovernanceDecision,
    payload: Mapping[str, Any],
    contract: Callable[
        [DisclosureLevel, Mapping[str, Any]], GovernanceMetadataContract
    ]
    | None = None,
) -> GovernanceMetadataContract:
    """Validate and project metadata to the level selected by ``decision``.

    The full payload is checked against M3 first so malformed fields, unknown keys,
    and PII are rejected before projection. The returned metadata is then restricted
    to the selected level and validated again. A denied or non-analytics decision
    never produces an empty M0 contract.
    """
    if not isinstance(decision, GovernanceDecision):
        raise TypeError("decision must be a GovernanceDecision")
    if decision.verdict == "deny":
        raise PermissionError("metadata projection denied")
    if decision.verdict not in ("allow", "downgrade"):
        raise ValueError("unsupported governance verdict")
    if decision.disclosure_level is None:
        raise ValueError("an analytics disclosure level is required")

    full_contract = validate_export_fields(DisclosureLevel.M3, payload)
    allowed = GovernanceMetadataContract(decision.disclosure_level, {}).allowed_fields
    projected = {
        field: value for field, value in full_contract.metadata.items() if field in allowed
    }
    validator = contract or validate_export_fields
    return validator(decision.disclosure_level, projected)


__all__ = [
    "AccessEvaluationRequest",
    "AccessMode",
    "AccessPurpose",
    "ConsentAction",
    "ConsentEvent",
    "GovernanceDecision",
    "decide_access",
    "project_governed_metadata",
]
