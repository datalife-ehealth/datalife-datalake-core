"""Time-bounded OTP grants and physician glass-break sessions."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from governance.disclosure_contracts import DisclosureLevel, GovernanceMetadataContract
from governance.temporal_access import (
    AccessEvaluationRequest,
    AccessMode,
    AccessPurpose,
    ConsentAction,
    ConsentEvent,
    GovernanceDecision,
    decide_access,
    project_governed_metadata,
)
from models.schema import BreakGlassSession, ConsentEventRecord
from services.audit import append_audit_record


@dataclass
class AccessGrant:
    token: str
    subject_key: str
    physician_id: str
    issued_at: float
    expires_at: float
    kind: str


class AccessController:
    """Process-local verifier for short-lived access tokens."""

    def __init__(
        self,
        secret: str,
        physician_ids: set[str],
        clock: Callable[[], float] | None = None,
    ):
        self._secret = secret.encode("utf-8")
        self._physicians = set(physician_ids)
        self._now = clock or time.time
        self._grants: dict[str, AccessGrant] = {}
        self._lock = threading.Lock()

    def issue_otp(
        self, subject_key: str, physician_id: str, ttl_seconds: int
    ) -> AccessGrant:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        issued = float(self._now())
        raw = secrets.token_hex(16)
        token = hmac.new(
            self._secret, f"{subject_key}|{physician_id}|{raw}".encode(), hashlib.sha256
        ).hexdigest()
        grant = AccessGrant(
            token, subject_key, physician_id, issued, issued + ttl_seconds, "OTP"
        )
        with self._lock:
            self._grants[token] = grant
        return grant

    def validate_otp(self, token: str, subject_key: str) -> bool:
        with self._lock:
            grant = self._grants.get(token)
        if grant is None or grant.kind != "OTP":
            return False
        if grant.subject_key != subject_key:
            return False
        return self._now() < grant.expires_at

    def glass_break(
        self, physician_id: str, subject_key: str, reason: str
    ) -> AccessGrant:
        if physician_id not in self._physicians:
            raise PermissionError("physician id is not a master physician id")
        if not reason.strip():
            raise ValueError("reason is required")
        issued = float(self._now())
        token = hmac.new(
            self._secret,
            f"glass|{physician_id}|{subject_key}|{issued}|{reason}".encode(),
            hashlib.sha256,
        ).hexdigest()
        grant = AccessGrant(
            token, subject_key, physician_id, issued, issued + 3600, "GLASS_BREAK"
        )
        with self._lock:
            self._grants[token] = grant
        return grant

    def reset(self) -> None:
        with self._lock:
            self._grants.clear()


def _stored_utc(value: datetime | None) -> datetime | None:
    """Normalize database timestamps, including SQLite's naive UTC round trips."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _iso_time(value: datetime | None) -> str | None:
    """Serialize a timestamp without accepting or retaining local-time values."""
    normalized = _stored_utc(value)
    return normalized.isoformat() if normalized is not None else None


class GovernanceAccessService:
    """Persist consent transitions and evaluate requests within audit transactions."""

    def __init__(
        self, audit_secret: str, approved_level: DisclosureLevel = DisclosureLevel.M1
    ):
        self._audit_secret = audit_secret.encode("utf-8")
        self._approved_level = approved_level

    def subject_reference(self, subject_key: str) -> str:
        """Return an audit-keyed pseudonymous reference for a subject key."""
        return hmac.new(
            self._audit_secret, subject_key.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def record_otp_issued(self, session: Session, grant: AccessGrant) -> None:
        """Append a minimized audit event for an issued OTP grant."""
        now = datetime.now(UTC)
        event_time = datetime.fromtimestamp(grant.issued_at, UTC)
        append_audit_record(
            session,
            self._audit_event(
                grant.subject_key,
                AccessPurpose.CARE,
                event_time,
                now,
                AccessMode.STANDARD,
                "allow",
                "OTP_ISSUED",
                None,
            ),
        )

    def record_consent(
        self,
        session: Session,
        subject_key: str,
        purpose: AccessPurpose,
        action: ConsentAction,
    ) -> datetime:
        """Persist a consent transition and its audit record in one transaction."""
        now = datetime.now(UTC)
        session.add(
            ConsentEventRecord(
                subject_key=subject_key,
                purpose=purpose.value,
                action=action.value,
                effective_at=now,
            )
        )
        reason_code = (
            "CONSENT_GRANT" if action is ConsentAction.GRANT else "CONSENT_REVOKE"
        )
        append_audit_record(
            session,
            self._audit_event(
                subject_key,
                purpose,
                now,
                now,
                AccessMode.STANDARD,
                "allow",
                reason_code,
                None,
            ),
        )
        return now

    def record_break_glass(
        self, session: Session, grant: AccessGrant
    ) -> BreakGlassSession:
        """Persist a break-glass session and its minimized audit event."""
        opened_at = datetime.fromtimestamp(grant.issued_at, UTC)
        expires_at = datetime.fromtimestamp(grant.expires_at, UTC)
        token_hash = hashlib.sha256(grant.token.encode("utf-8")).hexdigest()
        stored = BreakGlassSession(
            token_hash=token_hash,
            subject_key=grant.subject_key,
            physician_id=grant.physician_id,
            opened_at=opened_at,
            expires_at=expires_at,
        )
        session.add(stored)
        append_audit_record(
            session,
            self._audit_event(
                grant.subject_key,
                AccessPurpose.CARE,
                opened_at,
                datetime.now(UTC),
                AccessMode.GLASS_BREAK,
                "allow",
                "CARE_BREAK_GLASS",
                None,
            ),
        )
        return stored

    def confirm_break_glass(self, session: Session, token: str) -> datetime:
        """Record post-event confirmation; repeating a completed confirmation is safe."""
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        stored = session.execute(
            select(BreakGlassSession)
            .where(BreakGlassSession.token_hash == token_hash)
            .with_for_update()
        ).scalar_one_or_none()
        now = datetime.now(UTC)
        if stored is None:
            raise LookupError("break-glass session not found")
        existing = _stored_utc(stored.confirmed_at)
        if existing is not None:
            return existing

        stored.confirmed_at = now
        opened_at = _stored_utc(stored.opened_at)
        append_audit_record(
            session,
            self._audit_event(
                stored.subject_key,
                AccessPurpose.CARE,
                opened_at,
                now,
                AccessMode.GLASS_BREAK,
                "allow",
                "CARE_CONFIRMATION",
                None,
                confirmed_at=now,
            ),
        )
        return now

    def evaluate_and_project(
        self,
        session: Session,
        request: AccessEvaluationRequest,
        metadata: dict[str, Any],
        *,
        break_glass_token: str | None = None,
    ) -> tuple[GovernanceDecision, GovernanceMetadataContract | None]:
        """Evaluate a request, project allowed metadata, and audit the outcome."""
        now = datetime.now(UTC)
        matching_session: BreakGlassSession | None = None
        invalid_context = False
        if break_glass_token:
            token_hash = hashlib.sha256(break_glass_token.encode("utf-8")).hexdigest()
            matching_session = session.execute(
                select(BreakGlassSession).where(
                    BreakGlassSession.token_hash == token_hash,
                    BreakGlassSession.subject_key == request.subject_key,
                )
            ).scalar_one_or_none()
            invalid_context = matching_session is None
            if (
                matching_session is not None
                and request.access_mode is AccessMode.GLASS_BREAK
                and now >= (_stored_utc(matching_session.expires_at) or now)
            ):
                invalid_context = True
        elif request.access_mode is AccessMode.GLASS_BREAK:
            invalid_context = True
        elif request.purpose is AccessPurpose.RESEARCH:
            any_break_glass = session.execute(
                select(BreakGlassSession.id)
                .where(BreakGlassSession.subject_key == request.subject_key)
                .limit(1)
            ).scalar_one_or_none()
            invalid_context = any_break_glass is not None

        timeline_rows = session.execute(
            select(ConsentEventRecord)
            .where(
                ConsentEventRecord.subject_key == request.subject_key,
                ConsentEventRecord.purpose == request.purpose.value,
            )
            .order_by(ConsentEventRecord.effective_at, ConsentEventRecord.id)
        ).scalars()
        invalid_consent_state = False
        try:
            timeline = [
                ConsentEvent(
                    row.subject_key,
                    AccessPurpose(row.purpose),
                    ConsentAction(row.action),
                    _stored_utc(row.effective_at),
                )
                for row in timeline_rows
            ]
        except ValueError:
            timeline = []
            invalid_consent_state = True
        evaluated_request = replace(
            request,
            has_care_break_glass=matching_session is not None,
            confirmed_at=(
                _stored_utc(matching_session.confirmed_at)
                if matching_session is not None
                else None
            ),
        )
        decision = decide_access(evaluated_request, timeline, now, self._approved_level)
        if invalid_consent_state:
            decision = GovernanceDecision(
                "deny", "UNKNOWN_STATE", None, decision.event_time, decision.query_time
            )
        if invalid_context and decision.reason_code not in {
            "INVALID_TIME",
            "FUTURE_EVENT",
            "TIME_NOT_STRICTLY_PRIOR",
        }:
            decision = GovernanceDecision(
                "deny", "UNKNOWN_STATE", None, decision.event_time, decision.query_time
            )

        projected: GovernanceMetadataContract | None = None
        if decision.verdict != "deny" and decision.disclosure_level is not None:
            try:
                projected = project_governed_metadata(decision, metadata)
            except (TypeError, ValueError) as exc:
                reason_code = (
                    "PII_REJECTED"
                    if "prohibited personal identifiers" in str(exc)
                    else "SCHEMA_INVALID"
                )
                decision = GovernanceDecision(
                    "deny", reason_code, None, decision.event_time, decision.query_time
                )

        append_audit_record(
            session,
            self._audit_event(
                request.subject_key,
                request.purpose,
                decision.event_time,
                decision.query_time or now,
                request.access_mode,
                decision.verdict,
                decision.reason_code,
                decision.disclosure_level,
            ),
        )
        return decision, projected if decision.verdict != "deny" else None

    def _audit_event(
        self,
        subject_key: str,
        purpose: AccessPurpose,
        event_time: datetime | None,
        query_time: datetime | None,
        access_mode: AccessMode,
        verdict: str,
        reason_code: str,
        disclosure_level: DisclosureLevel | None,
        *,
        confirmed_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Build the allowlisted audit payload, excluding identifiers and free text."""
        event = {
            "subject_ref": self.subject_reference(subject_key),
            "purpose": purpose.value,
            "event_time": _iso_time(event_time),
            "query_time": _iso_time(query_time),
            "access_mode": access_mode.value,
            "verdict": verdict,
            "reason_code": reason_code,
            "disclosure_level": disclosure_level.value if disclosure_level else None,
        }
        if confirmed_at is not None:
            event["confirmed_at"] = _iso_time(confirmed_at)
        return event
