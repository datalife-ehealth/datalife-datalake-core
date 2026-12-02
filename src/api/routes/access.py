"""Patient OTP grants and physician glass-break."""

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError

from core.config import get_settings
from governance.disclosure_contracts import DisclosureLevel
from governance.temporal_access import (
    AccessEvaluationRequest,
    AccessMode,
    AccessPurpose,
    ConsentAction,
)
from models.schema import BreakGlassSession, ConsentEventRecord, MerkleBlock
from services.access_control import AccessController, GovernanceAccessService
from services.audit import append_audit_record, audit_transaction, load_audit_log
from services.pii import is_pseudonymous_subject_key, scan_subject_key, scan_text

router = APIRouter(prefix="/api/v1/access", tags=["access"])
_settings = get_settings()
_controller = AccessController(_settings.audit_secret, _settings.physician_ids())
_governance = GovernanceAccessService(_settings.audit_secret)


def _plain_mapping(value: Any) -> Any:
    """Convert immutable contract mappings into JSON-serializable containers."""
    if isinstance(value, Mapping):
        return {key: _plain_mapping(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_plain_mapping(item) for item in value]
    return value


class OtpRequest(BaseModel):
    subject_key: str
    physician_id: str
    ttl_seconds: int = Field(default=900, gt=0, le=86400)


class OtpCheck(BaseModel):
    token: str
    subject_key: str


class GlassBreakRequest(BaseModel):
    physician_id: str
    subject_key: str
    reason: str = Field(min_length=1, max_length=4000)


class ConsentChangeRequest(BaseModel):
    subject_key: str = Field(min_length=4, max_length=64)
    purpose: AccessPurpose
    action: ConsentAction

    @field_validator("subject_key")
    @classmethod
    def validate_subject_key(cls, value: str) -> str:
        if scan_subject_key(value) or not is_pseudonymous_subject_key(value):
            raise ValueError("subject_key must be a pseudonymous identifier")
        return value


class BreakGlassConfirmationRequest(BaseModel):
    token: str = Field(min_length=32, max_length=128)


class GovernedAccessRequest(BaseModel):
    subject_key: str = Field(min_length=4, max_length=64)
    purpose: AccessPurpose
    access_mode: AccessMode = AccessMode.STANDARD
    event_time: datetime | None
    requested_level: DisclosureLevel | None = None
    break_glass_token: str | None = Field(default=None, min_length=32, max_length=128)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("subject_key")
    @classmethod
    def validate_subject_key(cls, value: str) -> str:
        if scan_subject_key(value) or not is_pseudonymous_subject_key(value):
            raise ValueError("subject_key must be a pseudonymous identifier")
        return value


def controller() -> AccessController:
    return _controller


def audit_log() -> list[dict[str, Any]]:
    with audit_transaction() as session:
        return load_audit_log(session)


def reset_access_store() -> None:
    """Reset shared audit log and grant store for test isolation."""
    with audit_transaction() as session:
        session.query(ConsentEventRecord).delete()
        session.query(BreakGlassSession).delete()
        session.query(MerkleBlock).delete()
    _controller.reset()


def _append(event: dict[str, Any]) -> None:
    with audit_transaction() as session:
        append_audit_record(session, event)


@router.post("/otp")
def issue_otp(payload: OtpRequest) -> dict[str, Any]:
    grant = _controller.issue_otp(payload.subject_key, payload.physician_id, payload.ttl_seconds)
    with audit_transaction() as session:
        _governance.record_otp_issued(session, grant)
    return {"token": grant.token, "expires_at": grant.expires_at, "kind": grant.kind}


@router.post("/otp/validate")
def validate_otp(payload: OtpCheck) -> dict[str, bool]:
    return {"valid": _controller.validate_otp(payload.token, payload.subject_key)}


@router.post("/glass-break")
def glass_break(payload: GlassBreakRequest) -> dict[str, Any]:
    # Reject direct identifiers in the free-text reason before issuing a grant or
    # appending to the audit chain, so PII can never enter the ledger. subject_key and
    # physician_id are opaque/configured values and are intentionally not scanned.
    if scan_text(payload.reason):
        raise HTTPException(
            status_code=422,
            detail="personal identifiers are not accepted in the reason field",
        )
    try:
        grant = _controller.glass_break(payload.physician_id, payload.subject_key, payload.reason)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    with audit_transaction() as session:
        _governance.record_break_glass(session, grant)
    return {"token": grant.token, "kind": grant.kind, "state": "UNCONFIRMED"}


@router.post("/consent")
def record_consent(payload: ConsentChangeRequest) -> dict[str, str]:
    try:
        with audit_transaction() as session:
            effective_at = _governance.record_consent(
                session, payload.subject_key, payload.purpose, payload.action
            )
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="consent transition already exists") from exc
    return {
        "purpose": payload.purpose.value,
        "action": payload.action.value,
        "effective_at": effective_at.isoformat(),
    }


@router.post("/glass-break/confirm")
def confirm_glass_break(payload: BreakGlassConfirmationRequest) -> dict[str, str]:
    try:
        with audit_transaction() as session:
            confirmed_at = _governance.confirm_break_glass(session, payload.token)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="break-glass session not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail="break-glass session expired") from exc
    return {"state": "CONFIRMED", "confirmed_at": confirmed_at.isoformat()}


@router.post("/evaluate")
def evaluate_governed_access(payload: GovernedAccessRequest) -> dict[str, Any]:
    request = AccessEvaluationRequest(
        subject_key=payload.subject_key,
        purpose=payload.purpose,
        access_mode=payload.access_mode,
        event_time=payload.event_time,
        requested_level=payload.requested_level,
    )
    with audit_transaction() as session:
        decision, metadata = _governance.evaluate_and_project(
            session,
            request,
            payload.metadata,
            break_glass_token=payload.break_glass_token,
        )

    response: dict[str, Any] = {
        "verdict": decision.verdict,
        "reason_code": decision.reason_code,
    }
    if decision.disclosure_level is not None:
        response["disclosure_level"] = decision.disclosure_level.value
    if decision.verdict != "deny" and metadata is not None:
        response["metadata"] = _plain_mapping(metadata.metadata)
    return response
