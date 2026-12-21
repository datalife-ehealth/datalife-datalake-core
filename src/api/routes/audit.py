"""Merkle integrity and OTP-scoped audit event endpoints."""

from datetime import datetime

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel

from api.routes.access import _governance, audit_log, controller
from services.audit import (
    DEFAULT_LIMIT,
    EVENT_TYPES,
    MAX_LIMIT,
    audit_transaction,
    query_audit_events,
)
from services.crypto import verify_chain

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


class AuditEventOut(BaseModel):
    height: int
    block_hash: str
    event_type: str
    subject_key: str
    occurred_at: str | None
    state: str
    purpose: str
    access_mode: str
    disclosure_level: str | None


class AuditEventsResponse(BaseModel):
    events: list[AuditEventOut]
    next_after_height: int | None


@router.get("/verify")
def verify() -> dict[str, object]:
    blocks = audit_log()
    return {"ok": verify_chain(blocks), "height": len(blocks)}


def _bearer_token(authorization: str | None) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(status_code=401, detail="invalid or missing bearer token")
    return token.strip()


@router.get("/events", response_model=AuditEventsResponse)
def list_events(
    subject_key: str = Query(min_length=1, max_length=64),
    event_type: str | None = None,
    occurred_from: datetime | None = Query(default=None, alias="from"),
    occurred_to: datetime | None = Query(default=None, alias="to"),
    after_height: int | None = Query(default=None, ge=0),
    limit: int = Query(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT),
    authorization: str | None = Header(default=None),
) -> AuditEventsResponse:
    """List audit events for one subject. Requires ``Authorization: Bearer <OTP>``.

    Status codes: 401 missing/malformed/expired/wrong-subject token (identical
    response, so event existence is never revealed); 422 invalid event type,
    naive or reversed time range, or limit outside 1..MAX_LIMIT.
    """
    token = _bearer_token(authorization)
    if not controller().validate_otp(token, subject_key):
        raise HTTPException(status_code=401, detail="invalid or missing bearer token")
    if event_type is not None and event_type not in EVENT_TYPES:
        raise HTTPException(status_code=422, detail="unknown event type")
    try:
        with audit_transaction() as session:
            rows = query_audit_events(
                session,
                _governance.subject_reference(subject_key),
                event_type=event_type,
                occurred_from=occurred_from,
                occurred_to=occurred_to,
                after_height=after_height,
                limit=limit,
            )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    events = [AuditEventOut(subject_key=subject_key, **row) for row in rows]
    next_height = events[-1].height if len(events) == limit else None
    return AuditEventsResponse(events=events, next_after_height=next_height)
