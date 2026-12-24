"""Merkle integrity endpoint."""

from fastapi import APIRouter

from services.audit import (
    AuditChainError,
    audit_transaction,
    chain_height,
    verify_persisted_chain,
)

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("/verify")
def verify() -> dict[str, object]:
    with audit_transaction() as session:
        try:
            return {"ok": True, "height": verify_persisted_chain(session)}
        except AuditChainError as exc:
            return {
                "ok": False,
                "height": chain_height(session),
                "reason": exc.reason,
                "failed_at_height": exc.at_height,
            }
