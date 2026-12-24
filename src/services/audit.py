"""Transactional persistence for the append-only Merkle audit chain."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from core.database import session_scope
from models.schema import MerkleBlock
from services.crypto import seal

_audit_lock = threading.RLock()
_AUDIT_FIELDS = frozenset(
    {
        "subject_ref",
        "purpose",
        "event_time",
        "query_time",
        "access_mode",
        "verdict",
        "reason_code",
        "disclosure_level",
    }
)
_REASON_CODES = frozenset(
    {
        "OTP_ISSUED",
        "CONSENT_GRANT",
        "CONSENT_REVOKE",
        "CARE_BREAK_GLASS",
        "CARE_CONFIRMATION",
        "INVALID_TIME",
        "UNKNOWN_STATE",
        "FUTURE_EVENT",
        "TIME_NOT_STRICTLY_PRIOR",
        "BREAK_GLASS_CARE_ONLY",
        "CONSENT_REVOKED",
        "CONSENT_REQUIRED",
        "CONSENT_NOT_ACTIVE_AT_EVENT",
        "POST_EVENT_CONFIRMATION_LOCKED",
        "RESEARCH_CONSENT_REQUIRED",
        "CONSENT_ACTIVE",
        "DISCLOSURE_CAPPED",
        "PII_REJECTED",
        "SCHEMA_INVALID",
    }
)
_SUBJECT_REF = re.compile(r"^[0-9a-f]{64}$")
_GENESIS_HASH = "0" * 64


class AuditChainError(Exception):
    """The persisted chain failed verification.

    Carries only a fixed reason and a chain position, never stored contents.
    """

    def __init__(self, reason: str, at_height: int) -> None:
        super().__init__(f"audit chain verification failed: {reason} at height {at_height}")
        self.reason = reason
        self.at_height = at_height


def _check_block(row: MerkleBlock, height: int, previous_hash: str) -> None:
    """Raise ``AuditChainError`` unless ``row`` is the intact block at ``height``."""
    if row.height != height:
        raise AuditChainError("height_gap", height)
    if row.previous_hash != previous_hash:
        raise AuditChainError("broken_link", height)
    try:
        records = json.loads(row.body)
        if not isinstance(records, list):
            raise AuditChainError("malformed_body", height)
        expected = seal(records, previous_hash, height)
    except (TypeError, ValueError, RecursionError):
        # ``from None``: parser errors can quote the stored body.
        raise AuditChainError("malformed_body", height) from None
    if (row.merkle_root, row.block_hash) != (expected["merkle_root"], expected["block_hash"]):
        raise AuditChainError("hash_mismatch", height)


def verify_persisted_chain(session: Session) -> int:
    """Verify every persisted block and return the chain height (block count)."""
    height = 0
    previous_hash = _GENESIS_HASH
    for row in session.execute(select(MerkleBlock).order_by(MerkleBlock.height)).scalars():
        _check_block(row, height, previous_hash)
        height += 1
        previous_hash = row.block_hash
    return height


def chain_height(session: Session) -> int:
    """Return the number of persisted blocks without reading their contents."""
    return session.execute(select(func.count()).select_from(MerkleBlock)).scalar_one()


@contextmanager
def audit_transaction() -> Iterator[Session]:
    """Serialize writers and commit related state and audit updates atomically."""
    with _audit_lock:
        with session_scope() as session:
            yield session


def append_audit_record(session: Session, event: dict[str, Any]) -> dict[str, Any]:
    """Seal and persist one event while the caller holds ``audit_transaction``."""
    keys = set(event)
    if keys not in (_AUDIT_FIELDS, _AUDIT_FIELDS | {"confirmed_at"}):
        raise ValueError("audit event contains unsupported fields")
    if (
        not isinstance(event["subject_ref"], str)
        or not _SUBJECT_REF.fullmatch(event["subject_ref"])
        or event["purpose"] not in {"care", "research"}
        or event["access_mode"] not in {"standard", "glass_break"}
        or event["verdict"] not in {"allow", "downgrade", "deny"}
        or event["reason_code"] not in _REASON_CODES
        or event["disclosure_level"] not in {None, "M0", "M1", "M2", "M3"}
        or ("confirmed_at" in event and event["reason_code"] != "CARE_CONFIRMATION")
    ):
        raise ValueError("audit event does not match the supported schema")
    bind = session.get_bind()
    if bind.dialect.name != "sqlite":
        session.execute(
            text(
                "SELECT version FROM datalife_schema_versions "
                "WHERE version = 1 FOR UPDATE"
            )
        ).scalar_one()
    tail = session.execute(
        select(MerkleBlock)
        .order_by(MerkleBlock.height.desc())
        .limit(2)
        .with_for_update()
    ).scalars().all()
    height = 0
    previous_hash = _GENESIS_HASH
    if tail:
        # Never extend a damaged tip. Only the tip and its link are checked here;
        # the whole chain is verified at startup and by the verify endpoint.
        latest = tail[0]
        parent_hash = tail[1].block_hash if len(tail) > 1 else _GENESIS_HASH
        parent_height = tail[1].height if len(tail) > 1 else -1
        _check_block(latest, parent_height + 1, parent_hash)
        height = latest.height + 1
        previous_hash = latest.block_hash
    block = seal([event], previous_hash, height)
    session.add(
        MerkleBlock(
            height=block["height"],
            previous_hash=block["previous_hash"],
            merkle_root=block["merkle_root"],
            block_hash=block["block_hash"],
            body=json.dumps(block["records"], sort_keys=True, separators=(",", ":")),
        )
    )
    return block


def load_audit_log(session: Session) -> list[dict[str, Any]]:
    """Load persisted blocks in chain order using the public ``seal`` shape."""
    rows = session.execute(select(MerkleBlock).order_by(MerkleBlock.height)).scalars()
    return [
        {
            "height": row.height,
            "previous_hash": row.previous_hash,
            "merkle_root": row.merkle_root,
            "block_hash": row.block_hash,
            "records": json.loads(row.body),
        }
        for row in rows
    ]
