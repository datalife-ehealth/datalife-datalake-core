"""Transactional persistence for the append-only Merkle audit chain."""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import select, text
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
    latest = session.execute(
        select(MerkleBlock)
        .order_by(MerkleBlock.height.desc())
        .limit(1)
        .with_for_update()
    ).scalar_one_or_none()
    height = latest.height + 1 if latest is not None else 0
    previous_hash = latest.block_hash if latest is not None else "0" * 64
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
