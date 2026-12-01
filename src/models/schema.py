"""SQLAlchemy models for users, documents, crises, and Merkle blocks.

The personal tier (name, CPF, phone, emergency contacts) is intentionally absent.
`User` stores only a lake subject key controlled by the patient client.
"""

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_key: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(64), unique=True)
    title: Mapped[str] = mapped_column(String(200))


class Document(Base):
    __tablename__ = "documents"
    # object_key is a content address (payload digest prefix). The same synthetic
    # content may legitimately be ingested under different opaque subject_keys, so
    # uniqueness is scoped to the (subject_key, object_key) pair instead of being
    # global. This also gives duplicate ingests for one subject a deterministic,
    # idempotent identity rather than a hard global collision.
    __table_args__ = (UniqueConstraint("subject_key", "object_key", name="uq_documents_subject_object"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_key: Mapped[str] = mapped_column(String(64), index=True)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id"), nullable=True)
    kind: Mapped[str] = mapped_column(String(32))
    object_key: Mapped[str] = mapped_column(String(128), index=True)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[str] = mapped_column(String(80), default="application/json")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    project: Mapped[Project | None] = relationship()


class CrisisRecord(Base):
    __tablename__ = "crisis_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_key: Mapped[str] = mapped_column(String(64), index=True)
    physician_id: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(32), default="UNCONFIRMED")
    opened_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class MerkleBlock(Base):
    __tablename__ = "merkle_blocks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    height: Mapped[int] = mapped_column(Integer, unique=True)
    previous_hash: Mapped[str] = mapped_column(String(64))
    merkle_root: Mapped[str] = mapped_column(String(64))
    block_hash: Mapped[str] = mapped_column(String(64), unique=True)
    body: Mapped[str] = mapped_column(Text)


class ConsentEventRecord(Base):
    """Purpose-scoped consent transition stored as an immutable timeline event."""

    __tablename__ = "consent_events"
    __table_args__ = (
        UniqueConstraint(
            "subject_key",
            "purpose",
            "action",
            "effective_at",
            name="uq_consent_event_transition",
        ),
        CheckConstraint("purpose IN ('care', 'research')", name="ck_consent_event_purpose"),
        CheckConstraint("action IN ('grant', 'revoke')", name="ck_consent_event_action"),
        Index("ix_consent_subject_purpose_time", "subject_key", "purpose", "effective_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_key: Mapped[str] = mapped_column(String(64), nullable=False)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    effective_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class BreakGlassSession(Base):
    """Persist a break-glass grant without retaining its token or free-text reason."""

    __tablename__ = "break_glass_sessions"
    __table_args__ = (Index("ix_break_glass_subject_opened", "subject_key", "opened_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    subject_key: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    physician_id: Mapped[str] = mapped_column(String(64), nullable=False)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
