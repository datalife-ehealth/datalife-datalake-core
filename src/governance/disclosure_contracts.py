"""Progressive, allowlisted metadata disclosure contracts.

The levels are cumulative: each level retains the fields authorized at lower levels
and adds only its own disclosure category. This module validates exported metadata;
it does not de-identify clinical data or grant access to it.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any

from services.parsing import ParseResult, PayloadKind
from services.pii import scan_payload


class DisclosureLevel(str, Enum):
    """Maximum metadata disclosure permitted by a governance contract."""

    M0 = "M0"
    M1 = "M1"
    M2 = "M2"
    M3 = "M3"


_ALLOWED_FIELDS: dict[DisclosureLevel, frozenset[str]] = {
    DisclosureLevel.M0: frozenset({"authorized_queue"}),
    DisclosureLevel.M1: frozenset({"authorized_queue", "queue_counts"}),
    DisclosureLevel.M2: frozenset(
        {"authorized_queue", "queue_counts", "gate_reason_counts"}
    ),
    DisclosureLevel.M3: frozenset(
        {
            "authorized_queue",
            "queue_counts",
            "gate_reason_counts",
            "age_band",
            "sex",
            "condition_group",
            "risk_score",
        }
    ),
}

_COUNT_FIELDS = frozenset({"queue_counts", "gate_reason_counts"})
_CODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_AGE_BANDS = frozenset(
    {"0-17", "18-24", "25-34", "35-44", "45-54", "55-64", "65-74", "75-84", "85+", "unknown"}
)
_SEX_VALUES = frozenset({"female", "male", "intersex", "other", "unknown"})


@dataclass(frozen=True, slots=True)
class GovernanceMetadataContract:
    """Immutable, validated metadata allowed at one disclosure level.

    Count maps accept non-negative integer aggregates keyed by stable codes. M3
    baseline values are restricted to coarse age bands, a controlled sex value,
    condition codes, and finite risk scores in the inclusive range 0..1.
    """

    level: DisclosureLevel
    metadata: Mapping[str, Any]

    def __post_init__(self) -> None:
        try:
            level = DisclosureLevel(self.level)
        except (TypeError, ValueError) as exc:
            raise ValueError("unsupported disclosure level") from exc
        if not isinstance(self.metadata, Mapping):
            raise ValueError("metadata must be a mapping")

        data = dict(self.metadata)
        if any(not isinstance(field, str) for field in data):
            raise ValueError("metadata fields must be strings")

        allowed = _ALLOWED_FIELDS[level]
        if data.keys() - allowed:
            raise ValueError("metadata contains fields not allowed at this disclosure level")

        for field, value in data.items():
            if field == "authorized_queue":
                if not isinstance(value, str) or not _CODE_RE.fullmatch(value):
                    raise ValueError("authorized_queue must be a stable queue code")
            elif field in _COUNT_FIELDS:
                self._validate_counts(value)
            elif field == "age_band":
                if not isinstance(value, str) or value not in _AGE_BANDS:
                    raise ValueError("age_band must use a supported coarse age band")
            elif field == "sex":
                if not isinstance(value, str) or value not in _SEX_VALUES:
                    raise ValueError("sex must use a supported controlled value")
            elif field == "condition_group":
                if not isinstance(value, str) or not _CODE_RE.fullmatch(value):
                    raise ValueError("condition_group must be a stable code")
            elif field == "risk_score":
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not 0 <= value <= 1
                    or not math.isfinite(value)
                ):
                    raise ValueError("risk_score must be finite and between 0 and 1")

        # The schema checks above bound the shape before reusing the repository's
        # normalized-payload policy to inspect known identity keys and values.
        scan_document = {
            field: dict(value) if isinstance(value, Mapping) else value
            for field, value in data.items()
        }
        findings = scan_payload(
            ParseResult(PayloadKind.JSON, "application/json", scan_document)
        )
        if findings:
            raise ValueError("metadata contains prohibited personal identifiers")

        frozen = {
            field: MappingProxyType(dict(value)) if field in _COUNT_FIELDS else value
            for field, value in data.items()
        }
        object.__setattr__(self, "level", level)
        object.__setattr__(self, "metadata", MappingProxyType(frozen))

    @staticmethod
    def _validate_counts(value: Any) -> None:
        if not isinstance(value, Mapping):
            raise ValueError("count disclosures must be mappings")
        for code, count in value.items():
            if not isinstance(code, str) or not _CODE_RE.fullmatch(code):
                raise ValueError("count keys must be stable codes")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise ValueError("counts must be non-negative integers")

    @property
    def allowed_fields(self) -> frozenset[str]:
        """Return the top-level export fields permitted at this level."""
        return _ALLOWED_FIELDS[self.level]


def validate_export_fields(
    level: DisclosureLevel, metadata: Mapping[str, Any]
) -> GovernanceMetadataContract:
    """Validate and freeze metadata before it crosses an export boundary."""
    return GovernanceMetadataContract(level=level, metadata=metadata)
