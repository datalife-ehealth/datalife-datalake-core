"""Tests for progressive governance metadata disclosure contracts."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from governance.disclosure_contracts import (
    DisclosureLevel,
    GovernanceMetadataContract,
    validate_export_fields,
)
from services.parsing import parse_payload
from services.pii import scan_payload


def test_m0_allows_only_the_authorized_queue():
    contract = GovernanceMetadataContract(
        DisclosureLevel.M0, {"authorized_queue": "triage-east"}
    )

    assert contract.metadata == {"authorized_queue": "triage-east"}
    assert contract.allowed_fields == frozenset({"authorized_queue"})


def test_m1_allows_aggregated_queue_counts():
    contract = GovernanceMetadataContract(
        DisclosureLevel.M1,
        {"authorized_queue": "triage-east", "queue_counts": {"urgent": 12, "routine": 4}},
    )

    assert contract.metadata["queue_counts"] == {"urgent": 12, "routine": 4}


def test_m2_allows_deidentified_gate_reason_counts():
    contract = GovernanceMetadataContract(
        DisclosureLevel.M2,
        {
            "authorized_queue": "triage-east",
            "queue_counts": {"urgent": 12},
            "gate_reason_counts": {"missing_consent": 2},
        },
    )

    assert contract.metadata["gate_reason_counts"] == {"missing_consent": 2}


def test_m3_allows_controlled_baseline_covariates():
    contract = GovernanceMetadataContract(
        DisclosureLevel.M3,
        {
            "authorized_queue": "triage-east",
            "queue_counts": {"urgent": 12},
            "gate_reason_counts": {"missing_consent": 2},
            "age_band": "35-44",
            "sex": "female",
            "condition_group": "E11.9",
            "risk_score": 0.75,
        },
    )

    assert contract.level is DisclosureLevel.M3
    assert contract.metadata["risk_score"] == 0.75


@pytest.mark.parametrize(
    "level,extra_field",
    [
        (DisclosureLevel.M0, {"queue_counts": {"urgent": 1}}),
        (DisclosureLevel.M1, {"gate_reason_counts": {"missing_consent": 1}}),
        (DisclosureLevel.M2, {"age_band": "35-44"}),
    ],
)
def test_lower_levels_reject_higher_level_fields(level, extra_field):
    metadata = {"authorized_queue": "triage-east", **extra_field}

    with pytest.raises(ValueError):
        GovernanceMetadataContract(level, metadata)


@pytest.mark.parametrize("field", ["patient_id", "mrn", "ssn", "name", "dob"])
def test_plaintext_patient_identity_fields_are_rejected(field):
    with pytest.raises(ValueError):
        GovernanceMetadataContract(
            DisclosureLevel.M3,
            {"authorized_queue": "triage-east", field: "sensitive-value"},
        )


def test_identifier_shaped_metadata_values_are_rejected():
    with pytest.raises(ValueError):
        GovernanceMetadataContract(
            DisclosureLevel.M0,
            {"authorized_queue": "care-team@example.org"},
        )


@pytest.mark.parametrize(
    "metadata",
    [
        {"authorized_queue": "triage-east", "queue_counts": {"urgent": True}},
        {"authorized_queue": "triage-east", "queue_counts": {"urgent": -1}},
        {"authorized_queue": "triage-east", "risk_score": float("nan")},
        {"authorized_queue": "triage-east", "age_band": "1980-01-01"},
    ],
)
def test_invalid_count_and_baseline_shapes_are_rejected(metadata):
    with pytest.raises(ValueError):
        GovernanceMetadataContract(DisclosureLevel.M3, metadata)


def test_contract_metadata_is_deeply_immutable():
    source_counts = {"urgent": 3}
    contract = GovernanceMetadataContract(
        DisclosureLevel.M1,
        {"authorized_queue": "triage-east", "queue_counts": source_counts},
    )

    source_counts["urgent"] = 99
    assert contract.metadata["queue_counts"]["urgent"] == 3
    with pytest.raises(TypeError):
        contract.metadata["queue_counts"]["urgent"] = 4
    with pytest.raises(TypeError):
        contract.metadata["authorized_queue"] = "other"


def test_export_validator_returns_the_immutable_contract():
    contract = validate_export_fields(
        DisclosureLevel.M0, {"authorized_queue": "triage-east"}
    )

    assert isinstance(contract, GovernanceMetadataContract)
    assert isinstance(contract.metadata, Mapping)


def test_existing_pii_parser_contract_remains_compatible():
    parsed = parse_payload(
        "json",
        "application/json",
        '{"patient_id":"subj-0001"}',
        max_body_bytes=1024,
        max_depth=8,
        max_nodes=32,
        max_dicom_values=8,
    )

    findings = scan_payload(parsed)
    assert any(finding.category == "government_id" for finding in findings)
