from __future__ import annotations

import copy

import pytest

from proofdiff.domain.assurance import (
    AssuranceStatus,
    EnvironmentEquivalenceResult,
    EvidenceCompleteness,
    ExecutionState,
    LifecycleState,
    VerifierResult,
)
from proofdiff.domain.errors import InputError
from proofdiff.domain.models import DecisionStatus
from proofdiff.engine.assurance import (
    assurance_contract_digest,
    compare_environment,
    lifecycle_transition_allowed,
    load_assurance_contract_v1,
    quarantine_required,
    validate_assurance_contract,
    validate_identity_value,
    validate_required_identities,
)
from proofdiff.engine.canonical import canonical_bytes


def _required_identities(*, include_attempt: bool = False) -> dict[str, str]:
    values = {
        "verifier": "proofdiff-independent-verifier-v1",
        "evidence_bundle": "sha256:" + ("a" * 64),
        "protocol_contract": "proofdiff.assurance.contract.v1",
    }
    if include_attempt:
        values["execution_attempt"] = "run-123-attempt-1"
    return values


def test_contract_v1_is_valid_and_canonical() -> None:
    contract = load_assurance_contract_v1()
    validate_assurance_contract(contract)
    assert contract["assurance_states"] == ["VALID", "INVALID", "UNVERIFIABLE"]
    assert contract["evidence_classes"]["ESSENTIAL"]["missing"] == "UNVERIFIABLE"
    assert contract["evidence_classes"]["OPTIONAL"]["missing"] == "NO_EFFECT"
    assert assurance_contract_digest(contract) == assurance_contract_digest(copy.deepcopy(contract))
    assert canonical_bytes(contract) == canonical_bytes(copy.deepcopy(contract))


def test_contract_rejects_invalid_enum_state() -> None:
    contract = copy.deepcopy(load_assurance_contract_v1())
    contract["execution_states"].append("scientifically_successful")
    with pytest.raises(InputError, match="execution state set drifted"):
        validate_assurance_contract(contract)


def test_contract_rejects_unknown_schema_version() -> None:
    contract = copy.deepcopy(load_assurance_contract_v1())
    contract["schema_version"] = "proofdiff.assurance.contract.v2"
    with pytest.raises(InputError, match="unsupported assurance contract schema_version"):
        validate_assurance_contract(contract)


def test_lifecycle_rejects_illegal_transition() -> None:
    assert lifecycle_transition_allowed(LifecycleState.PREPARED, LifecycleState.EXECUTED)
    assert lifecycle_transition_allowed(LifecycleState.SEALED, LifecycleState.VERIFIED)
    assert not lifecycle_transition_allowed(LifecycleState.RELEASED, LifecycleState.PREPARED)
    assert not lifecycle_transition_allowed(LifecycleState.QUARANTINED, LifecycleState.RELEASED)


def test_required_identity_and_optional_omission_semantics() -> None:
    identities = _required_identities()
    validate_required_identities(identities)
    assert "source_tree" not in identities

    with pytest.raises(InputError, match="missing required assurance identity: verifier"):
        validate_required_identities(
            {
                "evidence_bundle": identities["evidence_bundle"],
                "protocol_contract": identities["protocol_contract"],
            }
        )

    with pytest.raises(InputError, match="missing required assurance identity: execution_attempt"):
        validate_required_identities(identities, execution_state=ExecutionState.COMPLETED)

    validate_required_identities(_required_identities(include_attempt=True), execution_state=ExecutionState.COMPLETED)


def test_malformed_identity_is_rejected() -> None:
    with pytest.raises(InputError, match="malformed source_revision identity"):
        validate_identity_value("source_revision", "not-a-git-object")
    with pytest.raises(InputError, match="malformed evidence_bundle identity"):
        validate_identity_value("evidence_bundle", "sha256:not-hex")


def test_environment_equivalence_allows_policy_equivalence() -> None:
    expected = {
        "platform": "macOS",
        "architecture": "ARM64",
        "python_runtime": "Python 3.13.15",
        "dependencies": "sha256:" + ("1" * 64),
        "runner_class": "proofdiff",
        "sandbox_policy": "phase8b-d2-sandbox-v1",
        "critical_environment": {"PYTHONPATH": "src"},
        "hostname": "host-a",
    }
    observed = {
        **expected,
        "python_runtime": "Python 3.13.9",
        "hostname": "host-b",
    }
    result = compare_environment(expected, observed)
    assert result.compatible
    assert result.incompatible_fields == ()
    assert result.allowed_differences == ("python_runtime",)
    assert result.informational_differences == ("hostname",)


def test_environment_incompatibility_is_explicit() -> None:
    expected = {
        "platform": "macOS",
        "architecture": "ARM64",
        "runner_class": "proofdiff",
    }
    observed = {
        "platform": "macOS",
        "architecture": "x86_64",
        "runner_class": "proofdiff",
    }
    result = compare_environment(expected, observed)
    assert not result.compatible
    assert result.incompatible_fields == ("architecture",)


def test_outcome_is_independent_from_valid_assurance() -> None:
    result = VerifierResult(
        assurance_status=AssuranceStatus.VALID,
        execution_state=ExecutionState.COMPLETED,
        lifecycle_state=LifecycleState.VERIFIED,
        outcome=DecisionStatus.BLOCK,
        input_bundle_identity="sha256:" + ("a" * 64),
        verifier_identity="proofdiff-independent-verifier-v1",
        subject_identities={"candidate": "b" * 40},
        evidence_completeness=EvidenceCompleteness(
            essential_present=("candidate-bytes",),
            optional_missing=("external-receipt",),
        ),
        environment_equivalence=EnvironmentEquivalenceResult(
            compatible=True,
            allowed_differences=("python_runtime",),
        ),
    )
    payload = result.to_dict()
    assert payload["assurance_status"] == "VALID"
    assert payload["execution_state"] == "completed"
    assert payload["outcome"] == "BLOCK"
    assert payload["quarantine"]["required"] is False


def test_quarantine_semantics_do_not_depend_on_product_outcome() -> None:
    assert not quarantine_required(AssuranceStatus.VALID)
    assert quarantine_required(AssuranceStatus.INVALID)
    assert quarantine_required(AssuranceStatus.UNVERIFIABLE)
