from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from proofdiff.domain.models import DecisionStatus

JSON = dict[str, Any]


class ExecutionState(str, Enum):
    NOT_STARTED = "not_started"
    COMPLETED = "completed"
    INFRASTRUCTURE_ERROR = "infrastructure_error"
    TIMEOUT = "timeout"


class AssuranceStatus(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    UNVERIFIABLE = "UNVERIFIABLE"


class EvidenceClass(str, Enum):
    ESSENTIAL = "ESSENTIAL"
    OPTIONAL = "OPTIONAL"
    DERIVED = "DERIVED"
    EXTERNAL_RECEIPT = "EXTERNAL_RECEIPT"


class EnvironmentFieldPolicy(str, Enum):
    REQUIRED_EQUAL = "REQUIRED_EQUAL"
    ALLOWED_EQUIVALENT = "ALLOWED_EQUIVALENT"
    INFORMATIONAL = "INFORMATIONAL"


class LifecycleState(str, Enum):
    PREPARED = "prepared"
    EXECUTED = "executed"
    OBSERVED = "observed"
    SEALED = "sealed"
    VERIFIED = "verified"
    QUARANTINED = "quarantined"
    RELEASED = "released"


class IdentityRequirement(str, Enum):
    REQUIRED = "REQUIRED"
    CONDITIONAL = "CONDITIONAL"
    OPTIONAL = "OPTIONAL"


@dataclass(frozen=True)
class EnvironmentEquivalenceResult:
    compatible: bool
    incompatible_fields: tuple[str, ...] = ()
    allowed_differences: tuple[str, ...] = ()
    informational_differences: tuple[str, ...] = ()

    def to_dict(self) -> JSON:
        return {
            "compatible": self.compatible,
            "incompatible_fields": list(self.incompatible_fields),
            "allowed_differences": list(self.allowed_differences),
            "informational_differences": list(self.informational_differences),
        }


@dataclass(frozen=True)
class EvidenceCompleteness:
    essential_present: tuple[str, ...] = ()
    essential_missing: tuple[str, ...] = ()
    optional_missing: tuple[str, ...] = ()
    unexpected: tuple[str, ...] = ()

    def to_dict(self) -> JSON:
        return {
            "essential_present": list(self.essential_present),
            "essential_missing": list(self.essential_missing),
            "optional_missing": list(self.optional_missing),
            "unexpected": list(self.unexpected),
        }


@dataclass(frozen=True)
class VerifierFinding:
    code: str
    message: str
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> JSON:
        return {
            "code": self.code,
            "message": self.message,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class VerifierResult:
    assurance_status: AssuranceStatus
    execution_state: ExecutionState
    lifecycle_state: LifecycleState
    input_bundle_identity: str
    verifier_identity: str
    subject_identities: dict[str, str]
    evidence_completeness: EvidenceCompleteness
    environment_equivalence: EnvironmentEquivalenceResult
    verified_bindings: tuple[str, ...] = ()
    violations: tuple[VerifierFinding, ...] = ()
    unverifiable_reasons: tuple[VerifierFinding, ...] = ()
    outcome: DecisionStatus | None = None
    quarantine_required: bool = False
    quarantine_reasons: tuple[str, ...] = ()

    def to_dict(self) -> JSON:
        return {
            "schema_version": "proofdiff.assurance.verifier-result.v1",
            "assurance_status": self.assurance_status.value,
            "execution_state": self.execution_state.value,
            "lifecycle_state": self.lifecycle_state.value,
            "outcome": self.outcome.value if self.outcome is not None else None,
            "input_bundle_identity": self.input_bundle_identity,
            "verifier_identity": self.verifier_identity,
            "subject_identities": dict(sorted(self.subject_identities.items())),
            "evidence_completeness": self.evidence_completeness.to_dict(),
            "verified_bindings": list(self.verified_bindings),
            "violations": [item.to_dict() for item in self.violations],
            "unverifiable_reasons": [item.to_dict() for item in self.unverifiable_reasons],
            "environment_equivalence": self.environment_equivalence.to_dict(),
            "quarantine": {
                "required": self.quarantine_required,
                "reason_codes": list(self.quarantine_reasons),
            },
        }
