from __future__ import annotations

import json
import re
from importlib.resources import files
from typing import Any

from proofdiff.domain.assurance import (
    AssuranceStatus,
    EnvironmentEquivalenceResult,
    EnvironmentFieldPolicy,
    ExecutionState,
    LifecycleState,
)
from proofdiff.domain.errors import InputError
from proofdiff.engine.canonical import digest, normalize

CONTRACT_SCHEMA_VERSION = "proofdiff.assurance.contract.v1"
CONTRACT_ID = "proofdiff.assurance.contract.v1"
RESULT_SCHEMA_VERSION = "proofdiff.assurance.verifier-result.v1"

_REPOSITORY_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GIT_OID_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_OPAQUE_ID_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}$")


def load_assurance_contract_v1() -> dict[str, Any]:
    resource = files("proofdiff.assurance").joinpath("contract-v1.json")
    value = json.loads(resource.read_text(encoding="utf-8"))
    normalized = normalize(value)
    if not isinstance(normalized, dict):
        raise InputError("assurance contract root must be an object")
    validate_assurance_contract(normalized)
    return normalized


def validate_assurance_contract(contract: dict[str, Any]) -> None:
    if contract.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        raise InputError("unsupported assurance contract schema_version")
    if contract.get("contract_id") != CONTRACT_ID:
        raise InputError("assurance contract id drifted")

    expected_execution = {item.value for item in ExecutionState}
    if set(contract.get("execution_states", [])) != expected_execution:
        raise InputError("assurance execution state set drifted")
    expected_assurance = {item.value for item in AssuranceStatus}
    if set(contract.get("assurance_states", [])) != expected_assurance:
        raise InputError("assurance status set drifted")
    if set(contract.get("outcome_states", [])) != {"PASS", "REVIEW", "BLOCK"}:
        raise InputError("product outcome state set drifted")

    identities = contract.get("identity_definitions")
    if not isinstance(identities, dict):
        raise InputError("identity_definitions must be an object")
    for required in ("verifier", "evidence_bundle", "protocol_contract"):
        definition = identities.get(required)
        if not isinstance(definition, dict) or definition.get("requirement") != "REQUIRED":
            raise InputError(f"required assurance identity is not REQUIRED: {required}")

    evidence_classes = contract.get("evidence_classes")
    if not isinstance(evidence_classes, dict) or set(evidence_classes) != {
        "ESSENTIAL",
        "OPTIONAL",
        "DERIVED",
        "EXTERNAL_RECEIPT",
    }:
        raise InputError("evidence class set drifted")
    if evidence_classes["ESSENTIAL"].get("missing") != "UNVERIFIABLE":
        raise InputError("missing essential evidence must be UNVERIFIABLE")
    if evidence_classes["OPTIONAL"].get("missing") != "NO_EFFECT":
        raise InputError("missing optional evidence must not invalidate assurance")
    for name, semantics in evidence_classes.items():
        if not isinstance(semantics, dict):
            raise InputError(f"invalid evidence class definition: {name}")
        if not str(semantics.get("tampered", "")).startswith("INVALID"):
            raise InputError(f"tampered evidence must be invalid: {name}")

    lifecycle = contract.get("lifecycle")
    if not isinstance(lifecycle, dict):
        raise InputError("lifecycle must be an object")
    states = lifecycle.get("states")
    if not isinstance(states, list) or set(states) != {item.value for item in LifecycleState}:
        raise InputError("lifecycle state set drifted")
    transitions = lifecycle.get("transitions")
    if not isinstance(transitions, list):
        raise InputError("lifecycle transitions must be an array")
    state_set = set(states)
    for item in transitions:
        if not isinstance(item, dict) or item.get("from") not in state_set or item.get("to") not in state_set:
            raise InputError("lifecycle transition references an unknown state")
    terminal = set(lifecycle.get("terminal_states", []))
    if terminal != {LifecycleState.QUARANTINED.value, LifecycleState.RELEASED.value}:
        raise InputError("lifecycle terminal state set drifted")
    if any(item.get("from") in terminal for item in transitions if isinstance(item, dict)):
        raise InputError("terminal lifecycle states may not have outgoing transitions")

    quarantine = contract.get("quarantine")
    if not isinstance(quarantine, dict):
        raise InputError("quarantine policy must be an object")
    if quarantine.get("VALID", {}).get("quarantine_required") is not False:
        raise InputError("VALID assurance must not require quarantine")
    for status in ("INVALID", "UNVERIFIABLE"):
        if quarantine.get(status, {}).get("quarantine_required") is not True:
            raise InputError(f"{status} assurance must require quarantine")


def assurance_contract_digest(contract: dict[str, Any] | None = None) -> str:
    value = load_assurance_contract_v1() if contract is None else contract
    validate_assurance_contract(value)
    return digest(value)


def validate_identity_value(name: str, value: str, contract: dict[str, Any] | None = None) -> None:
    active = load_assurance_contract_v1() if contract is None else contract
    validate_assurance_contract(active)
    definitions = active["identity_definitions"]
    definition = definitions.get(name)
    if not isinstance(definition, dict):
        raise InputError(f"unknown assurance identity: {name}")
    encoding = definition["canonical_encoding"]

    valid = False
    if encoding == "repository_slug":
        valid = _REPOSITORY_RE.fullmatch(value) is not None
    elif encoding == "git_oid":
        valid = _GIT_OID_RE.fullmatch(value) is not None
    elif encoding == "sha256":
        valid = _SHA256_RE.fullmatch(value) is not None
    elif encoding == "opaque_id":
        valid = _OPAQUE_ID_RE.fullmatch(value) is not None
    elif encoding == "contract_id":
        valid = value == active["contract_id"]
    elif encoding == "version":
        valid = _VERSION_RE.fullmatch(value) is not None
    if not valid:
        raise InputError(f"malformed {name} identity for encoding {encoding}")


def validate_required_identities(
    identities: dict[str, str],
    *,
    execution_state: ExecutionState = ExecutionState.NOT_STARTED,
    contract: dict[str, Any] | None = None,
) -> None:
    active = load_assurance_contract_v1() if contract is None else contract
    validate_assurance_contract(active)
    definitions = active["identity_definitions"]
    for name, definition in definitions.items():
        requirement = definition["requirement"]
        required = requirement == "REQUIRED" or (
            name == "execution_attempt" and execution_state is not ExecutionState.NOT_STARTED
        )
        if required and name not in identities:
            raise InputError(f"missing required assurance identity: {name}")
    for name, value in identities.items():
        if not isinstance(value, str):
            raise InputError(f"assurance identity must be text: {name}")
        validate_identity_value(name, value, active)


def lifecycle_transition_allowed(
    current: LifecycleState,
    target: LifecycleState,
    contract: dict[str, Any] | None = None,
) -> bool:
    if current is target:
        return True
    active = load_assurance_contract_v1() if contract is None else contract
    validate_assurance_contract(active)
    transitions = active["lifecycle"]["transitions"]
    return any(item["from"] == current.value and item["to"] == target.value for item in transitions)


def _same_major_minor(expected: Any, observed: Any) -> bool:
    def pair(value: Any) -> tuple[int, int] | None:
        if not isinstance(value, str):
            return None
        match = re.search(r"(\d+)\.(\d+)", value)
        if match is None:
            return None
        return int(match.group(1)), int(match.group(2))

    expected_pair = pair(expected)
    return expected_pair is not None and expected_pair == pair(observed)


def compare_environment(
    expected: dict[str, Any],
    observed: dict[str, Any],
    contract: dict[str, Any] | None = None,
) -> EnvironmentEquivalenceResult:
    active = load_assurance_contract_v1() if contract is None else contract
    validate_assurance_contract(active)
    fields = active["environment_equivalence"]["fields"]

    incompatible: list[str] = []
    allowed: list[str] = []
    informational: list[str] = []

    for name, policy in fields.items():
        expected_present = name in expected
        observed_present = name in observed
        expected_value = expected.get(name)
        observed_value = observed.get(name)
        if not expected_present and not observed_present:
            continue

        classification = EnvironmentFieldPolicy(policy["classification"])
        if classification is EnvironmentFieldPolicy.INFORMATIONAL:
            if expected_value != observed_value:
                informational.append(name)
            continue

        if not expected_present or not observed_present:
            incompatible.append(name)
            continue

        equivalence = policy["equivalence"]
        equivalent = expected_value == observed_value
        if equivalence == "same_major_minor":
            equivalent = _same_major_minor(expected_value, observed_value)

        if equivalent:
            if classification is EnvironmentFieldPolicy.ALLOWED_EQUIVALENT and expected_value != observed_value:
                allowed.append(name)
            continue
        incompatible.append(name)

    return EnvironmentEquivalenceResult(
        compatible=not incompatible,
        incompatible_fields=tuple(sorted(incompatible)),
        allowed_differences=tuple(sorted(allowed)),
        informational_differences=tuple(sorted(informational)),
    )


def quarantine_required(status: AssuranceStatus, contract: dict[str, Any] | None = None) -> bool:
    active = load_assurance_contract_v1() if contract is None else contract
    validate_assurance_contract(active)
    return bool(active["quarantine"][status.value]["quarantine_required"])
