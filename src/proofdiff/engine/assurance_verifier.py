from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from proofdiff.domain.assurance import (
    AssuranceStatus,
    EnvironmentEquivalenceResult,
    EvidenceClass,
    EvidenceCompleteness,
    ExecutionState,
    LifecycleState,
    VerifierFinding,
    VerifierResult,
)
from proofdiff.domain.errors import InputError
from proofdiff.domain.models import DecisionStatus
from proofdiff.engine.assurance import (
    CONTRACT_ID,
    compare_environment,
    lifecycle_transition_allowed,
    quarantine_required,
    validate_identity_value,
)
from proofdiff.engine.canonical import digest
from proofdiff.engine.io import load_object

INPUT_SCHEMA_VERSION = "proofdiff.assurance.input.v1"
VERIFIER_IDENTITY = "proofdiff-independent-verifier-v1"
_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "execution_state",
        "lifecycle_state",
        "prior_lifecycle_state",
        "claimed_outcome",
        "subject_identities",
        "expected_environment",
        "observed_environment",
        "evidence",
    }
)
_REQUIRED_TOP_LEVEL_KEYS = frozenset({"schema_version", "execution_state", "lifecycle_state", "evidence"})
_EVIDENCE_KEYS = frozenset({"id", "path", "class", "sha256", "required_for_claim", "bindings"})
_REQUIRED_EVIDENCE_KEYS = _EVIDENCE_KEYS
_EVIDENCE_BOUND_IDENTITIES = frozenset(
    {
        "repository",
        "source_revision",
        "source_tree",
        "candidate",
        "workflow",
        "evaluator",
        "scorer",
        "execution_attempt",
    }
)


def _finding(code: str, message: str, *evidence_ids: str) -> VerifierFinding:
    return VerifierFinding(code=code, message=message, evidence_ids=tuple(evidence_ids))


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


def _enum_or_default(
    enum_type: type[ExecutionState] | type[LifecycleState],
    value: Any,
    default: ExecutionState | LifecycleState,
    code: str,
    violations: list[VerifierFinding],
) -> ExecutionState | LifecycleState:
    try:
        return enum_type(value)
    except (TypeError, ValueError):
        violations.append(_finding(code, f"unsupported state value: {value!r}"))
        return default


def _regular_files(root: Path, violations: list[VerifierFinding]) -> dict[str, Path]:
    if not root.is_dir() or root.is_symlink():
        violations.append(_finding("UNSAFE_EVIDENCE_ROOT", "evidence root must be a regular directory"))
        return {}

    files: dict[str, Path] = {}
    for entry in root.iterdir():
        if entry.is_symlink() or not entry.is_file():
            violations.append(
                _finding("UNSAFE_EVIDENCE_ENTRY", f"evidence root contains a non-regular entry: {entry.name}")
            )
            continue
        files[entry.name] = entry
    return files


def verify_assurance_package(manifest_path: str | Path, evidence_root: str | Path) -> VerifierResult:
    manifest = load_object(manifest_path)
    violations: list[VerifierFinding] = []
    unverifiable: list[VerifierFinding] = []

    unknown_top_level = sorted(set(manifest) - _TOP_LEVEL_KEYS)
    if unknown_top_level:
        violations.append(
            _finding(
                "INPUT_SCHEMA_UNKNOWN_FIELD",
                f"assurance input contains unsupported fields: {', '.join(unknown_top_level)}",
            )
        )
    missing_top_level = sorted(_REQUIRED_TOP_LEVEL_KEYS - set(manifest))
    if missing_top_level:
        violations.append(
            _finding(
                "INPUT_SCHEMA_REQUIRED_FIELD_MISSING",
                f"assurance input is missing required fields: {', '.join(missing_top_level)}",
            )
        )

    if manifest.get("schema_version") != INPUT_SCHEMA_VERSION:
        violations.append(_finding("UNSUPPORTED_INPUT_SCHEMA", "unsupported assurance input schema_version"))

    execution = _enum_or_default(
        ExecutionState,
        manifest.get("execution_state"),
        ExecutionState.NOT_STARTED,
        "INVALID_EXECUTION_STATE",
        violations,
    )
    lifecycle = _enum_or_default(
        LifecycleState,
        manifest.get("lifecycle_state"),
        LifecycleState.PREPARED,
        "INVALID_LIFECYCLE_STATE",
        violations,
    )
    assert isinstance(execution, ExecutionState)
    assert isinstance(lifecycle, LifecycleState)

    prior_raw = manifest.get("prior_lifecycle_state")
    if prior_raw is not None:
        try:
            prior = LifecycleState(prior_raw)
        except (TypeError, ValueError):
            violations.append(_finding("INVALID_PRIOR_LIFECYCLE_STATE", "prior lifecycle state is invalid"))
        else:
            if not lifecycle_transition_allowed(prior, lifecycle):
                violations.append(
                    _finding(
                        "ILLEGAL_LIFECYCLE_TRANSITION",
                        f"lifecycle transition is not allowed: {prior.value} -> {lifecycle.value}",
                    )
                )

    outcome: DecisionStatus | None = None
    outcome_raw = manifest.get("claimed_outcome")
    if outcome_raw is not None:
        try:
            outcome = DecisionStatus(outcome_raw)
        except (TypeError, ValueError):
            violations.append(_finding("INVALID_OUTCOME", "claimed outcome is not PASS, REVIEW, or BLOCK"))
        else:
            unverifiable.append(
                _finding(
                    "OUTCOME_SEMANTICS_NOT_RECONSTRUCTED",
                    "current assurance input does not contain the raw traces needed to independently "
                    "reconstruct outcome semantics",
                )
            )

    raw_identities = manifest.get("subject_identities", {})
    identities: dict[str, str] = {}
    if not isinstance(raw_identities, dict):
        violations.append(_finding("INVALID_SUBJECT_IDENTITIES", "subject_identities must be an object"))
    else:
        for name, value in raw_identities.items():
            if not isinstance(name, str) or not isinstance(value, str):
                violations.append(_finding("INVALID_SUBJECT_IDENTITY", "identity names and values must be strings"))
                continue
            try:
                validate_identity_value(name, value)
            except InputError as exc:
                violations.append(_finding("INVALID_SUBJECT_IDENTITY", str(exc)))
                continue
            identities[name] = value

    if execution is not ExecutionState.NOT_STARTED and "execution_attempt" not in identities:
        unverifiable.append(
            _finding(
                "EXECUTION_ATTEMPT_IDENTITY_MISSING",
                "execution_attempt identity is required once execution has started",
            )
        )

    declared_evidence = manifest.get("evidence")
    if not isinstance(declared_evidence, list):
        violations.append(_finding("INVALID_EVIDENCE_INVENTORY", "evidence must be an array"))
        declared_evidence = []

    root = Path(evidence_root)
    actual_files = _regular_files(root, violations)
    declared_paths: set[str] = set()
    declared_ids: set[str] = set()
    actual_digests: dict[str, dict[str, str]] = {}
    observed_binding_values: dict[str, set[str]] = {}
    valid_matching_binding_evidence: dict[str, set[str]] = {}
    essential_present: list[str] = []
    essential_missing: list[str] = []
    optional_missing: list[str] = []

    for raw in declared_evidence:
        if not isinstance(raw, dict):
            violations.append(_finding("INVALID_EVIDENCE_DESCRIPTOR", "evidence entries must be objects"))
            continue

        unknown_descriptor = sorted(set(raw) - _EVIDENCE_KEYS)
        if unknown_descriptor:
            violations.append(
                _finding(
                    "EVIDENCE_SCHEMA_UNKNOWN_FIELD",
                    f"evidence descriptor contains unsupported fields: {', '.join(unknown_descriptor)}",
                )
            )
        missing_descriptor = sorted(_REQUIRED_EVIDENCE_KEYS - set(raw))
        if missing_descriptor:
            violations.append(
                _finding(
                    "EVIDENCE_SCHEMA_REQUIRED_FIELD_MISSING",
                    f"evidence descriptor is missing required fields: {', '.join(missing_descriptor)}",
                )
            )

        evidence_id = raw.get("id")
        relative = raw.get("path")
        class_raw = raw.get("class")
        declared_sha = raw.get("sha256")
        required_for_claim = raw.get("required_for_claim")
        bindings = raw.get("bindings")

        if not isinstance(evidence_id, str) or not evidence_id or len(evidence_id) > 128:
            violations.append(_finding("INVALID_EVIDENCE_ID", "evidence id must be 1-128 characters of text"))
            continue
        if evidence_id in declared_ids:
            violations.append(_finding("DUPLICATE_EVIDENCE_ID", f"duplicate evidence id: {evidence_id}", evidence_id))
            continue
        declared_ids.add(evidence_id)

        if not isinstance(relative, str) or _SAFE_NAME_RE.fullmatch(relative) is None:
            violations.append(_finding("UNSAFE_EVIDENCE_PATH", f"unsafe evidence path: {relative!r}", evidence_id))
            continue
        if relative in declared_paths:
            violations.append(_finding("DUPLICATE_EVIDENCE_PATH", f"duplicate evidence path: {relative}", evidence_id))
            continue
        declared_paths.add(relative)

        if not isinstance(class_raw, str):
            violations.append(_finding("INVALID_EVIDENCE_CLASS", f"invalid evidence class: {class_raw!r}", evidence_id))
            continue
        try:
            evidence_class = EvidenceClass(class_raw)
        except ValueError:
            violations.append(_finding("INVALID_EVIDENCE_CLASS", f"invalid evidence class: {class_raw!r}", evidence_id))
            continue

        if not isinstance(declared_sha, str) or _SHA256_RE.fullmatch(declared_sha) is None:
            violations.append(_finding("INVALID_DECLARED_DIGEST", "declared sha256 is malformed", evidence_id))
            continue
        if not isinstance(required_for_claim, bool):
            violations.append(_finding("INVALID_REQUIRED_FOR_CLAIM", "required_for_claim must be boolean", evidence_id))
            continue
        if not isinstance(bindings, dict):
            violations.append(_finding("INVALID_EVIDENCE_BINDINGS", "bindings must be an object", evidence_id))
            continue

        path = actual_files.get(relative)
        if path is None:
            if evidence_class is EvidenceClass.ESSENTIAL:
                essential_missing.append(evidence_id)
                unverifiable.append(
                    _finding("ESSENTIAL_EVIDENCE_MISSING", f"essential evidence is missing: {relative}", evidence_id)
                )
            elif evidence_class is EvidenceClass.OPTIONAL:
                optional_missing.append(evidence_id)
            elif required_for_claim:
                unverifiable.append(
                    _finding(
                        "CLAIM_EVIDENCE_MISSING",
                        f"claim-required {evidence_class.value} evidence is missing: {relative}",
                        evidence_id,
                    )
                )
            else:
                optional_missing.append(evidence_id)
            continue

        actual_sha = _sha256_file(path)
        actual_digests[evidence_id] = {"path": relative, "sha256": actual_sha}
        digest_matches = actual_sha == declared_sha
        if evidence_class is EvidenceClass.ESSENTIAL:
            essential_present.append(evidence_id)
        if not digest_matches:
            violations.append(
                _finding(
                    "EVIDENCE_DIGEST_MISMATCH",
                    f"declared digest does not match evidence bytes: {relative}",
                    evidence_id,
                )
            )

        for binding_name, binding_value in bindings.items():
            if not isinstance(binding_name, str) or not isinstance(binding_value, str):
                violations.append(
                    _finding("INVALID_BINDING", "evidence bindings must contain string identity values", evidence_id)
                )
                continue
            try:
                validate_identity_value(binding_name, binding_value)
            except InputError as exc:
                violations.append(_finding("INVALID_BINDING", str(exc), evidence_id))
                continue
            if digest_matches:
                observed_binding_values.setdefault(binding_name, set()).add(binding_value)
            subject_value = identities.get(binding_name)
            if subject_value is not None and subject_value != binding_value:
                violations.append(
                    _finding(
                        "CROSS_OBJECT_IDENTITY_MISMATCH",
                        f"evidence binding for {binding_name} disagrees with subject identity",
                        evidence_id,
                    )
                )
            elif digest_matches and subject_value == binding_value:
                valid_matching_binding_evidence.setdefault(binding_name, set()).add(evidence_id)

    for binding_name, values in sorted(observed_binding_values.items()):
        if len(values) > 1:
            violations.append(
                _finding(
                    "CROSS_OBJECT_IDENTITY_CONFLICT",
                    f"digest-valid evidence contains conflicting bindings for {binding_name}",
                )
            )

    for identity_name in sorted(_EVIDENCE_BOUND_IDENTITIES & set(identities)):
        if not valid_matching_binding_evidence.get(identity_name):
            unverifiable.append(
                _finding(
                    "IDENTITY_BINDING_EVIDENCE_MISSING",
                    f"declared {identity_name} identity is not bound by digest-valid evidence",
                )
            )

    unexpected_paths = sorted(set(actual_files) - declared_paths)
    for relative in unexpected_paths:
        violations.append(_finding("UNEXPECTED_EVIDENCE", f"undeclared evidence file is present: {relative}"))

    completeness = EvidenceCompleteness(
        essential_present=tuple(sorted(essential_present)),
        essential_missing=tuple(sorted(essential_missing)),
        optional_missing=tuple(sorted(optional_missing)),
        unexpected=tuple(unexpected_paths),
    )

    manifest_for_identity = dict(manifest)
    manifest_identities = manifest_for_identity.get("subject_identities")
    if isinstance(manifest_identities, dict):
        identities_for_digest = dict(manifest_identities)
        identities_for_digest.pop("evidence_bundle", None)
        manifest_for_identity["subject_identities"] = identities_for_digest

    bundle_identity = digest(
        {
            "schema_version": INPUT_SCHEMA_VERSION,
            "manifest": manifest_for_identity,
            "actual_evidence": {key: actual_digests[key] for key in sorted(actual_digests)},
        }
    )

    declared_bundle = identities.get("evidence_bundle")
    if declared_bundle is not None and declared_bundle != bundle_identity:
        violations.append(
            _finding(
                "EVIDENCE_BUNDLE_IDENTITY_MISMATCH", "declared evidence_bundle identity is not the recomputed bundle"
            )
        )

    declared_contract = identities.get("protocol_contract")
    if declared_contract is not None and declared_contract != CONTRACT_ID:
        violations.append(
            _finding("PROTOCOL_CONTRACT_MISMATCH", "declared protocol_contract is not Assurance Contract v1")
        )

    declared_verifier = identities.get("verifier")
    if declared_verifier is not None and declared_verifier != VERIFIER_IDENTITY:
        violations.append(
            _finding("VERIFIER_IDENTITY_MISMATCH", "declared verifier identity does not match this verifier")
        )

    expected_environment = manifest.get("expected_environment")
    observed_environment = manifest.get("observed_environment")
    environment_result = EnvironmentEquivalenceResult(compatible=True)
    if expected_environment is not None or observed_environment is not None:
        if not isinstance(expected_environment, dict) or not isinstance(observed_environment, dict):
            unverifiable.append(
                _finding(
                    "ENVIRONMENT_EVIDENCE_INCOMPLETE",
                    "both expected_environment and observed_environment are required for equivalence checking",
                )
            )
        else:
            environment_result = compare_environment(expected_environment, observed_environment)
            if not environment_result.compatible:
                violations.append(
                    _finding(
                        "ENVIRONMENT_INCOMPATIBLE",
                        "observed environment violates the Assurance Contract equivalence policy",
                    )
                )
            environment_identity = identities.get("environment_contract")
            if environment_identity is not None and environment_identity != digest(expected_environment):
                violations.append(
                    _finding(
                        "ENVIRONMENT_CONTRACT_IDENTITY_MISMATCH",
                        "environment_contract identity does not match the expected environment contract",
                    )
                )
    elif "environment_contract" in identities:
        unverifiable.append(
            _finding(
                "ENVIRONMENT_EVIDENCE_MISSING",
                "environment_contract identity is declared but environment evidence is absent",
            )
        )

    if violations:
        assurance = AssuranceStatus.INVALID
    elif unverifiable:
        assurance = AssuranceStatus.UNVERIFIABLE
    else:
        assurance = AssuranceStatus.VALID

    output_identities = dict(sorted(identities.items()))
    output_identities["evidence_bundle"] = bundle_identity
    output_identities["protocol_contract"] = CONTRACT_ID

    verified_bindings = [
        "assurance_contract_v1",
        "closed_set_evidence_inventory",
        "evidence_content_digests",
        "subject_identity_encodings",
    ]
    if "execution_attempt" in identities:
        verified_bindings.append("execution_attempt_bindings")
    if expected_environment is not None and observed_environment is not None:
        verified_bindings.append("environment_equivalence")

    required_quarantine = quarantine_required(assurance)
    reason_codes = [item.code for item in violations] + [item.code for item in unverifiable]

    return VerifierResult(
        assurance_status=assurance,
        execution_state=execution,
        lifecycle_state=lifecycle,
        outcome=outcome,
        input_bundle_identity=bundle_identity,
        verifier_identity=VERIFIER_IDENTITY,
        subject_identities=output_identities,
        evidence_completeness=completeness,
        verified_bindings=tuple(sorted(verified_bindings)),
        violations=tuple(violations),
        unverifiable_reasons=tuple(unverifiable),
        environment_equivalence=environment_result,
        quarantine_required=required_quarantine,
        quarantine_reasons=tuple(sorted(set(reason_codes))) if required_quarantine else (),
    )
