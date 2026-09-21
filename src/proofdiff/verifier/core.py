from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from proofdiff.domain.assurance import (
    AssuranceStatus,
    EnvironmentEquivalenceResult,
    EvidenceCompleteness,
    ExecutionState,
    LifecycleState,
    VerifierFinding,
    VerifierResult,
)
from proofdiff.domain.errors import InputError
from proofdiff.domain.models import DecisionStatus
from proofdiff.engine.assurance import CONTRACT_ID, quarantine_required
from proofdiff.engine.canonical import digest
from proofdiff.engine.io import load_jsonl, load_object

VERIFIER_IDENTITY = "proofdiff-independent-verifier-v1"

PRODUCT_EVIDENCE_FILES_V1 = frozenset(
    {
        "baseline-manifest.json",
        "candidate-manifest.json",
        "changeset.json",
        "selection.json",
        "selected-contracts.jsonl",
        "baseline-results.jsonl",
        "candidate-results.jsonl",
        "comparisons.jsonl",
        "trace-digests.json",
        "policy.json",
        "decision.json",
        "claims.json",
        "provenance.json",
        "report.md",
    }
)
BUNDLE_FILES_V1 = PRODUCT_EVIDENCE_FILES_V1 | {"checksums.txt"}
CLAIM_EVIDENCE_FILES = (
    "changeset.json",
    "selection.json",
    "selected-contracts.jsonl",
    "baseline-results.jsonl",
    "candidate-results.jsonl",
    "comparisons.jsonl",
    "trace-digests.json",
    "policy.json",
    "decision.json",
)
POLICY_KEYS = frozenset(
    {
        "block_on_missing_critical",
        "block_on_new_critical_regression",
        "block_on_any_critical_failure",
        "review_on_uncovered_high_change",
        "review_on_high_risk_capability_change",
        "review_on_fallback",
        "review_on_empty_selection",
    }
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_RISK_VALUES = {"low", "medium", "high", "critical"}
_RESULT_VALUES = {"pass", "fail", "missing"}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_MAX_CHECKSUM_BYTES = 10 * 1024 * 1024


def _finding(code: str, message: str, *evidence_ids: str) -> VerifierFinding:
    return VerifierFinding(code=code, message=message, evidence_ids=tuple(evidence_ids))


def _append_binding(bindings: list[str], value: str) -> None:
    if value not in bindings:
        bindings.append(value)


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _bundle_identity(file_digests: dict[str, str], unsafe_entries: list[str]) -> str:
    return digest(
        {
            "files": {name: f"sha256:{value}" for name, value in sorted(file_digests.items())},
            "unsafe_entries": sorted(unsafe_entries),
        }
    )


def _parse_checksums(
    path: Path,
    *,
    actual_digests: dict[str, str],
    actual_regular_files: set[str],
    violations: list[VerifierFinding],
    unverifiable: list[VerifierFinding],
    bindings: list[str],
) -> None:
    try:
        size = path.stat().st_size
        if size > _MAX_CHECKSUM_BYTES:
            violations.append(
                _finding(
                    "CHECKSUM_MANIFEST_TOO_LARGE",
                    f"checksums.txt exceeds {_MAX_CHECKSUM_BYTES} bytes",
                    "checksums.txt",
                )
            )
            return
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        unverifiable.append(
            _finding(
                "CHECKSUM_MANIFEST_UNREADABLE",
                f"checksums.txt could not be read: {exc}",
                "checksums.txt",
            )
        )
        return

    declared: dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            violations.append(
                _finding(
                    "CHECKSUM_MANIFEST_MALFORMED",
                    f"invalid checksum line {line_number}",
                    "checksums.txt",
                )
            )
            continue
        expected, relative = parts
        if _SHA256_HEX_RE.fullmatch(expected) is None:
            violations.append(
                _finding(
                    "CHECKSUM_DIGEST_MALFORMED",
                    f"invalid SHA-256 digest on checksum line {line_number}",
                    "checksums.txt",
                )
            )
            continue
        if (
            not relative
            or relative in {".", "..", "checksums.txt"}
            or "/" in relative
            or "\\" in relative
        ):
            violations.append(
                _finding(
                    "CHECKSUM_PATH_UNSAFE",
                    f"unsafe checksum path on line {line_number}",
                    "checksums.txt",
                )
            )
            continue
        if relative in declared:
            violations.append(
                _finding(
                    "CHECKSUM_ENTRY_DUPLICATE",
                    f"duplicate checksum entry: {relative}",
                    "checksums.txt",
                    relative,
                )
            )
            continue
        declared[relative] = expected

    expected_names = set(PRODUCT_EVIDENCE_FILES_V1)
    declared_names = set(declared)

    for name in sorted(expected_names - declared_names):
        if name in actual_regular_files:
            violations.append(
                _finding(
                    "CHECKSUM_ENTRY_MISSING",
                    f"checksums.txt omits present essential evidence: {name}",
                    "checksums.txt",
                    name,
                )
            )
        else:
            unverifiable.append(
                _finding(
                    "ESSENTIAL_EVIDENCE_MISSING",
                    f"essential evidence is absent: {name}",
                    name,
                )
            )

    for name in sorted(declared_names - expected_names):
        violations.append(
            _finding(
                "CHECKSUM_ENTRY_UNEXPECTED",
                f"checksums.txt declares an unexpected evidence object: {name}",
                "checksums.txt",
                name,
            )
        )

    for name, expected in sorted(declared.items()):
        actual = actual_digests.get(name)
        if actual is None:
            violations.append(
                _finding(
                    "SEALED_EVIDENCE_MISSING",
                    f"checksums.txt binds evidence that is now missing or unsafe: {name}",
                    "checksums.txt",
                    name,
                )
            )
            continue
        if actual != expected:
            violations.append(
                _finding(
                    "CHECKSUM_MISMATCH",
                    f"evidence bytes do not match checksums.txt: {name}",
                    "checksums.txt",
                    name,
                )
            )

    if not violations and declared_names == expected_names:
        _append_binding(bindings, "checksums:actual-bytes")


def _record_mismatch(
    violations: list[VerifierFinding],
    *,
    code: str,
    message: str,
    evidence_ids: tuple[str, ...],
) -> None:
    violations.append(_finding(code, message, *evidence_ids))


def _unique_ids(
    records: list[dict[str, Any]],
    field: str,
    *,
    label: str,
    violations: list[VerifierFinding],
) -> tuple[str, ...] | None:
    values: list[str] = []
    for index, record in enumerate(records):
        value = record.get(field)
        if not isinstance(value, str) or not value:
            violations.append(
                _finding(
                    "EVIDENCE_IDENTIFIER_MALFORMED",
                    f"{label}[{index}] has an invalid {field}",
                    label,
                )
            )
            return None
        values.append(value)
    if len(values) != len(set(values)):
        violations.append(
            _finding(
                "EVIDENCE_IDENTIFIER_DUPLICATE",
                f"{label} contains duplicate identifiers",
                label,
            )
        )
        return None
    return tuple(values)


def _comparison_classification(before: str, after: str) -> str:
    if before == "pass" and after == "fail":
        return "new_regression"
    if before == "pass" and after == "missing":
        return "candidate_missing"
    if before == "fail" and after == "pass":
        return "fixed"
    if before == "fail" and after == "fail":
        return "persistent_failure"
    if before == "missing" and after == "pass":
        return "newly_covered_pass"
    if before == "missing" and after == "fail":
        return "newly_covered_failure"
    if before == after:
        return "unchanged"
    return "changed"


def _validate_result_records(
    records: list[dict[str, Any]],
    *,
    label: str,
    violations: list[VerifierFinding],
) -> bool:
    valid = True
    for index, record in enumerate(records):
        risk = record.get("risk")
        status = record.get("status")
        if risk not in _RISK_VALUES:
            violations.append(
                _finding(
                    "RESULT_RISK_MALFORMED",
                    f"{label}[{index}] has invalid risk",
                    label,
                )
            )
            valid = False
        if status not in _RESULT_VALUES:
            violations.append(
                _finding(
                    "RESULT_STATUS_MALFORMED",
                    f"{label}[{index}] has invalid status",
                    label,
                )
            )
            valid = False
    return valid


def _validate_comparisons(
    baseline_results: list[dict[str, Any]],
    candidate_results: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
    *,
    violations: list[VerifierFinding],
    bindings: list[str],
) -> None:
    baseline_by_id = {str(item["contract_id"]): item for item in baseline_results}
    candidate_by_id = {str(item["contract_id"]): item for item in candidate_results}
    comparison_by_id = {str(item["contract_id"]): item for item in comparisons}

    if set(comparison_by_id) != set(baseline_by_id) | set(candidate_by_id):
        _record_mismatch(
            violations,
            code="COMPARISON_ID_SET_MISMATCH",
            message="comparison identifiers do not match result identifiers",
            evidence_ids=("comparisons.jsonl", "baseline-results.jsonl", "candidate-results.jsonl"),
        )
        return

    valid = True
    for contract_id in sorted(comparison_by_id):
        before = baseline_by_id.get(contract_id)
        after = candidate_by_id.get(contract_id)
        comparison = comparison_by_id[contract_id]
        before_status = str(before["status"]) if before is not None else "missing"
        after_status = str(after["status"]) if after is not None else "missing"
        expected_classification = _comparison_classification(before_status, after_status)
        expected_risk = str(after["risk"] if after is not None else before["risk"])  # type: ignore[index]
        if comparison.get("baseline") != before_status:
            valid = False
        if comparison.get("candidate") != after_status:
            valid = False
        if comparison.get("classification") != expected_classification:
            valid = False
        if comparison.get("risk") != expected_risk:
            valid = False
        if not valid:
            _record_mismatch(
                violations,
                code="COMPARISON_SEMANTICS_MISMATCH",
                message=f"comparison does not reconstruct independently for contract {contract_id}",
                evidence_ids=("comparisons.jsonl", "baseline-results.jsonl", "candidate-results.jsonl"),
            )
            return

    _append_binding(bindings, "comparisons:independent-reconstruction")


def _validate_trace_digest_partition(
    trace_digests: dict[str, Any],
    selected_ids: tuple[str, ...],
    *,
    violations: list[VerifierFinding],
    bindings: list[str],
) -> None:
    selected = set(selected_ids)
    valid = True
    for side in ("baseline", "candidate"):
        mapping = trace_digests.get(side)
        missing = trace_digests.get(f"missing_{side}")
        if not isinstance(mapping, dict) or not isinstance(missing, list):
            valid = False
            continue
        if any(not isinstance(item, str) for item in missing):
            valid = False
            continue
        mapping_ids = set(mapping)
        missing_ids = set(missing)
        if mapping_ids & missing_ids or mapping_ids | missing_ids != selected:
            valid = False
        for value in mapping.values():
            if not isinstance(value, str) or _SHA256_ID_RE.fullmatch(value) is None:
                valid = False
    if trace_digests.get("algorithm") != "sha256-canonical-json":
        valid = False

    if valid:
        _append_binding(bindings, "trace-digests:selected-id-partition")
    else:
        _record_mismatch(
            violations,
            code="TRACE_DIGEST_PARTITION_MISMATCH",
            message="trace digest evidence does not partition the selected contract set",
            evidence_ids=("trace-digests.json", "selection.json"),
        )


def _validate_policy(policy: dict[str, Any], violations: list[VerifierFinding]) -> bool:
    if set(policy) != POLICY_KEYS or any(type(value) is not bool for value in policy.values()):
        violations.append(
            _finding(
                "POLICY_MALFORMED",
                "policy.json is not the complete boolean v0.1 decision policy",
                "policy.json",
            )
        )
        return False
    return True


def _expected_decision_status(
    changeset: dict[str, Any],
    selection: dict[str, Any],
    candidate_results: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
    policy: dict[str, Any],
    *,
    violations: list[VerifierFinding],
) -> str | None:
    selected_ids = selection.get("selected_ids")
    uncovered = selection.get("uncovered_changes")
    changes = changeset.get("changes")
    fallback = selection.get("fallback_applied")
    if (
        not isinstance(selected_ids, list)
        or any(not isinstance(item, str) for item in selected_ids)
        or not isinstance(uncovered, list)
        or any(isinstance(item, bool) or not isinstance(item, int) or item < 0 for item in uncovered)
        or not isinstance(changes, list)
        or any(not isinstance(item, dict) for item in changes)
        or not isinstance(fallback, bool)
    ):
        violations.append(
            _finding(
                "DECISION_INPUT_STRUCTURE_MALFORMED",
                "changeset or selection cannot be independently evaluated",
                "changeset.json",
                "selection.json",
            )
        )
        return None

    if any(index >= len(changes) for index in uncovered):
        violations.append(
            _finding(
                "UNCOVERED_CHANGE_INDEX_INVALID",
                "selection references an uncovered change outside the changeset",
                "selection.json",
                "changeset.json",
            )
        )
        return None

    block = False
    review = False

    if not selected_ids and policy["review_on_empty_selection"]:
        review = True

    for item in candidate_results:
        risk = item.get("risk")
        status = item.get("status")
        if risk == "critical":
            if status == "missing" and policy["block_on_missing_critical"]:
                block = True
            elif status == "missing":
                review = True
            if status == "fail" and policy["block_on_any_critical_failure"]:
                block = True
            elif status == "fail":
                review = True
        elif status != "pass":
            review = True

    if policy["block_on_new_critical_regression"]:
        for item in comparisons:
            if item.get("risk") == "critical" and item.get("classification") in {
                "new_regression",
                "candidate_missing",
                "newly_covered_failure",
            }:
                block = True

    if policy["review_on_uncovered_high_change"]:
        for index in uncovered:
            severity = changes[index].get("severity")
            if severity in {"high", "critical"}:
                review = True
                break

    if policy["review_on_high_risk_capability_change"]:
        for change in changes:
            severity = change.get("severity")
            if severity in {"high", "critical"} and (change.get("tool") or change.get("capability")):
                review = True
                break

    if fallback and policy["review_on_fallback"]:
        review = True

    if block:
        return "BLOCK"
    if review:
        return "REVIEW"
    return "PASS"


def _expected_decision_summary(
    changeset: dict[str, Any],
    selection: dict[str, Any],
    candidate_results: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
    *,
    violations: list[VerifierFinding],
) -> dict[str, Any] | None:
    changes = changeset.get("changes")
    selected_ids = selection.get("selected_ids")
    total_contracts = selection.get("total_contracts")
    if (
        not isinstance(changes, list)
        or any(not isinstance(item, dict) for item in changes)
        or not isinstance(selected_ids, list)
        or any(not isinstance(item, str) for item in selected_ids)
        or isinstance(total_contracts, bool)
        or not isinstance(total_contracts, int)
        or total_contracts < len(selected_ids)
    ):
        violations.append(
            _finding(
                "DECISION_SUMMARY_INPUT_MALFORMED",
                "decision summary inputs are malformed",
                "changeset.json",
                "selection.json",
            )
        )
        return None

    severities: list[str] = []
    for change in changes:
        severity = change.get("severity")
        if severity not in _SEVERITY_RANK:
            violations.append(
                _finding(
                    "CHANGE_SEVERITY_MALFORMED",
                    "changeset contains an invalid severity",
                    "changeset.json",
                )
            )
            return None
        severities.append(str(severity))
    highest = max(severities, key=lambda item: _SEVERITY_RANK[item]) if severities else "info"
    reduction = 0.0 if total_contracts == 0 else 1.0 - (len(selected_ids) / total_contracts)

    return {
        "changes": len(changes),
        "highest_change_severity": highest,
        "selected_contracts": len(selected_ids),
        "total_contracts": total_contracts,
        "selection_reduction_ratio": reduction,
        "candidate_passed": sum(item.get("status") == "pass" for item in candidate_results),
        "candidate_failed": sum(item.get("status") == "fail" for item in candidate_results),
        "candidate_missing": sum(item.get("status") == "missing" for item in candidate_results),
        "critical_selected": sum(item.get("risk") == "critical" for item in candidate_results),
        "new_regressions": sum(item.get("classification") == "new_regression" for item in comparisons),
        "fixed": sum(item.get("classification") == "fixed" for item in comparisons),
    }


def _load_semantic_evidence(
    root: Path,
    *,
    violations: list[VerifierFinding],
) -> dict[str, Any] | None:
    try:
        return {
            "baseline_manifest": load_object(root / "baseline-manifest.json"),
            "candidate_manifest": load_object(root / "candidate-manifest.json"),
            "changeset": load_object(root / "changeset.json"),
            "selection": load_object(root / "selection.json"),
            "selected_contracts": load_jsonl(root / "selected-contracts.jsonl"),
            "baseline_results": load_jsonl(root / "baseline-results.jsonl"),
            "candidate_results": load_jsonl(root / "candidate-results.jsonl"),
            "comparisons": load_jsonl(root / "comparisons.jsonl"),
            "trace_digests": load_object(root / "trace-digests.json"),
            "policy": load_object(root / "policy.json"),
            "decision": load_object(root / "decision.json"),
            "claims": load_object(root / "claims.json"),
            "provenance": load_object(root / "provenance.json"),
        }
    except (InputError, OSError) as exc:
        violations.append(
            _finding(
                "EVIDENCE_DOCUMENT_MALFORMED",
                f"evidence documents cannot be parsed safely: {exc}",
            )
        )
        return None


def _verify_semantics(
    evidence: dict[str, Any],
    *,
    violations: list[VerifierFinding],
    bindings: list[str],
) -> DecisionStatus | None:
    baseline_manifest = evidence["baseline_manifest"]
    candidate_manifest = evidence["candidate_manifest"]
    changeset = evidence["changeset"]
    selection = evidence["selection"]
    selected_contracts = evidence["selected_contracts"]
    baseline_results = evidence["baseline_results"]
    candidate_results = evidence["candidate_results"]
    comparisons = evidence["comparisons"]
    trace_digests = evidence["trace_digests"]
    policy = evidence["policy"]
    decision = evidence["decision"]
    claims = evidence["claims"]
    provenance = evidence["provenance"]

    baseline_digest = digest(baseline_manifest)
    candidate_digest = digest(candidate_manifest)

    if changeset.get("baseline_digest") != baseline_digest or provenance.get("baseline_digest") != baseline_digest:
        _record_mismatch(
            violations,
            code="BASELINE_DIGEST_MISMATCH",
            message="baseline manifest bytes do not bind to changeset/provenance",
            evidence_ids=("baseline-manifest.json", "changeset.json", "provenance.json"),
        )
    else:
        _append_binding(bindings, "baseline-manifest:content-digest")

    if changeset.get("candidate_digest") != candidate_digest or provenance.get("candidate_digest") != candidate_digest:
        _record_mismatch(
            violations,
            code="CANDIDATE_DIGEST_MISMATCH",
            message="candidate manifest bytes do not bind to changeset/provenance",
            evidence_ids=("candidate-manifest.json", "changeset.json", "provenance.json"),
        )
    else:
        _append_binding(bindings, "candidate-manifest:content-digest")

    if provenance.get("policy_digest") != digest(policy):
        _record_mismatch(
            violations,
            code="POLICY_DIGEST_MISMATCH",
            message="policy bytes do not match provenance",
            evidence_ids=("policy.json", "provenance.json"),
        )
    else:
        _append_binding(bindings, "policy:provenance-digest")

    if provenance.get("selected_contracts_digest") != digest(selected_contracts):
        _record_mismatch(
            violations,
            code="SELECTED_CONTRACTS_DIGEST_MISMATCH",
            message="selected contract definitions do not match provenance",
            evidence_ids=("selected-contracts.jsonl", "provenance.json"),
        )
    else:
        _append_binding(bindings, "selected-contracts:provenance-digest")

    selected_ids_raw = selection.get("selected_ids")
    if (
        not isinstance(selected_ids_raw, list)
        or any(not isinstance(item, str) or not item for item in selected_ids_raw)
        or len(selected_ids_raw) != len(set(selected_ids_raw))
    ):
        violations.append(
            _finding(
                "SELECTION_IDENTIFIERS_MALFORMED",
                "selection selected_ids are malformed or duplicated",
                "selection.json",
            )
        )
        return None
    selected_ids = tuple(selected_ids_raw)

    contract_ids = _unique_ids(
        selected_contracts,
        "id",
        label="selected-contracts.jsonl",
        violations=violations,
    )
    baseline_ids = _unique_ids(
        baseline_results,
        "contract_id",
        label="baseline-results.jsonl",
        violations=violations,
    )
    candidate_ids = _unique_ids(
        candidate_results,
        "contract_id",
        label="candidate-results.jsonl",
        violations=violations,
    )
    comparison_ids = _unique_ids(
        comparisons,
        "contract_id",
        label="comparisons.jsonl",
        violations=violations,
    )
    if None in {contract_ids, baseline_ids, candidate_ids, comparison_ids}:
        return None

    selected_set = set(selected_ids)
    if (
        set(contract_ids or ()) != selected_set
        or set(baseline_ids or ()) != selected_set
        or set(candidate_ids or ()) != selected_set
        or set(comparison_ids or ()) != selected_set
    ):
        _record_mismatch(
            violations,
            code="SELECTED_EVIDENCE_ID_SET_MISMATCH",
            message="selected contracts/results/comparisons do not share the selected identifier set",
            evidence_ids=(
                "selection.json",
                "selected-contracts.jsonl",
                "baseline-results.jsonl",
                "candidate-results.jsonl",
                "comparisons.jsonl",
            ),
        )
    else:
        _append_binding(bindings, "selection:selected-evidence-closed-set")

    if not _validate_result_records(
        baseline_results,
        label="baseline-results.jsonl",
        violations=violations,
    ):
        return None
    if not _validate_result_records(
        candidate_results,
        label="candidate-results.jsonl",
        violations=violations,
    ):
        return None

    _validate_comparisons(
        baseline_results,
        candidate_results,
        comparisons,
        violations=violations,
        bindings=bindings,
    )
    _validate_trace_digest_partition(
        trace_digests,
        selected_ids,
        violations=violations,
        bindings=bindings,
    )

    if not _validate_policy(policy, violations):
        return None

    expected_status = _expected_decision_status(
        changeset,
        selection,
        candidate_results,
        comparisons,
        policy,
        violations=violations,
    )
    expected_summary = _expected_decision_summary(
        changeset,
        selection,
        candidate_results,
        comparisons,
        violations=violations,
    )

    actual_status = decision.get("status")
    if expected_status is not None and actual_status != expected_status:
        _record_mismatch(
            violations,
            code="DECISION_STATUS_MISMATCH",
            message="decision status does not match independent policy reconstruction",
            evidence_ids=(
                "decision.json",
                "changeset.json",
                "selection.json",
                "candidate-results.jsonl",
                "comparisons.jsonl",
                "policy.json",
            ),
        )
    elif expected_status is not None:
        _append_binding(bindings, "decision:independent-status-reconstruction")

    if expected_summary is not None and decision.get("summary") != expected_summary:
        _record_mismatch(
            violations,
            code="DECISION_SUMMARY_MISMATCH",
            message="decision summary does not match independent reconstruction",
            evidence_ids=("decision.json", "changeset.json", "selection.json", "candidate-results.jsonl"),
        )
    elif expected_summary is not None:
        _append_binding(bindings, "decision:independent-summary-reconstruction")

    try:
        outcome = DecisionStatus(str(actual_status))
    except ValueError:
        violations.append(
            _finding(
                "DECISION_STATUS_MALFORMED",
                "decision.json contains an unsupported outcome",
                "decision.json",
            )
        )
        outcome = None

    claims_scope = claims.get("scope")
    if not isinstance(claims_scope, dict):
        violations.append(
            _finding(
                "CLAIMS_SCOPE_MALFORMED",
                "claims.json scope must be an object",
                "claims.json",
            )
        )
    else:
        critical = [item for item in candidate_results if item.get("risk") == "critical"]
        expected_claim_scope = {
            "baseline_digest": baseline_digest,
            "candidate_digest": candidate_digest,
            "selected_contracts": len(selected_ids),
            "total_contracts": selection.get("total_contracts"),
            "fixture_replay": True,
            "critical_contracts_selected": len(critical),
            "critical_contracts_passed": bool(critical) and all(item.get("status") == "pass" for item in critical),
        }
        if (
            claims.get("decision") != actual_status
            or claims_scope != expected_claim_scope
            or claims.get("evidence") != list(CLAIM_EVIDENCE_FILES)
        ):
            _record_mismatch(
                violations,
                code="CLAIMS_BINDING_MISMATCH",
                message="claims.json does not bind to the reconstructed evidence scope",
                evidence_ids=("claims.json", "decision.json", "selection.json"),
            )
        else:
            _append_binding(bindings, "claims:decision-scope")

    return outcome


def verify_assurance_bundle(
    destination: str | Path,
    *,
    expected_bundle_identity: str | None = None,
) -> VerifierResult:
    if expected_bundle_identity is not None and _SHA256_ID_RE.fullmatch(expected_bundle_identity) is None:
        raise InputError("expected_bundle_identity must be a sha256 identity")

    root = Path(destination)
    violations: list[VerifierFinding] = []
    unverifiable: list[VerifierFinding] = []
    bindings: list[str] = []
    file_digests: dict[str, str] = {}
    unsafe_entries: list[str] = []
    actual_regular_files: set[str] = set()

    root_available = root.is_dir() and not root.is_symlink()
    if not root_available:
        unverifiable.append(
            _finding(
                "EVIDENCE_BUNDLE_UNAVAILABLE",
                "evidence bundle is missing, not a directory, or is a symbolic link",
            )
        )
    else:
        try:
            entries = list(root.iterdir())
        except OSError as exc:
            entries = []
            unverifiable.append(
                _finding(
                    "EVIDENCE_BUNDLE_UNREADABLE",
                    f"evidence bundle directory cannot be read: {exc}",
                )
            )

        for path in entries:
            if path.is_symlink() or not path.is_file():
                unsafe_entries.append(path.name)
                violations.append(
                    _finding(
                        "UNSAFE_EVIDENCE_OBJECT",
                        f"evidence bundle contains a non-regular or symbolic-link object: {path.name}",
                        path.name,
                    )
                )
                continue
            try:
                file_digests[path.name] = _sha256_file(path)
                actual_regular_files.add(path.name)
            except OSError as exc:
                unverifiable.append(
                    _finding(
                        "EVIDENCE_OBJECT_UNREADABLE",
                        f"evidence object cannot be read: {path.name}: {exc}",
                        path.name,
                    )
                )

    bundle_identity = _bundle_identity(file_digests, unsafe_entries)

    if expected_bundle_identity is not None:
        if expected_bundle_identity != bundle_identity:
            violations.append(
                _finding(
                    "BUNDLE_IDENTITY_MISMATCH",
                    "observed bundle identity does not match the expected identity",
                )
            )
        else:
            _append_binding(bindings, "bundle:expected-identity")

    missing = sorted(BUNDLE_FILES_V1 - actual_regular_files)
    unexpected = sorted(actual_regular_files - BUNDLE_FILES_V1)
    for name in unexpected:
        violations.append(
            _finding(
                "UNEXPECTED_EVIDENCE_OBJECT",
                f"evidence bundle contains an unexpected regular file: {name}",
                name,
            )
        )

    if "checksums.txt" not in actual_regular_files:
        unverifiable.append(
            _finding(
                "CHECKSUM_MANIFEST_MISSING",
                "checksums.txt is required for the product evidence v1 closed set",
                "checksums.txt",
            )
        )
    else:
        _parse_checksums(
            root / "checksums.txt",
            actual_digests=file_digests,
            actual_regular_files=actual_regular_files,
            violations=violations,
            unverifiable=unverifiable,
            bindings=bindings,
        )

    semantic_required = set(PRODUCT_EVIDENCE_FILES_V1) - {"report.md"}
    outcome: DecisionStatus | None = None
    if root_available and semantic_required <= actual_regular_files:
        evidence = _load_semantic_evidence(root, violations=violations)
        if evidence is not None:
            outcome = _verify_semantics(
                evidence,
                violations=violations,
                bindings=bindings,
            )

    if violations:
        assurance_status = AssuranceStatus.INVALID
    elif unverifiable or missing:
        assurance_status = AssuranceStatus.UNVERIFIABLE
    else:
        assurance_status = AssuranceStatus.VALID
        _append_binding(bindings, "bundle:closed-set")

    if root_available:
        execution_state = ExecutionState.COMPLETED
        lifecycle_state = LifecycleState.VERIFIED if assurance_status is AssuranceStatus.VALID else LifecycleState.SEALED
    else:
        execution_state = ExecutionState.NOT_STARTED
        lifecycle_state = LifecycleState.PREPARED

    required_quarantine = quarantine_required(assurance_status)
    reason_codes = tuple(
        dict.fromkeys(
            item.code
            for item in (violations if violations else unverifiable)
        )
    )

    return VerifierResult(
        assurance_status=assurance_status,
        execution_state=execution_state,
        lifecycle_state=lifecycle_state,
        outcome=outcome,
        input_bundle_identity=bundle_identity,
        verifier_identity=VERIFIER_IDENTITY,
        subject_identities={
            "verifier": VERIFIER_IDENTITY,
            "evidence_bundle": bundle_identity,
            "protocol_contract": CONTRACT_ID,
        },
        evidence_completeness=EvidenceCompleteness(
            essential_present=tuple(sorted(BUNDLE_FILES_V1 & actual_regular_files)),
            essential_missing=tuple(missing),
            optional_missing=(),
            unexpected=tuple(sorted(set(unexpected) | set(unsafe_entries))),
        ),
        verified_bindings=tuple(bindings),
        violations=tuple(violations),
        unverifiable_reasons=tuple(unverifiable),
        environment_equivalence=EnvironmentEquivalenceResult(compatible=True),
        quarantine_required=required_quarantine,
        quarantine_reasons=reason_codes if required_quarantine else (),
    )
