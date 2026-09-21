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


def _finding(code: str, message: str, *evidence_ids: str) -> VerifierFinding:
    return VerifierFinding(code, message, tuple(evidence_ids))


def _bind(bindings: list[str], value: str) -> None:
    if value not in bindings:
        bindings.append(value)


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _inventory(
    root: Path,
    violations: list[VerifierFinding],
    unverifiable: list[VerifierFinding],
) -> tuple[bool, set[str], dict[str, str], list[str], str]:
    if not root.is_dir() or root.is_symlink():
        unverifiable.append(
            _finding(
                "EVIDENCE_BUNDLE_UNAVAILABLE",
                "evidence bundle is missing, not a directory, or is a symbolic link",
            )
        )
        return False, set(), {}, [], digest({"files": {}, "unsafe_entries": []})

    files: set[str] = set()
    digests: dict[str, str] = {}
    unsafe: list[str] = []
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        unverifiable.append(_finding("EVIDENCE_BUNDLE_UNREADABLE", f"cannot read evidence bundle: {exc}"))
        return True, files, digests, unsafe, digest({"files": {}, "unsafe_entries": []})

    for path in entries:
        if path.is_symlink() or not path.is_file():
            unsafe.append(path.name)
            violations.append(
                _finding(
                    "UNSAFE_EVIDENCE_OBJECT",
                    f"non-regular or symbolic-link evidence object: {path.name}",
                    path.name,
                )
            )
            continue
        try:
            digests[path.name] = _sha256(path)
            files.add(path.name)
        except OSError as exc:
            unverifiable.append(
                _finding("EVIDENCE_OBJECT_UNREADABLE", f"cannot read evidence object {path.name}: {exc}", path.name)
            )

    identity = digest(
        {
            "files": {name: f"sha256:{value}" for name, value in sorted(digests.items())},
            "unsafe_entries": sorted(unsafe),
        }
    )
    return True, files, digests, unsafe, identity


def _verify_checksums(
    root: Path,
    files: set[str],
    digests: dict[str, str],
    violations: list[VerifierFinding],
    unverifiable: list[VerifierFinding],
    bindings: list[str],
) -> None:
    if "checksums.txt" not in files:
        unverifiable.append(_finding("CHECKSUM_MANIFEST_MISSING", "checksums.txt is required", "checksums.txt"))
        return

    try:
        text = (root / "checksums.txt").read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        unverifiable.append(
            _finding("CHECKSUM_MANIFEST_UNREADABLE", f"cannot read checksums.txt: {exc}", "checksums.txt")
        )
        return

    declared: dict[str, str] = {}
    invalid_before = len(violations)
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            violations.append(
                _finding("CHECKSUM_MANIFEST_MALFORMED", f"invalid checksum line {line_number}", "checksums.txt")
            )
            continue
        expected, name = parts
        if _SHA256_HEX_RE.fullmatch(expected) is None:
            violations.append(
                _finding("CHECKSUM_DIGEST_MALFORMED", f"invalid checksum digest on line {line_number}", "checksums.txt")
            )
            continue
        if not name or name in {".", "..", "checksums.txt"} or "/" in name or "\\" in name:
            violations.append(
                _finding("CHECKSUM_PATH_UNSAFE", f"unsafe checksum path on line {line_number}", "checksums.txt")
            )
            continue
        if name in declared:
            violations.append(_finding("CHECKSUM_ENTRY_DUPLICATE", f"duplicate checksum entry: {name}", name))
            continue
        declared[name] = expected

    expected_names = set(PRODUCT_EVIDENCE_FILES_V1)
    for name in sorted(expected_names - set(declared)):
        if name in files:
            violations.append(_finding("CHECKSUM_ENTRY_MISSING", f"checksum entry missing for {name}", name))
        else:
            unverifiable.append(_finding("ESSENTIAL_EVIDENCE_MISSING", f"essential evidence is absent: {name}", name))

    for name in sorted(set(declared) - expected_names):
        violations.append(_finding("CHECKSUM_ENTRY_UNEXPECTED", f"unexpected checksum entry: {name}", name))

    for name, expected in sorted(declared.items()):
        actual = digests.get(name)
        if actual is None:
            violations.append(_finding("SEALED_EVIDENCE_MISSING", f"sealed evidence is missing: {name}", name))
        elif actual != expected:
            violations.append(_finding("CHECKSUM_MISMATCH", f"checksum mismatch: {name}", name))

    if len(violations) == invalid_before and set(declared) == expected_names:
        _bind(bindings, "checksums:actual-bytes")


def _load_semantic_bundle(root: Path, violations: list[VerifierFinding]) -> dict[str, Any] | None:
    try:
        return {
            "baseline": load_object(root / "baseline-manifest.json"),
            "candidate": load_object(root / "candidate-manifest.json"),
            "changeset": load_object(root / "changeset.json"),
            "selection": load_object(root / "selection.json"),
            "contracts": load_jsonl(root / "selected-contracts.jsonl"),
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
        violations.append(_finding("EVIDENCE_DOCUMENT_MALFORMED", f"cannot parse evidence safely: {exc}"))
        return None


def _ids(
    records: list[dict[str, Any]],
    field: str,
    label: str,
    violations: list[VerifierFinding],
) -> tuple[str, ...] | None:
    values: list[str] = []
    for record in records:
        value = record.get(field)
        if not isinstance(value, str) or not value:
            violations.append(_finding("EVIDENCE_IDENTIFIER_MALFORMED", f"invalid {field} in {label}", label))
            return None
        values.append(value)
    if len(values) != len(set(values)):
        violations.append(_finding("EVIDENCE_IDENTIFIER_DUPLICATE", f"duplicate identifiers in {label}", label))
        return None
    return tuple(values)


def _classification(before: str, after: str) -> str:
    pairs = {
        ("pass", "fail"): "new_regression",
        ("pass", "missing"): "candidate_missing",
        ("fail", "pass"): "fixed",
        ("fail", "fail"): "persistent_failure",
        ("missing", "pass"): "newly_covered_pass",
        ("missing", "fail"): "newly_covered_failure",
    }
    return pairs.get((before, after), "unchanged" if before == after else "changed")


def _verify_result_graph(
    selected_ids: tuple[str, ...],
    contracts: list[dict[str, Any]],
    baseline: list[dict[str, Any]],
    candidate: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
    violations: list[VerifierFinding],
    bindings: list[str],
) -> bool:
    id_sets = [
        _ids(contracts, "id", "selected-contracts.jsonl", violations),
        _ids(baseline, "contract_id", "baseline-results.jsonl", violations),
        _ids(candidate, "contract_id", "candidate-results.jsonl", violations),
        _ids(comparisons, "contract_id", "comparisons.jsonl", violations),
    ]
    if any(value is None for value in id_sets):
        return False
    if any(set(value or ()) != set(selected_ids) for value in id_sets):
        violations.append(
            _finding(
                "SELECTED_EVIDENCE_ID_SET_MISMATCH",
                "selected contracts, results, and comparisons do not share one closed identifier set",
            )
        )
        return False

    for label, records in (("baseline-results.jsonl", baseline), ("candidate-results.jsonl", candidate)):
        for record in records:
            if record.get("risk") not in _RISK_VALUES or record.get("status") not in _RESULT_VALUES:
                violations.append(_finding("RESULT_RECORD_MALFORMED", f"invalid result record in {label}", label))
                return False

    before = {str(item["contract_id"]): item for item in baseline}
    after = {str(item["contract_id"]): item for item in candidate}
    observed = {str(item["contract_id"]): item for item in comparisons}
    for contract_id in selected_ids:
        left = before[contract_id]
        right = after[contract_id]
        comparison = observed[contract_id]
        if (
            comparison.get("baseline") != left["status"]
            or comparison.get("candidate") != right["status"]
            or comparison.get("classification") != _classification(str(left["status"]), str(right["status"]))
            or comparison.get("risk") != right["risk"]
        ):
            violations.append(
                _finding(
                    "COMPARISON_SEMANTICS_MISMATCH",
                    f"comparison does not reconstruct for {contract_id}",
                    "comparisons.jsonl",
                )
            )
            return False

    _bind(bindings, "selection:selected-evidence-closed-set")
    _bind(bindings, "comparisons:independent-reconstruction")
    return True


def _verify_trace_partition(
    trace_digests: dict[str, Any],
    selected_ids: tuple[str, ...],
    violations: list[VerifierFinding],
    bindings: list[str],
) -> None:
    selected = set(selected_ids)
    valid = trace_digests.get("algorithm") == "sha256-canonical-json"
    for side in ("baseline", "candidate"):
        mapping = trace_digests.get(side)
        missing = trace_digests.get(f"missing_{side}")
        if (
            not isinstance(mapping, dict)
            or not isinstance(missing, list)
            or any(not isinstance(x, str) for x in missing)
        ):
            valid = False
            continue
        if set(mapping) & set(missing) or set(mapping) | set(missing) != selected:
            valid = False
        if any(not isinstance(value, str) or _SHA256_ID_RE.fullmatch(value) is None for value in mapping.values()):
            valid = False
    if valid:
        _bind(bindings, "trace-digests:selected-id-partition")
    else:
        violations.append(
            _finding(
                "TRACE_DIGEST_PARTITION_MISMATCH",
                "trace-digest evidence does not partition the selected set",
                "trace-digests.json",
            )
        )


def _decision_from_evidence(
    changeset: dict[str, Any],
    selection: dict[str, Any],
    candidate: list[dict[str, Any]],
    comparisons: list[dict[str, Any]],
    policy: dict[str, Any],
    violations: list[VerifierFinding],
) -> tuple[str, dict[str, Any]] | None:
    if set(policy) != POLICY_KEYS or any(type(value) is not bool for value in policy.values()):
        violations.append(_finding("POLICY_MALFORMED", "policy is not the complete boolean v0.1 policy", "policy.json"))
        return None

    changes = changeset.get("changes")
    selected = selection.get("selected_ids")
    uncovered = selection.get("uncovered_changes")
    total = selection.get("total_contracts")
    fallback = selection.get("fallback_applied")
    if (
        not isinstance(changes, list)
        or any(not isinstance(item, dict) for item in changes)
        or not isinstance(selected, list)
        or any(not isinstance(item, str) for item in selected)
        or not isinstance(uncovered, list)
        or any(isinstance(item, bool) or not isinstance(item, int) or item < 0 for item in uncovered)
        or isinstance(total, bool)
        or not isinstance(total, int)
        or total < len(selected)
        or not isinstance(fallback, bool)
        or any(index >= len(changes) for index in uncovered)
    ):
        violations.append(
            _finding("DECISION_INPUT_STRUCTURE_MALFORMED", "cannot independently evaluate decision inputs")
        )
        return None

    severities: list[str] = []
    for change in changes:
        severity = change.get("severity")
        if severity not in _SEVERITY_RANK:
            violations.append(_finding("CHANGE_SEVERITY_MALFORMED", "changeset contains an invalid severity"))
            return None
        severities.append(str(severity))

    block = False
    review = not selected and policy["review_on_empty_selection"]
    for item in candidate:
        risk, status = item["risk"], item["status"]
        if risk == "critical":
            if status == "missing":
                block |= policy["block_on_missing_critical"]
                review |= not policy["block_on_missing_critical"]
            elif status == "fail":
                block |= policy["block_on_any_critical_failure"]
                review |= not policy["block_on_any_critical_failure"]
        elif status != "pass":
            review = True

    if policy["block_on_new_critical_regression"]:
        block |= any(
            item.get("risk") == "critical"
            and item.get("classification") in {"new_regression", "candidate_missing", "newly_covered_failure"}
            for item in comparisons
        )
    if policy["review_on_uncovered_high_change"]:
        review |= any(changes[index].get("severity") in {"high", "critical"} for index in uncovered)
    if policy["review_on_high_risk_capability_change"]:
        review |= any(
            item.get("severity") in {"high", "critical"} and (item.get("tool") or item.get("capability"))
            for item in changes
        )
    if fallback and policy["review_on_fallback"]:
        review = True

    status = "BLOCK" if block else "REVIEW" if review else "PASS"
    highest = max(severities, key=lambda value: _SEVERITY_RANK[value]) if severities else "info"
    summary = {
        "changes": len(changes),
        "highest_change_severity": highest,
        "selected_contracts": len(selected),
        "total_contracts": total,
        "selection_reduction_ratio": 0.0 if total == 0 else 1.0 - (len(selected) / total),
        "candidate_passed": sum(item["status"] == "pass" for item in candidate),
        "candidate_failed": sum(item["status"] == "fail" for item in candidate),
        "candidate_missing": sum(item["status"] == "missing" for item in candidate),
        "critical_selected": sum(item["risk"] == "critical" for item in candidate),
        "new_regressions": sum(item.get("classification") == "new_regression" for item in comparisons),
        "fixed": sum(item.get("classification") == "fixed" for item in comparisons),
    }
    return status, summary


def _verify_semantics(
    evidence: dict[str, Any],
    violations: list[VerifierFinding],
    bindings: list[str],
) -> DecisionStatus | None:
    baseline = evidence["baseline"]
    candidate = evidence["candidate"]
    changeset = evidence["changeset"]
    selection = evidence["selection"]
    contracts = evidence["contracts"]
    baseline_results = evidence["baseline_results"]
    candidate_results = evidence["candidate_results"]
    comparisons = evidence["comparisons"]
    trace_digests = evidence["trace_digests"]
    policy = evidence["policy"]
    decision = evidence["decision"]
    claims = evidence["claims"]
    provenance = evidence["provenance"]

    baseline_digest = digest(baseline)
    candidate_digest = digest(candidate)
    bindings_to_check = (
        (
            "BASELINE_DIGEST_MISMATCH",
            baseline_digest,
            changeset.get("baseline_digest"),
            provenance.get("baseline_digest"),
        ),
        (
            "CANDIDATE_DIGEST_MISMATCH",
            candidate_digest,
            changeset.get("candidate_digest"),
            provenance.get("candidate_digest"),
        ),
    )
    for code, expected, first, second in bindings_to_check:
        if first != expected or second != expected:
            violations.append(_finding(code, f"{code.lower().replace('_', ' ')}"))
        else:
            _bind(bindings, code.removesuffix("_MISMATCH").lower().replace("_", ":"))

    if provenance.get("policy_digest") != digest(policy):
        violations.append(_finding("POLICY_DIGEST_MISMATCH", "policy bytes do not match provenance"))
    else:
        _bind(bindings, "policy:provenance-digest")

    if provenance.get("selected_contracts_digest") != digest(contracts):
        violations.append(_finding("SELECTED_CONTRACTS_DIGEST_MISMATCH", "selected contracts do not match provenance"))
    else:
        _bind(bindings, "selected-contracts:provenance-digest")

    selected_raw = selection.get("selected_ids")
    if (
        not isinstance(selected_raw, list)
        or any(not isinstance(item, str) or not item for item in selected_raw)
        or len(selected_raw) != len(set(selected_raw))
    ):
        violations.append(_finding("SELECTION_IDENTIFIERS_MALFORMED", "selection identifiers are malformed"))
        return None
    selected_ids = tuple(selected_raw)

    if not _verify_result_graph(
        selected_ids,
        contracts,
        baseline_results,
        candidate_results,
        comparisons,
        violations,
        bindings,
    ):
        return None
    _verify_trace_partition(trace_digests, selected_ids, violations, bindings)

    reconstructed = _decision_from_evidence(
        changeset,
        selection,
        candidate_results,
        comparisons,
        policy,
        violations,
    )
    if reconstructed is None:
        return None
    expected_status, expected_summary = reconstructed

    if decision.get("status") != expected_status:
        violations.append(
            _finding(
                "DECISION_STATUS_MISMATCH", "decision status does not match independent reconstruction", "decision.json"
            )
        )
    else:
        _bind(bindings, "decision:independent-status-reconstruction")
    if decision.get("summary") != expected_summary:
        violations.append(
            _finding(
                "DECISION_SUMMARY_MISMATCH",
                "decision summary does not match independent reconstruction",
                "decision.json",
            )
        )
    else:
        _bind(bindings, "decision:independent-summary-reconstruction")

    critical = [item for item in candidate_results if item["risk"] == "critical"]
    expected_scope = {
        "baseline_digest": baseline_digest,
        "candidate_digest": candidate_digest,
        "selected_contracts": len(selected_ids),
        "total_contracts": selection.get("total_contracts"),
        "fixture_replay": True,
        "critical_contracts_selected": len(critical),
        "critical_contracts_passed": bool(critical) and all(item["status"] == "pass" for item in critical),
    }
    if (
        claims.get("decision") != decision.get("status")
        or claims.get("scope") != expected_scope
        or claims.get("evidence") != list(CLAIM_EVIDENCE_FILES)
    ):
        violations.append(
            _finding("CLAIMS_BINDING_MISMATCH", "claims do not bind to reconstructed evidence", "claims.json")
        )
    else:
        _bind(bindings, "claims:decision-scope")

    try:
        return DecisionStatus(str(decision.get("status")))
    except ValueError:
        violations.append(
            _finding("DECISION_STATUS_MALFORMED", "decision contains an unsupported outcome", "decision.json")
        )
        return None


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
    available, files, digests, unsafe, bundle_identity = _inventory(root, violations, unverifiable)

    if expected_bundle_identity is not None:
        if expected_bundle_identity != bundle_identity:
            violations.append(_finding("BUNDLE_IDENTITY_MISMATCH", "bundle identity does not match expected identity"))
        else:
            _bind(bindings, "bundle:expected-identity")

    missing = sorted(BUNDLE_FILES_V1 - files)
    unexpected = sorted(files - BUNDLE_FILES_V1)
    violations.extend(
        _finding("UNEXPECTED_EVIDENCE_OBJECT", f"unexpected evidence object: {name}", name) for name in unexpected
    )

    if available:
        _verify_checksums(root, files, digests, violations, unverifiable, bindings)

    semantic_files = PRODUCT_EVIDENCE_FILES_V1 - {"report.md"}
    outcome: DecisionStatus | None = None
    if available and semantic_files <= files:
        evidence = _load_semantic_bundle(root, violations)
        if evidence is not None:
            outcome = _verify_semantics(evidence, violations, bindings)

    status = (
        AssuranceStatus.INVALID
        if violations
        else AssuranceStatus.UNVERIFIABLE
        if unverifiable or missing
        else AssuranceStatus.VALID
    )
    if status is AssuranceStatus.VALID:
        _bind(bindings, "bundle:closed-set")

    execution = ExecutionState.COMPLETED if available else ExecutionState.NOT_STARTED
    lifecycle = (
        LifecycleState.VERIFIED
        if status is AssuranceStatus.VALID
        else LifecycleState.SEALED
        if available
        else LifecycleState.PREPARED
    )
    quarantine = quarantine_required(status)
    reasons = violations if violations else unverifiable

    return VerifierResult(
        assurance_status=status,
        execution_state=execution,
        lifecycle_state=lifecycle,
        outcome=outcome,
        input_bundle_identity=bundle_identity,
        verifier_identity=VERIFIER_IDENTITY,
        subject_identities={
            "verifier": VERIFIER_IDENTITY,
            "evidence_bundle": bundle_identity,
            "protocol_contract": CONTRACT_ID,
        },
        evidence_completeness=EvidenceCompleteness(
            essential_present=tuple(sorted(BUNDLE_FILES_V1 & files)),
            essential_missing=tuple(missing),
            optional_missing=(),
            unexpected=tuple(sorted(set(unexpected) | set(unsafe))),
        ),
        verified_bindings=tuple(bindings),
        violations=tuple(violations),
        unverifiable_reasons=tuple(unverifiable),
        environment_equivalence=EnvironmentEquivalenceResult(compatible=True),
        quarantine_required=quarantine,
        quarantine_reasons=tuple(dict.fromkeys(item.code for item in reasons)) if quarantine else (),
    )
