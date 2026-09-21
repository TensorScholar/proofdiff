from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from proofdiff.domain.assurance import AssuranceStatus, LifecycleState
from proofdiff.domain.errors import InputError
from proofdiff.domain.models import (
    Contract,
    ContractCoverage,
    Expectations,
    Risk,
    TraceRecord,
)
from proofdiff.engine.comparison import compare_results
from proofdiff.engine.decision import decide, validate_policy
from proofdiff.engine.diff import compare_manifests
from proofdiff.engine.evidence import EvidenceInputs, write_evidence_bundle
from proofdiff.engine.replay import evaluate_selected
from proofdiff.engine.selector import select_contracts
from proofdiff.verifier import verify_assurance_bundle


def _inputs() -> EvidenceInputs:
    manifest = {"agent": {"name": "a"}, "runtime": {"model": "m1"}, "tools": []}
    contract = Contract(
        "contract.one",
        "Contract one",
        Risk.CRITICAL,
        ("smoke",),
        True,
        ContractCoverage(manifest_paths=("runtime",)),
        Expectations(output_min_length=1),
        "contract.json",
    )
    trace = TraceRecord("contract.one", (), "ok", {})
    contracts = [contract]
    changeset = compare_manifests(manifest, manifest)
    selection = select_contracts(changeset, contracts)
    baseline_results = evaluate_selected(contracts, selection.selected_ids, {"contract.one": trace})
    candidate_results = evaluate_selected(contracts, selection.selected_ids, {"contract.one": trace})
    comparisons = compare_results(baseline_results, candidate_results)
    policy = validate_policy(None)
    decision = decide(changeset, selection, candidate_results, comparisons, policy)
    return EvidenceInputs(
        baseline_manifest=manifest,
        candidate_manifest=manifest,
        changeset=changeset,
        selection=selection,
        baseline_results=baseline_results,
        candidate_results=candidate_results,
        comparisons=comparisons,
        decision=decision,
        contracts=contracts,
        baseline_traces={"contract.one": trace},
        candidate_traces={"contract.one": trace},
        policy=policy,
    )


def _bundle(tmp_path: Path) -> Path:
    return write_evidence_bundle(tmp_path / "evidence", _inputs(), "# Report\n")


def _rewrite_checksums(root: Path) -> None:
    names = sorted(path.name for path in root.iterdir() if path.is_file() and path.name != "checksums.txt")
    lines = []
    for name in names:
        value = hashlib.sha256((root / name).read_bytes()).hexdigest()
        lines.append(f"{value}  {name}")
    (root / "checksums.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _finding_codes(result: object, field: str) -> set[str]:
    values = getattr(result, field)
    return {item.code for item in values}


def test_valid_bundle_is_independently_verified(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.VALID
    assert result.lifecycle_state is LifecycleState.VERIFIED
    assert result.outcome is not None and result.outcome.value == "PASS"
    assert result.input_bundle_identity.startswith("sha256:")
    assert not result.quarantine_required
    assert result.violations == ()
    assert result.unverifiable_reasons == ()
    assert "decision:independent-status-reconstruction" in result.verified_bindings
    assert "comparisons:independent-reconstruction" in result.verified_bindings


def test_expected_bundle_identity_detects_cross_run_substitution(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    identity = verify_assurance_bundle(root).input_bundle_identity

    assert verify_assurance_bundle(root, expected_bundle_identity=identity).assurance_status is AssuranceStatus.VALID

    result = verify_assurance_bundle(
        root,
        expected_bundle_identity="sha256:" + ("0" * 64),
    )
    assert result.assurance_status is AssuranceStatus.INVALID
    assert "BUNDLE_IDENTITY_MISMATCH" in _finding_codes(result, "violations")


def test_checksum_mismatch_is_invalid(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    (root / "report.md").write_text("# Changed\n", encoding="utf-8")

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.INVALID
    assert result.quarantine_required
    assert "CHECKSUM_MISMATCH" in _finding_codes(result, "violations")


def test_forged_decision_is_invalid_even_with_rewritten_checksums(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    path = root / "decision.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["status"] = "BLOCK"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _rewrite_checksums(root)

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.INVALID
    assert "DECISION_STATUS_MISMATCH" in _finding_codes(result, "violations")


def test_missing_essential_evidence_is_unverifiable_when_manifest_agrees(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    (root / "decision.json").unlink()
    _rewrite_checksums(root)

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.UNVERIFIABLE
    assert result.quarantine_required
    assert "decision.json" in result.evidence_completeness.essential_missing
    assert "ESSENTIAL_EVIDENCE_MISSING" in _finding_codes(result, "unverifiable_reasons")


def test_candidate_digest_substitution_is_invalid(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    path = root / "provenance.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["candidate_digest"] = "sha256:" + ("0" * 64)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _rewrite_checksums(root)

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.INVALID
    assert "CANDIDATE_DIGEST_MISMATCH" in _finding_codes(result, "violations")


def test_cross_object_result_substitution_is_invalid(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    path = root / "candidate-results.jsonl"
    record = json.loads(path.read_text(encoding="utf-8"))
    record["contract_id"] = "contract.other"
    path.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="utf-8")
    _rewrite_checksums(root)

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.INVALID
    codes = _finding_codes(result, "violations")
    assert "SELECTED_EVIDENCE_ID_SET_MISMATCH" in codes or "COMPARISON_ID_SET_MISMATCH" in codes


def test_unexpected_regular_file_is_invalid(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    (root / "extra.json").write_text("{}\n", encoding="utf-8")

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.INVALID
    assert result.evidence_completeness.unexpected == ("extra.json",)
    assert "UNEXPECTED_EVIDENCE_OBJECT" in _finding_codes(result, "violations")


def test_malformed_authoritative_document_is_invalid(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    (root / "decision.json").write_text("{\n", encoding="utf-8")
    _rewrite_checksums(root)

    result = verify_assurance_bundle(root)

    assert result.assurance_status is AssuranceStatus.INVALID
    assert "EVIDENCE_DOCUMENT_MALFORMED" in _finding_codes(result, "violations")


def test_missing_bundle_is_unverifiable(tmp_path: Path) -> None:
    result = verify_assurance_bundle(tmp_path / "missing")

    assert result.assurance_status is AssuranceStatus.UNVERIFIABLE
    assert result.lifecycle_state is LifecycleState.PREPARED
    assert "EVIDENCE_BUNDLE_UNAVAILABLE" in _finding_codes(result, "unverifiable_reasons")


def test_malformed_expected_identity_is_input_error(tmp_path: Path) -> None:
    root = _bundle(tmp_path)
    with pytest.raises(InputError, match="expected_bundle_identity"):
        verify_assurance_bundle(root, expected_bundle_identity="not-a-digest")
