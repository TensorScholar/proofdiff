from __future__ import annotations

import hashlib
import json
from pathlib import Path

from proofdiff.domain.assurance import AssuranceStatus
from proofdiff.engine.assurance_verifier import verify_assurance_package


def _sha256(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _write_case(
    tmp_path: Path,
    *,
    evidence: bytes = b'{"ok":true}\n',
    evidence_class: str = "ESSENTIAL",
    required_for_claim: bool = True,
    bindings: dict[str, str] | None = None,
    subject_identities: dict[str, str] | None = None,
    execution_state: str = "not_started",
    lifecycle_state: str = "prepared",
    prior_lifecycle_state: str | None = None,
    claimed_outcome: str | None = None,
    expected_environment: dict[str, object] | None = None,
    observed_environment: dict[str, object] | None = None,
) -> tuple[Path, Path, dict[str, object]]:
    root = tmp_path / "evidence"
    root.mkdir()
    evidence_path = root / "payload.json"
    evidence_path.write_bytes(evidence)
    manifest: dict[str, object] = {
        "schema_version": "proofdiff.assurance.input.v1",
        "execution_state": execution_state,
        "lifecycle_state": lifecycle_state,
        "prior_lifecycle_state": prior_lifecycle_state,
        "claimed_outcome": claimed_outcome,
        "subject_identities": subject_identities or {},
        "evidence": [
            {
                "id": "payload",
                "path": "payload.json",
                "class": evidence_class,
                "sha256": _sha256(evidence),
                "required_for_claim": required_for_claim,
                "bindings": bindings or {},
            }
        ],
    }
    if expected_environment is not None:
        manifest["expected_environment"] = expected_environment
    if observed_environment is not None:
        manifest["observed_environment"] = observed_environment
    manifest_path = tmp_path / "assurance.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path, root, manifest


def test_valid_complete_package_is_valid(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path)
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.VALID
    assert result.quarantine_required is False
    assert result.violations == ()
    assert result.unverifiable_reasons == ()


def test_modified_bytes_are_invalid(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path)
    (root / "payload.json").write_bytes(b"changed\n")
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.INVALID
    assert {item.code for item in result.violations} == {"EVIDENCE_DIGEST_MISMATCH"}


def test_missing_essential_evidence_is_unverifiable(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path)
    (root / "payload.json").unlink()
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.UNVERIFIABLE
    assert {item.code for item in result.unverifiable_reasons} == {"ESSENTIAL_EVIDENCE_MISSING"}


def test_missing_optional_evidence_does_not_invalidate(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path, evidence_class="OPTIONAL", required_for_claim=False)
    (root / "payload.json").unlink()
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.VALID
    assert result.evidence_completeness.optional_missing == ("payload",)


def test_cross_run_binding_substitution_is_invalid(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(
        tmp_path,
        execution_state="completed",
        lifecycle_state="sealed",
        prior_lifecycle_state="executed",
        subject_identities={"execution_attempt": "run-1"},
        bindings={"execution_attempt": "run-2"},
    )
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.INVALID
    assert "CROSS_OBJECT_IDENTITY_MISMATCH" in {item.code for item in result.violations}


def test_started_execution_without_attempt_identity_is_unverifiable(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path, execution_state="completed", lifecycle_state="executed")
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.UNVERIFIABLE
    assert "EXECUTION_ATTEMPT_IDENTITY_MISSING" in {item.code for item in result.unverifiable_reasons}


def test_incompatible_environment_is_invalid(tmp_path: Path) -> None:
    expected = {
        "platform": "macOS",
        "architecture": "ARM64",
        "python_runtime": "3.13.1",
        "dependencies": "locked",
        "runner_class": "proofdiff",
        "sandbox_policy": "v1",
        "critical_environment": "clean",
    }
    observed = dict(expected)
    observed["architecture"] = "x86_64"
    manifest, root, _ = _write_case(
        tmp_path,
        expected_environment=expected,
        observed_environment=observed,
    )
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.INVALID
    assert "ENVIRONMENT_INCOMPATIBLE" in {item.code for item in result.violations}


def test_python_patch_difference_is_allowed(tmp_path: Path) -> None:
    expected = {
        "platform": "macOS",
        "architecture": "ARM64",
        "python_runtime": "3.13.1",
        "dependencies": "locked",
        "runner_class": "proofdiff",
        "sandbox_policy": "v1",
        "critical_environment": "clean",
    }
    observed = dict(expected)
    observed["python_runtime"] = "3.13.15"
    manifest, root, _ = _write_case(
        tmp_path,
        expected_environment=expected,
        observed_environment=observed,
    )
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.VALID
    assert result.environment_equivalence.allowed_differences == ("python_runtime",)


def test_claimed_product_outcome_is_honestly_unverifiable(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path, claimed_outcome="PASS")
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.UNVERIFIABLE
    assert result.outcome is not None
    assert "OUTCOME_SEMANTICS_NOT_RECONSTRUCTED" in {item.code for item in result.unverifiable_reasons}


def test_illegal_lifecycle_transition_is_invalid(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(
        tmp_path,
        lifecycle_state="released",
        prior_lifecycle_state="prepared",
    )
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.INVALID
    assert "ILLEGAL_LIFECYCLE_TRANSITION" in {item.code for item in result.violations}


def test_unexpected_file_is_invalid(tmp_path: Path) -> None:
    manifest, root, _ = _write_case(tmp_path)
    (root / "extra.txt").write_text("unexpected", encoding="utf-8")
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.INVALID
    assert result.evidence_completeness.unexpected == ("extra.txt",)


def test_candidate_binding_mismatch_is_invalid(tmp_path: Path) -> None:
    candidate_a = "a" * 40
    candidate_b = "b" * 40
    manifest, root, _ = _write_case(
        tmp_path,
        subject_identities={"candidate": candidate_a},
        bindings={"candidate": candidate_b},
    )
    result = verify_assurance_package(manifest, root)
    assert result.assurance_status is AssuranceStatus.INVALID
    assert "CROSS_OBJECT_IDENTITY_MISMATCH" in {item.code for item in result.violations}
