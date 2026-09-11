from __future__ import annotations

import copy
import json
from pathlib import Path

from benchmarks.phase8b import validate_d2a_observation as observation


def _record() -> dict[str, object]:
    return json.loads(observation.OBSERVATION_PATH.read_text(encoding="utf-8"))


def _attempt(*, state: str, started: int, completed: int) -> dict[str, object]:
    sealed = state == "sealed"
    attempt_id = "run-123456-attempt-1"
    markers = [
        {
            "ref": (f"refs/tags/phase8b-d2a-start-v1/{attempt_id}/{sequence:03d}"),
            "sequence": sequence,
            "payload_relpath": f"payloads/{sequence:03d}.forward.json",
            "input_sha256": f"{sequence % 16:x}" * 64,
        }
        for sequence in range(1, started + 1)
    ]
    return {
        "attempt_id": attempt_id,
        "d2a_workflow_run_id": 123456,
        "run_attempt": 1,
        "execution_head_sha": "a" * 40,
        "lock_commit_sha": "e" * 40,
        "state": state,
        "candidate_invocation_count_started": started,
        "completed_output_count": completed,
        "start_markers": markers,
        "artifact_id": 654321 if sealed else None,
        "artifact_name": ("phase8b-d2a-blind-attempt-123456-1" if sealed else None),
        "artifact_outer_sha256": "b" * 64 if sealed else None,
        "output_bundle_digest": "c" * 64 if sealed else None,
        "commitment_digest": "d" * 64 if sealed else None,
        "started_at": "2026-09-08T12:00:00Z",
        "completed_at": "2026-09-08T12:01:00Z" if sealed else None,
    }


def _write_lock(path: Path, record: dict[str, object]) -> None:
    expected = record["expected_frozen_inputs"]
    history = record["attempt_history"]
    attempt = (
        history[0]
        if history
        else {
            "attempt_id": "run-123456-attempt-1",
            "d2a_workflow_run_id": 123456,
            "run_attempt": 1,
            "execution_head_sha": "a" * 40,
        }
    )
    lock = {
        "schema_version": "phase8b_d2a_observation_lock_v1",
        "phase": "8B",
        "gate": "D",
        "subgate": "D2a",
        "lock_semantics": "created_before_first_candidate_invocation_and_never_overwritten",
        "workflow_run_id": attempt["d2a_workflow_run_id"],
        "run_attempt": attempt["run_attempt"],
        "execution_head_sha": attempt["execution_head_sha"],
        "attempt_id": attempt["attempt_id"],
        "d1_artifact_id": expected["d1_artifact_id"],
        "d1_outer_sha256": expected["d1_outer_sha256"],
        "candidate_blob_sha": expected["candidate_blob_sha"],
        "d2a_sealer_blob_sha": expected["d2a_sealer_blob_sha"],
        "d2b_scoring_preregistration_blob_sha": (observation._git_blob_sha(observation.D2B_SCORING_PATH)),
    }
    path.write_text(json.dumps(lock), encoding="utf-8")


def _set_terminal(record: dict[str, object], attempt: dict[str, object]) -> None:
    record["attempt_history"] = [attempt]
    record["historical_candidate_invocation_count"] = attempt["candidate_invocation_count_started"]
    record["observed_execution"] = {
        "d2a_workflow_run_id": attempt["d2a_workflow_run_id"],
        "run_attempt": attempt["run_attempt"],
        "execution_head_sha": attempt["execution_head_sha"],
        "artifact_id": attempt["artifact_id"],
        "artifact_name": attempt["artifact_name"],
        "artifact_outer_sha256": attempt["artifact_outer_sha256"],
        "output_count": attempt["completed_output_count"],
        "output_bundle_digest": attempt["output_bundle_digest"],
        "commitment_digest": attempt["commitment_digest"],
        "started_at": attempt["started_at"],
        "completed_at": attempt["completed_at"],
    }


def test_current_observation_registry_is_valid_and_unobserved() -> None:
    record = _record()
    assert record["observation_status"] == "unobserved"
    assert record["attempt_history"] == []
    assert observation.validate_observation(record) == []


def test_unobserved_registry_accepts_valid_pre_invocation_reservation_lock(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    assert observation.validate_observation(record) == []
    assert record["historical_candidate_invocation_count"] == 0
    assert record["attempt_history"] == []


def test_unobserved_reservation_lock_still_validates_frozen_identity(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    lock = json.loads(lock_path.read_text())
    lock["candidate_blob_sha"] = "0" * 40
    lock_path.write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("observation lock candidate blob drifted" in finding for finding in findings)


def test_observation_rejects_missing_or_malformed_durable_start_markers(
    tmp_path: Path,
    monkeypatch,
) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "partial_observed"
    attempt = _attempt(state="partial", started=2, completed=0)
    attempt["start_markers"] = attempt["start_markers"][:1]
    _set_terminal(record, attempt)

    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("durable start-marker count" in finding for finding in findings)

    attempt = _attempt(state="partial", started=1, completed=0)
    attempt["start_markers"][0]["ref"] = "refs/tags/wrong"
    _set_terminal(record, attempt)
    _write_lock(lock_path, record)

    findings = observation.validate_observation(record)
    assert any("ref does not match frozen namespace" in finding for finding in findings)


def test_observation_lock_must_anchor_exact_d2b_preregistration(
    tmp_path: Path,
    monkeypatch,
) -> None:
    record = copy.deepcopy(_record())
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    lock = json.loads(lock_path.read_text())
    lock["d2b_scoring_preregistration_blob_sha"] = "0" * 40
    lock_path.write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("D2b preregistration blob drifted" in finding for finding in findings)


def test_unobserved_registry_rejects_any_observed_result_metadata() -> None:
    record = copy.deepcopy(_record())
    record["observed_execution"]["artifact_id"] = 123
    findings = observation.validate_observation(record)
    assert any("must not contain observed fields" in finding for finding in findings)


def test_unobserved_registry_rejects_attempt_history() -> None:
    record = copy.deepcopy(_record())
    record["attempt_history"] = [_attempt(state="partial", started=1, completed=0)]
    record["historical_candidate_invocation_count"] = 1
    findings = observation.validate_observation(record)
    assert any("empty attempt history" in finding for finding in findings)


def test_registry_rejects_mutation_contract_expansion() -> None:
    record = copy.deepcopy(_record())
    record["post_observation_mutation_contract"]["mutable_paths"].append("$.observed_execution.raw_outputs")
    findings = observation.validate_observation(record)
    assert any("mutable path allowlist drifted" in finding for finding in findings)


def test_partial_observed_state_is_structurally_accepted_with_durable_lock(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "partial_observed"
    attempt = _attempt(state="partial", started=2, completed=1)
    _set_terminal(record, attempt)
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    assert observation.validate_observation(record) == []


def test_partial_observed_state_cannot_claim_sealed_commitment(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "partial_observed"
    attempt = _attempt(state="partial", started=2, completed=1)
    attempt["commitment_digest"] = "d" * 64
    _set_terminal(record, attempt)
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("partial attempt has commitment" in finding for finding in findings)


def test_future_sealed_state_requires_full_terminal_attempt_and_lock(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "sealed"
    attempt = _attempt(state="sealed", started=46, completed=46)
    _set_terminal(record, attempt)
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    assert observation.validate_observation(record) == []


def test_attempt_history_count_is_derived_from_all_started_invocations(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "sealed"
    first = _attempt(state="partial", started=2, completed=1)
    second = _attempt(state="sealed", started=46, completed=46)
    second["attempt_id"] = "run-123457-attempt-1"
    second["d2a_workflow_run_id"] = 123457
    record["attempt_history"] = [first, second]
    record["historical_candidate_invocation_count"] = 47
    _set_terminal(record, second)
    record["attempt_history"] = [first, second]
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("must equal append-only attempt history" in finding for finding in findings)


def test_attempt_history_cannot_continue_after_sealed_attempt(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "partial_observed"
    sealed = _attempt(state="sealed", started=46, completed=46)
    partial = _attempt(state="partial", started=1, completed=0)
    partial["attempt_id"] = "run-123457-attempt-1"
    partial["d2a_workflow_run_id"] = 123457
    record["attempt_history"] = [sealed, partial]
    record["historical_candidate_invocation_count"] = 47
    _set_terminal(record, partial)
    record["attempt_history"] = [sealed, partial]
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("cannot contain entries after a sealed attempt" in finding for finding in findings)


def test_observation_lock_must_match_first_attempt(tmp_path: Path, monkeypatch) -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "partial_observed"
    attempt = _attempt(state="partial", started=1, completed=0)
    _set_terminal(record, attempt)
    lock_path = tmp_path / "d2a_observation_lock.json"
    _write_lock(lock_path, record)
    lock = json.loads(lock_path.read_text())
    lock["workflow_run_id"] = 999
    lock_path.write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(observation, "OBSERVATION_LOCK_PATH", lock_path)

    findings = observation.validate_observation(record)
    assert any("does not match first attempt" in finding for finding in findings)


def test_registry_rejects_frozen_candidate_identity_drift() -> None:
    record = copy.deepcopy(_record())
    record["expected_frozen_inputs"]["candidate_blob_sha"] = "0" * 40
    findings = observation.validate_observation(record)
    assert any("candidate blob identity drifted" in finding for finding in findings)
