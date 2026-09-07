from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_d2a_observation as observation


def _record() -> dict[str, object]:
    return json.loads(observation.OBSERVATION_PATH.read_text(encoding="utf-8"))


def test_current_observation_registry_is_valid_and_unobserved() -> None:
    record = _record()
    assert record["observation_status"] == "unobserved"
    assert observation.validate_observation(record) == []


def test_unobserved_registry_rejects_any_observed_result_metadata() -> None:
    record = copy.deepcopy(_record())
    record["observed_execution"]["artifact_id"] = 123
    findings = observation.validate_observation(record)
    assert any("must not contain observed fields" in finding for finding in findings)


def test_registry_rejects_mutation_contract_expansion() -> None:
    record = copy.deepcopy(_record())
    record["post_observation_mutation_contract"]["mutable_paths"].append("$.observed_execution.raw_outputs")
    findings = observation.validate_observation(record)
    assert any("mutable path allowlist drifted" in finding for finding in findings)


def test_future_sealed_state_is_structurally_accepted_without_raw_output_fields() -> None:
    record = copy.deepcopy(_record())
    record["observation_status"] = "sealed"
    record["historical_candidate_invocation_count"] = 46
    record["observed_execution"] = {
        "d2a_workflow_run_id": 123456,
        "run_attempt": 1,
        "execution_head_sha": "a" * 40,
        "artifact_id": 654321,
        "artifact_name": "phase8b-d2a-blind-attempt-123456-1",
        "artifact_outer_sha256": "b" * 64,
        "output_count": 46,
        "output_bundle_digest": "c" * 64,
        "commitment_digest": "d" * 64,
        "started_at": "2026-09-07T20:00:00Z",
        "completed_at": "2026-09-07T20:01:00Z",
    }
    assert observation.validate_observation(record) == []


def test_registry_rejects_frozen_candidate_identity_drift() -> None:
    record = copy.deepcopy(_record())
    record["expected_frozen_inputs"]["candidate_blob_sha"] = "0" * 40
    findings = observation.validate_observation(record)
    assert any("candidate blob identity drifted" in finding for finding in findings)
