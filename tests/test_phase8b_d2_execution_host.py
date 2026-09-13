from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_d2_execution_host as validator


def _record() -> dict:
    return json.loads(validator.RECORD_PATH.read_text(encoding="utf-8"))


def test_current_execution_host_record_is_valid() -> None:
    record = _record()
    assert record["status"] in {"draft", "ready"}
    assert record["historical_candidate_observation_state"] == "unobserved"
    assert record["d2_execution_authorized"] is False
    assert validator.validate_record(record) == []


def test_ready_requires_every_verification_to_pass() -> None:
    record = copy.deepcopy(_record())
    record["status"] = "ready"
    record["verification"]["dedicated_runner_registration"] = (
        "operator_reported_registered"
    )
    record["verification"]["sandbox_smoke"] = "pending"
    record["verification"]["exact_head_ci"] = "pending"

    errors = validator.validate_record(record)

    assert any(
        "independently verified dedicated runner" in item
        for item in errors
    )
    assert any(
        "sandbox_smoke=passed" in item
        for item in errors
    )
    assert any(
        "exact_head_ci=passed" in item
        for item in errors
    )


def test_ready_record_can_never_authorize_d2() -> None:
    record = copy.deepcopy(_record())
    record["d2_execution_authorized"] = True
    errors = validator.validate_record(record)
    assert any("must never authorize D2" in item for item in errors)


def test_target_sandbox_boundary_is_frozen() -> None:
    record = copy.deepcopy(_record())
    record["target_sandbox_contract"]["candidate_network_access"] = True
    errors = validator.validate_record(record)
    assert any("target sandbox contract drifted" in item for item in errors)
