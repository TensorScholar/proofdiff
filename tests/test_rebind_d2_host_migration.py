from __future__ import annotations

import copy
import json

import pytest
from scripts import rebind_d2_host_migration as rebind


def _observation() -> dict:
    return json.loads(rebind.OBSERVATION_PATH.read_text(encoding="utf-8"))


def test_current_registry_is_eligible_for_pre_observation_rebind() -> None:
    rebind._assert_pre_observation(_observation())


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda value: value.__setitem__("observation_status", "sealed"), "not unobserved"),
        (lambda value: value.__setitem__("historical_candidate_invocation_count", 1), "non-zero"),
        (lambda value: value.__setitem__("attempt_history", [{"attempt_id": "observed"}]), "not empty"),
        (
            lambda value: value["observed_execution"].__setitem__("artifact_id", 1),
            "observed execution metadata is not empty",
        ),
    ],
)
def test_rebind_refuses_any_observation_evidence(mutation, message: str) -> None:
    record = copy.deepcopy(_observation())
    mutation(record)
    with pytest.raises(RuntimeError, match=message):
        rebind._assert_pre_observation(record)


def test_expected_updates_are_current_git_blob_ids() -> None:
    updates = rebind.expected_updates()
    assert set(updates) == {
        "d2a_sealer",
        "d2a_workflow",
        "d2b_workflow",
        "binding_validator",
        "sandbox_smoke",
        "sast_gate",
    }
    assert updates["d2a_sealer"] == rebind._git_blob_sha(rebind.SEALER_PATH)
    assert updates["d2a_workflow"] == rebind._git_blob_sha(rebind.D2A_WORKFLOW_PATH)
    assert updates["d2b_workflow"] == rebind._git_blob_sha(rebind.D2B_WORKFLOW_PATH)
    assert updates["binding_validator"] == rebind._git_blob_sha(rebind.BINDING_VALIDATOR_PATH)
    assert updates["sandbox_smoke"] == rebind._git_blob_sha(rebind.SANDBOX_SMOKE_PATH)
    assert updates["sast_gate"] == rebind._git_blob_sha(rebind.SAST_GATE_PATH)


def test_binding_freezes_validator_and_sandbox_blob_ids() -> None:
    binding = rebind._binding()
    assert binding == {
        "validator_path": "benchmarks/phase8b/validate_d2_host_binding.py",
        "validator_git_blob_sha": rebind._git_blob_sha(rebind.BINDING_VALIDATOR_PATH),
        "sandbox_smoke_path": "scripts/check_d2_sandbox.py",
        "sandbox_smoke_git_blob_sha": rebind._git_blob_sha(rebind.SANDBOX_SMOKE_PATH),
    }


def test_check_rebind_detects_sast_gate_drift(
    tmp_path,
    monkeypatch,
) -> None:
    paths = (
        "AUTH_PATH",
        "OBSERVATION_PATH",
        "SCORING_PATH",
        "HOST_PATH",
    )

    for name in paths:
        source = getattr(rebind, name)
        target = tmp_path / source.name
        target.write_bytes(source.read_bytes())
        monkeypatch.setattr(rebind, name, target)

    rebind.apply_rebind()
    assert rebind.check_rebind() == []

    auth = json.loads(rebind.AUTH_PATH.read_text(encoding="utf-8"))
    auth["frozen_dependencies"]["sast_gate"]["git_blob_sha"] = "0" * 40
    rebind.AUTH_PATH.write_text(
        json.dumps(
            auth,
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    findings = rebind.check_rebind()
    assert "auth SAST gate" in findings

    # Restore via the same controlled transition, then prove
    # D2b SAST drift is independently detected.
    rebind.apply_rebind()
    assert rebind.check_rebind() == []

    scoring = json.loads(rebind.SCORING_PATH.read_text(encoding="utf-8"))
    scoring["frozen_dependencies"]["sast_gate"]["git_blob_sha"] = "0" * 40
    rebind.SCORING_PATH.write_text(
        json.dumps(
            scoring,
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    findings = rebind.check_rebind()
    assert "D2b SAST gate" in findings
