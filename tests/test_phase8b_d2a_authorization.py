from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_d2a_authorization as auth


def _record() -> dict[str, object]:
    return json.loads(auth.AUTH_PATH.read_text(encoding="utf-8"))


def test_current_authorization_is_structurally_valid() -> None:
    assert auth.validate_authorization(_record()) == []


def test_draft_cannot_authorize_execution() -> None:
    record = copy.deepcopy(_record())
    record["authorization_status"] = "draft"
    record["d2_execution_authorized"] = True
    assert any("draft authorization must not authorize" in finding for finding in auth.validate_authorization(record))


def test_ready_must_explicitly_authorize_d2a() -> None:
    record = copy.deepcopy(_record())
    record["authorization_status"] = "ready"
    record["d2_execution_authorized"] = False
    assert any(
        "ready authorization must explicitly authorize" in finding for finding in auth.validate_authorization(record)
    )


def test_ready_authorization_is_structurally_valid() -> None:
    record = copy.deepcopy(_record())
    record["authorization_status"] = "ready"
    record["d2_execution_authorized"] = True
    assert auth.validate_authorization(record) == []


def test_authorization_rejects_candidate_or_artifact_drift() -> None:
    record = copy.deepcopy(_record())
    record["frozen_dependencies"]["candidate"]["git_blob_sha"] = "0" * 40
    findings = auth.validate_authorization(record)
    assert any("candidate: Git blob identity drifted" in finding for finding in findings)
    assert any("candidate identity no longer matches" in finding for finding in findings)

    record = copy.deepcopy(_record())
    record["frozen_input_artifact"]["outer_sha256"] = "0" * 64
    assert any("D1 outer digest drifted" in finding for finding in auth.validate_authorization(record))


def test_authorization_rejects_weakened_first_observation_contract() -> None:
    record = copy.deepcopy(_record())
    record["execution_contract"]["candidate_invocations_per_payload_per_attempt"] = 2
    assert any("must invoke once" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["execution_contract"]["ground_truth_access_during_D2a"] = True
    assert any(
        "must forbid ground_truth_access_during_D2a" in finding for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["first_observation_semantics"]["failed_partial_attempt_is_observation"] = False
    assert any("partial failure must count" in finding for finding in auth.validate_authorization(record))


def test_authorization_rejects_weakened_durable_lock_or_invocation_ledger() -> None:
    record = copy.deepcopy(_record())
    record["execution_contract"]["durable_observation_lock_required_before_invocation"] = False
    assert any(
        "must require durable_observation_lock_required_before_invocation" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["invocation_start_ledger_required"] = False
    assert any(
        "must require invocation_start_ledger_required" in finding for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["durable_invocation_start_marker_required_before_candidate_subprocess"] = False
    assert any(
        "durable_invocation_start_marker_required_before_candidate_subprocess" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["d2b_scoring_preregistration_anchor_required_in_observation_lock"] = False
    assert any(
        "d2b_scoring_preregistration_anchor_required_in_observation_lock" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["candidate_repository_write_token_access"] = True
    assert any(
        "must forbid candidate_repository_write_token_access" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["first_observation_semantics"]["observation_lock_committed_before"] = "after first invocation"
    assert any(
        "observation lock persistence boundary drifted" in finding for finding in auth.validate_authorization(record)
    )


def test_authorization_rejects_premature_unblock_or_novelty_overclaim() -> None:
    record = copy.deepcopy(_record())
    record["next_gate"]["state"] = "authorized"
    assert any("must remain blocked" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["novelty_boundary"]["status"] = "proven_novel"
    assert any("novelty must remain hypothesis" in finding for finding in auth.validate_authorization(record))


def test_authorization_rejects_atomic_lock_policy_drift() -> None:
    record = copy.deepcopy(_record())
    record["execution_contract"]["durable_observation_lock_write_scope"] = "create_only_fixed_path_on_main"
    assert any("write scope drifted" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["execution_contract"]["main_movement_between_validation_and_lock"] = "allow_rebase_or_retry"
    assert any("main-movement race policy drifted" in finding for finding in auth.validate_authorization(record))
