from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_d2b_scoring as scoring


def _record() -> dict[str, object]:
    return json.loads(scoring.GATE_PATH.read_text(encoding="utf-8"))


def test_current_scoring_preregistration_is_structurally_valid() -> None:
    record = _record()
    assert record["scoring_status"] in {"draft", "ready"}
    assert scoring.validate_scoring(record) == []


def test_draft_cannot_authorize_unblind_and_ready_must_authorize_frozen_scorer() -> None:
    record = copy.deepcopy(_record())
    record["scoring_status"] = "draft"
    record["d2b_unblind_authorized"] = True
    assert any("draft scoring must not authorize" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["scoring_status"] = "ready"
    record["d2b_unblind_authorized"] = False
    assert any("ready scoring must authorize" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["scoring_status"] = "ready"
    record["d2b_unblind_authorized"] = True
    assert scoring.validate_scoring(record) == []


def test_scoring_rejects_scorer_blob_drift_and_comparator_reordering() -> None:
    record = copy.deepcopy(_record())
    record["frozen_dependencies"]["d2b_scorer"]["git_blob_sha"] = "0" * 40
    assert any("d2b_scorer: Git blob identity drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["strongest_safe_static"]["order"] = list(reversed(record["strongest_safe_static"]["order"]))
    assert any("ordering drifted" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_zero_excess_policy_weakening_and_new_selected_proof_gate() -> None:
    record = copy.deepcopy(_record())
    record["scoring_semantics"]["zero_static_excess_policy"] = "candidate_wins_if_candidate_is_zero"
    assert any("zero-static-excess policy drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["scoring_semantics"]["selected_proof_quality"] = "new_headline_gate"
    assert any("may not invent a selected-proof gate" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_novelty_overclaim_and_premature_next_gate() -> None:
    record = copy.deepcopy(_record())
    record["novelty_boundary"]["status"] = "proven_market_novelty"
    assert any("novelty must remain a hypothesis" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["next_gate"]["state"] = "authorized"
    assert any("authorization must remain blocked" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_validation_dependency_and_self_blob_drift() -> None:
    record = copy.deepcopy(_record())
    record["frozen_dependencies"]["validate_d2a_authorization"]["git_blob_sha"] = "0" * 40
    assert any(
        "validate_d2a_authorization: Git blob identity drifted" in finding
        for finding in scoring.validate_scoring(record)
    )

    record = copy.deepcopy(_record())
    record["frozen_dependencies"]["validate_d2b_scoring"]["git_blob_sha"] = "0" * 40
    assert any(
        "validate_d2b_scoring: Git blob identity drifted" in finding for finding in scoring.validate_scoring(record)
    )


def test_scoring_rejects_registry_mutation_and_history_contract_weakening() -> None:
    record = copy.deepcopy(_record())
    record["pre_observation_registry"]["future_mutation"] = "arbitrary_after_observation"
    assert any("future mutation contract drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["unblind_boundary"]["full_attempt_history_required_in_result"] = False
    assert any("full_attempt_history_required_in_result" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_static_pareto_semantic_drift() -> None:
    record = copy.deepcopy(_record())
    record["decision_semantics"]["static_pareto_dominance_scope"] = "before_candidate_safety_gate"
    assert any("static Pareto scope drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["decision_semantics"]["static_pareto_dominance_dimensions"] = ["family_balanced_excess_selection_non_worse"]
    assert any("static Pareto dimensions drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["decision_semantics"]["equal_on_both_pareto_dimensions_counts_as_dominance"] = False
    assert any("static Pareto equality policy drifted" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_remaining_hypothesis_drift() -> None:
    record = copy.deepcopy(_record())
    record["novelty_boundary"]["remaining_hypothesis"] = "broader_market_novelty_claim"
    assert any("remaining hypothesis drifted" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_durable_start_marker_or_environment_weakening() -> None:
    record = copy.deepcopy(_record())
    record["unblind_boundary"]["durable_invocation_start_markers_required_before_unblind"] = False
    assert any(
        "durable_invocation_start_markers_required_before_unblind" in finding
        for finding in scoring.validate_scoring(record)
    )

    record = copy.deepcopy(_record())
    record["unblind_boundary"]["d2b_preregistration_anchor_required_in_d2a_lock"] = False
    assert any(
        "d2b_preregistration_anchor_required_in_d2a_lock" in finding for finding in scoring.validate_scoring(record)
    )

    record = copy.deepcopy(_record())
    record["execution_environment"]["runtime_dependency_install"] = "pip"
    assert any("execution environment drifted" in finding for finding in scoring.validate_scoring(record))
