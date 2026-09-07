from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_d2_preflight as d2p


def _record() -> dict[str, object]:
    return json.loads(d2p.PREFLIGHT_PATH.read_text(encoding="utf-8"))


def test_current_d2_preflight_record_is_structurally_valid() -> None:
    assert d2p.validate_preflight(_record()) == []


def test_preflight_rejects_observation_artifact_access_or_authorization() -> None:
    record = copy.deepcopy(_record())
    record["historical_candidate_observation_state"] = "observed"
    assert any("historically unobserved" in finding for finding in d2p.validate_preflight(record))

    record = copy.deepcopy(_record())
    record["historical_artifact_access_during_preflight"] = True
    assert any("historical artifact access" in finding for finding in d2p.validate_preflight(record))

    record = copy.deepcopy(_record())
    record["d2_execution_authorized"] = True
    assert any("must not authorize D2" in finding for finding in d2p.validate_preflight(record))


def test_preflight_rejects_candidate_runner_or_d1_blob_drift() -> None:
    for dependency in ("gate_d1", "candidate", "blind_runner"):
        record = copy.deepcopy(_record())
        record["frozen_dependencies"][dependency]["git_blob_sha"] = "0" * 40
        assert any(f"{dependency}: Git blob identity drifted" in finding for finding in d2p.validate_preflight(record))


def test_preflight_rejects_leakage_or_calibration_contract_weakening() -> None:
    record = copy.deepcopy(_record())
    record["blind_candidate_contract"]["ground_truth_visible"] = True
    assert any("ground_truth_visible" in finding for finding in d2p.validate_preflight(record))

    record = copy.deepcopy(_record())
    record["blind_candidate_contract"]["calibration_freshness"] = "fresh"
    assert any("cold-start calibration" in finding for finding in d2p.validate_preflight(record))

    record = copy.deepcopy(_record())
    record["blind_candidate_contract"]["candidate_visible_input_keys"].append("case_id")
    assert any("input key set drifted" in finding for finding in d2p.validate_preflight(record))


def test_preflight_rejects_output_or_unblind_boundary_drift() -> None:
    record = copy.deepcopy(_record())
    record["blind_output_contract"]["required_top_level_keys"].append("ground_truth")
    assert any("output top-level key contract drifted" in finding for finding in d2p.validate_preflight(record))

    record = copy.deepcopy(_record())
    record["execution_separation"]["ground_truth_unblind_before_all_outputs_sealed"] = True
    assert any(
        "ground_truth_unblind_before_all_outputs_sealed" in finding
        for finding in d2p.validate_preflight(record)
    )

    record = copy.deepcopy(_record())
    record["execution_separation"]["aggregate_scoring_during_D2a"] = True
    assert any("aggregate_scoring_during_D2a" in finding for finding in d2p.validate_preflight(record))


def test_preflight_rejects_premature_next_gate_or_novelty_claim() -> None:
    record = copy.deepcopy(_record())
    record["next_gate"]["state"] = "authorized"
    assert any("authorization must remain blocked" in finding for finding in d2p.validate_preflight(record))

    record = copy.deepcopy(_record())
    record["novelty_claim_boundary"]["status"] = "proven_product_claim"
    assert any("novelty must remain a hypothesis" in finding for finding in d2p.validate_preflight(record))
