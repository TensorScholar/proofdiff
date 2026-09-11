from __future__ import annotations

import json

import pytest
from benchmarks.phase8b import d2b_score as score
from benchmarks.phase8b.harness import behavior_id
from benchmarks.phase8b.methods import load_rules


def test_review_prevents_false_safe_but_does_not_restore_critical_recall() -> None:
    result = score._score_one(
        selected_ids=[],
        review=True,
        ground_truth_ids={"critical_behavior"},
        criticality="critical",
    )
    assert result["false_safe_critical"] == 0
    assert result["critical_hits"] == 0
    assert result["critical_occurrences"] == 1
    assert result["missed_ground_truth_ids"] == ["critical_behavior"]


def test_zero_static_excess_cannot_create_headline_differentiation() -> None:
    assert score._safe_ratio_reduction(0.0, 0.0) == 0.0
    assert score._safe_ratio_reduction(1.0, 0.0) == 0.0
    assert score._safe_ratio_reduction(1.0, 2.0) == 0.5


def test_strongest_safe_static_uses_frozen_order_and_rejects_unsafe_method() -> None:
    aggregates = {
        "static_component_v1": {
            "false_safe_critical": 0,
            "critical_recall": 1.0,
            "family_balanced_excess_selection": 2.0,
            "manual_interventions": 10,
        },
        "path_rules_v1": {
            "false_safe_critical": 0,
            "critical_recall": 1.0,
            "family_balanced_excess_selection": 1.0,
            "manual_interventions": 20,
        },
        "lexical_surface_v1": {
            "false_safe_critical": 1,
            "critical_recall": 0.5,
            "family_balanced_excess_selection": 0.0,
            "manual_interventions": 0,
        },
    }
    assert score._strongest_safe_static(aggregates) == "path_rules_v1"

    aggregates["static_component_v1"]["family_balanced_excess_selection"] = 1.0
    aggregates["static_component_v1"]["manual_interventions"] = 20
    assert score._strongest_safe_static(aggregates) == "path_rules_v1"


def test_maintenance_accounting_matches_method_specific_frozen_mapping_use() -> None:
    rules = load_rules()
    component = sum(len(entries) for entries in rules["component_rules"].values())
    path = sum(len(entries) for entries in rules["path_rules"].values())
    assert score._manual_interventions("static_component_v1", rules) == component
    assert score._manual_interventions("path_rules_v1", rules) == path
    assert score._manual_interventions("lexical_surface_v1", rules) == component + path
    assert score._manual_interventions("proofdiff_v0_1_0", rules) == path
    assert score._manual_interventions("minimal_big_v1", rules) == 0


def test_candidate_output_requires_exact_selection_skip_partition_and_counts_complete_proofs() -> None:
    required = {
        "changed_source_nodes",
        "candidate_behavior_node",
        "edge_classes_considered",
        "no_path_reason",
        "uncertainty_state",
        "calibration_freshness",
        "policy_attribution",
    }
    payload = {
        "repo": "owner/repo",
        "base_sha": "1" * 40,
        "head_sha": "2" * 40,
        "behavior_catalog": [
            {"behavior_id": "b1"},
            {"behavior_id": "b2"},
        ],
    }
    row = {
        "payload_relpath": "payloads/a.forward.json",
        "candidate_payload_digest": "3" * 64,
        "changed_paths": ["src/a.py"],
    }
    skip_proof = {field: "evidence" for field in required}
    result = {
        "graph_digest": "4" * 64,
        "reasons": [],
        "review": False,
        "selected_ids": ["b1"],
        "selected_proofs": {"b1": {"selection_mode": "impact_path"}},
        "skip_proofs": {"b2": skip_proof},
    }
    output = {
        "schema_version": "1.0",
        "runner_id": score.RUNNER_ID,
        "candidate_id": score.CANDIDATE_ID,
        "candidate_blob_sha": "5" * 40,
        "input_sha256": "3" * 64,
        "repo": "owner/repo",
        "base_sha": "1" * 40,
        "head_sha": "2" * 40,
        "derived_changed_paths": ["src/a.py"],
        "candidate_result": result,
    }
    raw = score._canonical_bytes(output)
    validated = score._validate_candidate_output(
        output,
        raw=raw,
        row=row,
        payload=payload,
        expected_candidate_blob="5" * 40,
        required_skip_fields=required,
    )
    assert validated["skip_total"] == 1
    assert validated["skip_complete"] == 1

    output = json.loads(raw)
    output["candidate_result"]["selected_ids"] = ["b1", "outside"]
    with pytest.raises(ValueError, match="outside behavior catalog"):
        score._validate_candidate_output(
            output,
            raw=score._canonical_bytes(output),
            row=row,
            payload=payload,
            expected_candidate_blob="5" * 40,
            required_skip_fields=required,
        )


def test_synthetic_nondiscriminating_case_cannot_be_reported_as_phase8b_win() -> None:
    repo = "pydantic/pydantic-ai"
    invariant = "provider adapter streaming behavior"
    ground_truth_id = behavior_id(repo, invariant)
    corpus = {
        "cases": [
            {
                "case_id": "synthetic",
                "arm": "historical",
                "eligibility": "qualified",
                "repo": repo,
                "base_sha": "1" * 40,
                "head_sha": "2" * 40,
                "criticality": "high",
                "confounding_risk": "low",
                "family_id": "synthetic-family",
                "behavior_surfaces": ["provider-adapter", "streaming"],
                "protected_invariants": [invariant],
            }
        ]
    }
    behavior = {
        "behavior_id": ground_truth_id,
        "repo": repo,
        "description": invariant,
        "surface_tags": ["provider-adapter", "streaming"],
        "risk": "high",
    }
    relpath = "payloads/synthetic.forward.json"
    manifest = {
        "input_manifest_digest": "6" * 64,
        "rows": [
            {
                "case_id": "synthetic",
                "arm": "historical",
                "eligibility": "qualified",
                "family_id": "synthetic-family",
                "run_key": "a" * 24,
                "direction": "forward",
                "repo": repo,
                "changed_paths": ["pydantic_ai_slim/pydantic_ai/models/xai.py"],
                "payload_relpath": relpath,
            }
        ],
    }
    payloads = {relpath: {"behavior_catalog": [behavior]}}
    candidate = {
        relpath: {
            "selected_ids": [ground_truth_id],
            "review": False,
            "skip_total": 0,
            "skip_complete": 0,
            "raw_result": {
                "selected_ids": [ground_truth_id],
                "review": False,
                "reasons": [],
                "graph_digest": "7" * 64,
                "selected_proofs": {ground_truth_id: {}},
                "skip_proofs": {},
            },
        }
    }
    history = [
        {
            "attempt_id": "run-1-attempt-1",
            "state": "sealed",
            "candidate_invocation_count_started": 46,
            "completed_output_count": 46,
        }
    ]
    observation = {
        "attempt_history": history,
        "observed_execution": {"started_at": "start", "completed_at": "end"},
    }
    result = score.score_experiment(
        manifest=manifest,
        payloads=payloads,
        candidate=candidate,
        corpus=corpus,
        gate_b=score._load_json(score.GATE_B_PATH),
        gate_d=score._load_json(score.GATE_D_PATH),
        rules=load_rules(),
        observation=observation,
        d2a_meta={"attempt": {"status": "sealed"}, "commitment": {"status": "sealed"}},
    )
    assert result["attempt_history"] == history
    assert result["aggregate_scores"]["headline_excess_reduction_vs_strongest_safe_static"] == 0.0
    assert result["final_phase8b_decision"] == "NO_DIFFERENTIATION_CLAIM"


def test_sealed_artifact_requires_exact_durable_start_marker_refs() -> None:
    attempt = {
        "attempt_id": "run-123-attempt-1",
        "invocations": [
            {
                "sequence": 1,
                "payload_relpath": "payloads/a.forward.json",
                "input_sha256": "a" * 64,
                "start_marker_ref": ("refs/tags/phase8b-d2a-start-v1/run-123-attempt-1/001"),
                "status": "completed",
            }
        ],
    }
    assert score._artifact_start_markers(attempt) == [
        {
            "ref": ("refs/tags/phase8b-d2a-start-v1/run-123-attempt-1/001"),
            "sequence": 1,
            "payload_relpath": "payloads/a.forward.json",
            "input_sha256": "a" * 64,
        }
    ]

    attempt["invocations"][0]["start_marker_ref"] = "refs/tags/wrong"
    with pytest.raises(ValueError, match="start-marker ref drifted"):
        score._artifact_start_markers(attempt)
