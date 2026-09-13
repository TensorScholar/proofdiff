from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
from typing import Any

from benchmarks.phase8b.validate_d2a_observation import validate_observation

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
GATE_PATH = PHASE / "gate_d2b_scoring.json"
GATE_B_PATH = PHASE / "gate_b.json"
GATE_D_PATH = PHASE / "gate_d.json"
OBSERVATION_PATH = PHASE / "gate_d2a_observation.json"
STATIC_METHODS = ["static_component_v1", "path_rules_v1", "lexical_surface_v1"]
EXPECTED_REMAINING_HYPOTHESIS = (
    "behavioral_evidence_obligations_and_auditable_omission_proofs_"
    "across_compound_AI_change_surfaces_can_materially_outperform_"
    "strong_static_mapping_without_safety_regression"
)
EXPECTED_DEPENDENCIES = {
    "corpus": "benchmarks/phase8b/corpus.json",
    "gate_b": "benchmarks/phase8b/gate_b.json",
    "gate_d": "benchmarks/phase8b/gate_d.json",
    "gate_d1": "benchmarks/phase8b/gate_d1.json",
    "d2_preflight": "benchmarks/phase8b/gate_d2_preflight.json",
    "candidate": "benchmarks/phase8b/big_candidate.py",
    "blind_runner": "benchmarks/phase8b/d2_blind_runner.py",
    "d2a_sealer": "benchmarks/phase8b/d2a_seal_outputs.py",
    "d2a_workflow": ".github/workflows/phase8b-gate-d2a.yml",
    "harness": "benchmarks/phase8b/harness.py",
    "methods": "benchmarks/phase8b/methods.py",
    "static_rules": "benchmarks/phase8b/static_rules.json",
    "materialize_gate_d_inputs": "benchmarks/phase8b/materialize_gate_d_inputs.py",
    "validate_gate_d_inputs": "benchmarks/phase8b/validate_gate_d_inputs.py",
    "validate_corpus": "benchmarks/phase8b/validate_corpus.py",
    "validate_gate_b": "benchmarks/phase8b/validate_gate_b.py",
    "validate_gate_d": "benchmarks/phase8b/validate_gate_d.py",
    "validate_gate_d1": "benchmarks/phase8b/validate_gate_d1.py",
    "validate_d2_preflight": "benchmarks/phase8b/validate_d2_preflight.py",
    "validate_d2a_authorization": "benchmarks/phase8b/validate_d2a_authorization.py",
    "validate_d2a_observation": "benchmarks/phase8b/validate_d2a_observation.py",
    "d2b_scorer": "benchmarks/phase8b/d2b_score.py",
    "validate_d2b_scoring": "benchmarks/phase8b/validate_d2b_scoring.py",
    "d2b_workflow": ".github/workflows/phase8b-gate-d2b.yml",
    "security_acceptance": "benchmarks/phase8b/security_acceptance.json",
    "validate_security_acceptance": "benchmarks/phase8b/validate_security_acceptance.py",
    "sast_gate": "scripts/check_sast.py",
}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _git_blob_sha(path: Path) -> str:
    raw = path.read_bytes()
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()


def _expect(findings: list[str], condition: bool, message: str) -> None:
    if not condition:
        findings.append(message)


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _validate_dependency_closure(findings: list[str], record: dict[str, Any]) -> None:
    deps = record.get("frozen_dependencies")
    if not isinstance(deps, dict):
        findings.append("frozen_dependencies must be object")
        return
    _expect(findings, set(deps) == set(EXPECTED_DEPENDENCIES), "D2b frozen dependency set drifted")
    for name, relpath in EXPECTED_DEPENDENCIES.items():
        item = deps.get(name)
        if not isinstance(item, dict):
            findings.append(f"missing dependency {name}")
            continue
        path = ROOT / relpath
        _expect(findings, item.get("path") == relpath, f"{name}: path drifted")
        _expect(
            findings,
            path.is_file() and item.get("git_blob_sha") == _git_blob_sha(path),
            f"{name}: Git blob identity drifted",
        )


def validate_scoring(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    gate_b = _load_json(GATE_B_PATH)
    gate_d = _load_json(GATE_D_PATH)
    observation = _load_json(OBSERVATION_PATH)
    findings.extend(f"observation: {finding}" for finding in validate_observation(observation))

    _expect(findings, record.get("schema_version") == "1.1", "schema_version must be 1.1")
    _expect(findings, record.get("phase") == "8B", "phase must be 8B")
    _expect(findings, record.get("gate") == "D", "gate must be D")
    _expect(findings, record.get("subgate") == "D2b-scoring", "subgate must be D2b-scoring")
    status = record.get("scoring_status")
    _expect(findings, status in {"draft", "ready"}, "scoring_status must be draft or ready")
    _expect(
        findings,
        record.get("historical_candidate_observation_state_at_scoring_preregistration") == "unobserved",
        "D2b scoring must have been preregistered before candidate observation",
    )
    _expect(
        findings, record.get("preflight_data_source") == "synthetic_only", "D2b preflight must remain synthetic-only"
    )
    if status == "draft":
        _expect(findings, record.get("d2b_unblind_authorized") is False, "draft scoring must not authorize D2b unblind")
    elif status == "ready":
        _expect(findings, record.get("d2b_unblind_authorized") is True, "ready scoring must authorize only frozen D2b")

    _validate_dependency_closure(findings, record)

    registry = record.get("pre_observation_registry")
    if not isinstance(registry, dict):
        findings.append("pre_observation_registry must be object")
    else:
        _expect(
            findings,
            registry.get("path") == "benchmarks/phase8b/gate_d2a_observation.json",
            "observation registry path drifted",
        )
        if observation.get("observation_status") == "unobserved":
            _expect(
                findings,
                registry.get("git_blob_sha_at_preregistration") == _git_blob_sha(OBSERVATION_PATH),
                "pre-observation registry blob drifted before observation",
            )
        _expect(
            findings, registry.get("status") == "unobserved", "preregistered observation status must remain unobserved"
        )
        _expect(
            findings,
            registry.get("future_mutation") == "only_preregistered_state_and_append_only_attempt_metadata_may_change",
            "observation-registry future mutation contract drifted",
        )

    boundary = record.get("unblind_boundary")
    if not isinstance(boundary, dict):
        findings.append("unblind_boundary must be object")
    else:
        for field in (
            "D2a_output_commitment_required_before_ground_truth_join",
            "D2a_outer_archive_sha_required_before_extraction",
            "full_attempt_history_required_in_result",
            "durable_invocation_start_markers_required_before_unblind",
            "d2b_preregistration_anchor_required_in_d2a_lock",
            "replacement_security_gate_ready_required_before_unblind",
        ):
            _expect(findings, boundary.get(field) is True, f"unblind boundary must require {field}")
        for field in (
            "raw_candidate_output_inspection_before_D2b",
            "candidate_output_replacement",
            "threshold_override",
            "baseline_redesign",
        ):
            _expect(findings, boundary.get(field) is False, f"unblind boundary must forbid {field}")

    units = record.get("experimental_units")
    if not isinstance(units, dict):
        findings.append("experimental_units must be object")
    else:
        _expect(findings, units.get("total_case_direction_units") == 46, "D2b must score 46 total units")
        _expect(findings, units.get("headline_qualified_historical_units") == 40, "D2b headline must contain 40 units")
        _expect(findings, units.get("control_units") == 6, "D2b must report six control units")
        _expect(findings, units.get("controls_in_headline") is False, "controls must remain outside headline")
        _expect(findings, units.get("unit") == "case_direction", "experimental unit must remain case_direction")

    environment = record.get("execution_environment")
    _expect(
        findings,
        environment
        == {
            "python_version": "3.13",
            "runtime_dependency_install": "none",
            "package_import_mode": "PYTHONPATH_src",
            "third_party_runtime_dependencies": [],
        },
        "D2b execution environment drifted",
    )

    strongest = record.get("strongest_safe_static")
    frozen_strongest = gate_d.get("scoring_policy", {}).get("strongest_safe_static_selection", {})
    if not isinstance(strongest, dict):
        findings.append("strongest_safe_static must be object")
    else:
        _expect(findings, strongest.get("candidates") == STATIC_METHODS, "static comparator candidate set drifted")
        _expect(
            findings,
            strongest.get("eligibility") == {"false_safe_critical_max": 0, "critical_recall_min": 1.0},
            "strongest-static safety eligibility drifted",
        )
        _expect(
            findings,
            strongest.get("order")
            == [
                "lowest_family_balanced_excess_selection",
                "lowest_manual_interventions",
                "lexicographic_method_id",
            ],
            "strongest-static ordering drifted",
        )
        _expect(
            findings,
            frozen_strongest.get("primary_order") == "lowest_family_balanced_excess_selection",
            "Gate D primary comparator order drifted",
        )
        _expect(
            findings,
            frozen_strongest.get("tie_break_1") == "lowest_manual_interventions",
            "Gate D first tie break drifted",
        )
        _expect(
            findings,
            frozen_strongest.get("tie_break_2") == "lexicographic_method_id",
            "Gate D second tie break drifted",
        )

    semantics = record.get("scoring_semantics")
    if not isinstance(semantics, dict):
        findings.append("scoring_semantics must be object")
    else:
        _expect(
            findings, semantics.get("review_does_not_erase_recall_miss") is True, "REVIEW must not erase recall misses"
        )
        _expect(
            findings,
            semantics.get("zero_static_excess_policy") == "differentiation_cannot_pass_from_headline_reduction",
            "zero-static-excess policy drifted",
        )
        _expect(
            findings,
            semantics.get("selected_proof_quality") == "reportable_but_not_a_new_gate",
            "D2b may not invent a selected-proof gate",
        )

    decision = record.get("decision_semantics")
    if not isinstance(decision, dict):
        findings.append("decision_semantics must be object")
    else:
        _expect(findings, decision.get("protocol_failure") == "INVALID_EXPERIMENT", "protocol failure decision drifted")
        _expect(findings, decision.get("safety_failure") == "KILL_OR_NARROW_BIG", "safety kill rule drifted")
        _expect(
            findings, decision.get("static_pareto_dominance") == "KILL_OR_NARROW_BIG", "static Pareto kill rule drifted"
        )
        _expect(
            findings,
            decision.get("static_pareto_dominance_scope") == "after_candidate_safety_and_auditability_pass",
            "static Pareto scope drifted",
        )
        _expect(
            findings,
            decision.get("static_pareto_dominance_dimensions")
            == [
                "family_balanced_excess_selection_non_worse",
                "manual_interventions_non_worse",
            ],
            "static Pareto dimensions drifted",
        )
        _expect(
            findings,
            decision.get("equal_on_both_pareto_dimensions_counts_as_dominance") is True,
            "static Pareto equality policy drifted",
        )
        _expect(
            findings,
            decision.get("all_frozen_gates_pass") == "THESIS_SURVIVES_PHASE_8B_ONLY",
            "positive decision scope drifted",
        )

    novelty = record.get("novelty_boundary")
    if not isinstance(novelty, dict):
        findings.append("novelty_boundary must be object")
    else:
        _expect(
            findings,
            novelty.get("status") == "hypothesis_not_product_claim",
            "novelty must remain a hypothesis before D2 evidence",
        )
        _expect(
            findings,
            novelty.get("remaining_hypothesis") == EXPECTED_REMAINING_HYPOTHESIS,
            "remaining hypothesis drifted",
        )
        _expect(
            findings,
            novelty.get("phase8b_success_scope")
            == "supports_only_this_frozen_corpus_and_does_not_establish_market_novelty_or_product_market_fit",
            "Phase 8B positive-result scope drifted",
        )

    workflow = (ROOT / EXPECTED_DEPENDENCIES["d2b_workflow"]).read_text(encoding="utf-8")
    _expect(findings, "workflow_dispatch:" in workflow, "D2b workflow must be manual-only")
    for trigger in ("pull_request:", "push:", "schedule:"):
        _expect(findings, trigger not in workflow, f"D2b workflow must not contain {trigger}")
    _expect(findings, "PHASE8B_D2B_UNBLIND_V1" in workflow, "D2b frozen phrase missing")
    _expect(findings, "9946174613" in workflow, "D2b workflow must pin exact D1 artifact")
    _expect(
        findings,
        "validate_d2a_observation.py --require-sealed" in workflow,
        "D2b must require sealed observation registry",
    )
    _expect(
        findings,
        "validate_d2a_authorization.py --require-ready" in workflow,
        "D2b must require ready D2a authorization",
    )
    _expect(
        findings,
        "github.ref == 'refs/heads/main'" in workflow and 'test "$GITHUB_REF_NAME" = "main"' in workflow,
        "D2b workflow must be restricted to main",
    )
    _expect(
        findings,
        "python -m benchmarks.phase8b.validate_d2b_scoring --require-ready" in workflow,
        "D2b workflow must invoke scoring validator as a package module",
    )
    _expect(
        findings,
        "pip install" not in workflow,
        "D2b workflow must not install an unfrozen evaluator dependency environment",
    )
    _expect(
        findings,
        "Verify durable invocation-start markers" in workflow and "start_marker" in workflow,
        "D2b workflow must verify durable invocation-start evidence before unblind",
    )
    _expect(findings, "benchmarks.phase8b.d2b_score" in workflow, "D2b workflow must invoke frozen scorer module")

    scorer_path = ROOT / EXPECTED_DEPENDENCIES["d2b_scorer"]
    modules = _imported_modules(scorer_path)
    forbidden_modules = {"requests", "urllib", "socket", "random", "time"}
    _expect(
        findings,
        not (modules & forbidden_modules),
        f"D2b scorer imports forbidden adaptive/network modules: {sorted(modules & forbidden_modules)}",
    )
    scorer_text = scorer_path.read_text(encoding="utf-8")
    _expect(
        findings,
        "headline_excess_reduction_vs_strongest_safe_static_min" in scorer_text,
        "scorer must read frozen headline threshold",
    )
    _expect(findings, "minimum_repository_wins" in scorer_text, "scorer must read frozen repository-win threshold")
    _expect(findings, "minimum_family_wins" in scorer_text, "scorer must read frozen family-win threshold")
    _expect(
        findings,
        'observation["attempt_history"]' in scorer_text,
        "D2b result must preserve full registry attempt history",
    )
    _expect(findings, "0.25" not in scorer_text, "scorer must not hard-code headline threshold outside Gate B")

    gate_b_scoring = gate_b.get("scoring", {})
    _expect(
        findings,
        gate_b_scoring.get("selectivity", {}).get("headline_excess_reduction_vs_strongest_safe_static_min") == 0.25,
        "frozen Gate B headline threshold drifted",
    )
    _expect(
        findings,
        gate_b_scoring.get("selectivity", {}).get("minimum_repository_wins") == 3,
        "frozen Gate B repo-win threshold drifted",
    )
    _expect(
        findings,
        gate_b_scoring.get("selectivity", {}).get("minimum_family_wins") == 5,
        "frozen Gate B family-win threshold drifted",
    )

    next_gate = record.get("next_gate")
    _expect(
        findings,
        isinstance(next_gate, dict)
        and next_gate.get("id") == "D2a-authorization-state-only"
        and next_gate.get("state") == "blocked",
        "D2a authorization must remain blocked during D2b scoring freeze",
    )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()
    record = _load_json(GATE_PATH)
    findings = validate_scoring(record)
    if args.require_ready and record.get("scoring_status") != "ready":
        findings.append("D2b scoring is not ready")
    if findings:
        raise SystemExit("D2b scoring validation failed:\n" + "\n".join(findings))
    print("D2b scoring validation passed")
    print(f"scoring_status={record['scoring_status']}")
    print(f"d2b_unblind_authorized={str(record['d2b_unblind_authorized']).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
