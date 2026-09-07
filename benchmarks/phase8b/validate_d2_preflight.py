from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
from typing import Any

from benchmarks.phase8b import d2_blind_runner as d2

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
PREFLIGHT_PATH = PHASE / "gate_d2_preflight.json"
GATE_D1_PATH = PHASE / "gate_d1.json"
CANDIDATE_PATH = PHASE / "big_candidate.py"
RUNNER_PATH = PHASE / "d2_blind_runner.py"

EXPECTED_OUTPUT_KEYS = {
    "schema_version",
    "runner_id",
    "candidate_id",
    "candidate_blob_sha",
    "input_sha256",
    "repo",
    "base_sha",
    "head_sha",
    "derived_changed_paths",
    "candidate_result",
}
EXPECTED_RESULT_KEYS = {
    "selected_ids",
    "review",
    "reasons",
    "graph_digest",
    "selected_proofs",
    "skip_proofs",
}
ALLOWED_CANDIDATE_IMPORT_ROOTS = {
    "__future__",
    "ast",
    "collections",
    "dataclasses",
    "hashlib",
    "json",
    "pathlib",
    "re",
    "typing",
}
FORBIDDEN_CANDIDATE_CALLS = {"open", "eval", "exec", "compile", "input"}
FORBIDDEN_RUNNER_IMPORT_FRAGMENTS = {
    "corpus",
    "gate_b",
    "gate_d",
    "gate_d1",
    "harness",
    "methods",
    "ground_truth",
}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _git_blob_sha(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def _expect(findings: list[str], condition: bool, message: str) -> None:
    if not condition:
        findings.append(message)


def _import_roots_and_named_calls(path: Path) -> tuple[set[str], set[str], set[str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    import_roots: set[str] = set()
    modules: set[str] = set()
    calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
                import_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            import_roots.add(node.module.split(".", 1)[0])
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            calls.add(node.func.id)
    return import_roots, modules, calls


def validate_preflight(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    gate_d1 = _load_json(GATE_D1_PATH)

    _expect(findings, record.get("schema_version") == "1.0", "schema_version must be 1.0")
    _expect(findings, record.get("phase") == "8B", "phase must be 8B")
    _expect(findings, record.get("gate") == "D", "gate must be D")
    _expect(findings, record.get("subgate") == "D2-preflight", "subgate must be D2-preflight")
    _expect(findings, record.get("preflight_status") in {"draft", "ready"}, "preflight_status must be draft or ready")
    _expect(
        findings,
        record.get("historical_candidate_observation_state") == "unobserved",
        "D2 preflight must remain historically unobserved",
    )
    _expect(
        findings,
        record.get("historical_artifact_access_during_preflight") is False,
        "D2 preflight must forbid historical artifact access",
    )
    _expect(
        findings,
        record.get("historical_candidate_invocation_during_preflight") is False,
        "D2 preflight must forbid historical candidate invocation",
    )
    _expect(findings, record.get("d2_execution_authorized") is False, "D2 preflight must not authorize D2")
    _expect(
        findings,
        record.get("preflight_data_source") == "synthetic_only",
        "D2 preflight data source must be synthetic-only",
    )

    _expect(findings, gate_d1.get("freeze_status") == "frozen", "Gate D1 must remain frozen")
    _expect(
        findings,
        gate_d1.get("historical_candidate_observation_state_at_freeze") == "unobserved",
        "Gate D1 observation state drifted",
    )
    _expect(findings, gate_d1.get("d2_execution_authorized") is False, "Gate D1 must still withhold D2 authorization")

    dependencies = record.get("frozen_dependencies")
    if not isinstance(dependencies, dict):
        return [*findings, "frozen_dependencies must be an object"]
    _expect(findings, set(dependencies) == {"gate_d1", "candidate", "blind_runner"}, "frozen dependency set drifted")

    expected_paths = {
        "gate_d1": GATE_D1_PATH,
        "candidate": CANDIDATE_PATH,
        "blind_runner": RUNNER_PATH,
    }
    for name, path in expected_paths.items():
        item = dependencies.get(name)
        if not isinstance(item, dict):
            findings.append(f"missing frozen dependency: {name}")
            continue
        _expect(findings, item.get("path") == str(path.relative_to(ROOT)), f"{name}: path drifted")
        expected_blob = item.get("git_blob_sha")
        _expect(
            findings,
            isinstance(expected_blob, str) and len(expected_blob) == 40 and _git_blob_sha(path) == expected_blob,
            f"{name}: Git blob identity drifted",
        )

    candidate_record = dependencies.get("candidate", {})
    runner_record = dependencies.get("blind_runner", {})
    d1_candidate = gate_d1.get("frozen_repository_blobs", {}).get("candidate", {})
    _expect(
        findings,
        isinstance(candidate_record, dict)
        and candidate_record.get("id") == d1_candidate.get("id") == d2.CANDIDATE_ID == "minimal_big_v1",
        "candidate ID no longer matches frozen D1",
    )
    _expect(
        findings,
        isinstance(candidate_record, dict) and candidate_record.get("git_blob_sha") == d1_candidate.get("git_blob_sha"),
        "candidate blob no longer matches frozen D1",
    )
    _expect(
        findings,
        isinstance(runner_record, dict) and runner_record.get("id") == d2.RUNNER_ID,
        "blind runner ID drifted",
    )

    contract = record.get("blind_candidate_contract")
    if not isinstance(contract, dict):
        findings.append("blind_candidate_contract must be an object")
    else:
        _expect(
            findings,
            set(contract.get("candidate_visible_input_keys", [])) == d2.PAYLOAD_KEYS,
            "candidate-visible input key set drifted",
        )
        _expect(
            findings,
            contract.get("calibration_freshness") == d2.CALIBRATION_STATE == "not_yet_calibrated",
            "cold-start calibration contract drifted",
        )
        for field in (
            "candidate_network_access",
            "candidate_filesystem_access",
            "candidate_git_metadata_access",
            "candidate_evaluator_metadata_access",
            "ground_truth_visible",
            "case_id_visible",
            "family_id_visible",
            "partial_aggregate_results_visible",
        ):
            _expect(findings, contract.get(field) is False, f"blind candidate contract must forbid {field}")

    output_contract = record.get("blind_output_contract")
    if not isinstance(output_contract, dict):
        findings.append("blind_output_contract must be an object")
    else:
        _expect(findings, output_contract.get("canonical_json") is True, "blind output must be canonical JSON")
        _expect(
            findings,
            output_contract.get("deterministic_for_identical_input") is True,
            "blind output must be deterministic for identical input",
        )
        _expect(
            findings,
            set(output_contract.get("required_top_level_keys", [])) == EXPECTED_OUTPUT_KEYS,
            "blind output top-level key contract drifted",
        )
        _expect(
            findings,
            set(output_contract.get("candidate_result_keys", [])) == EXPECTED_RESULT_KEYS,
            "candidate result key contract drifted",
        )
        _expect(
            findings, output_contract.get("evaluator_labels_forbidden") is True, "evaluator labels must be forbidden"
        )
        _expect(
            findings,
            output_contract.get("timestamps_excluded_from_deterministic_output") is True,
            "timestamps must remain outside deterministic candidate output",
        )

    separation = record.get("execution_separation")
    if not isinstance(separation, dict):
        findings.append("execution_separation must be an object")
    else:
        for field in (
            "ground_truth_unblind_before_all_outputs_sealed",
            "aggregate_scoring_during_D2a",
            "partial_result_tuning",
            "historical_output_replacement",
        ):
            _expect(findings, separation.get(field) is False, f"D2 separation must forbid {field}")

    candidate_roots, _, candidate_calls = _import_roots_and_named_calls(CANDIDATE_PATH)
    _expect(
        findings,
        candidate_roots <= ALLOWED_CANDIDATE_IMPORT_ROOTS,
        f"candidate imports non-pure modules: {sorted(candidate_roots - ALLOWED_CANDIDATE_IMPORT_ROOTS)}",
    )
    _expect(
        findings,
        not (candidate_calls & FORBIDDEN_CANDIDATE_CALLS),
        f"candidate uses forbidden dynamic/I/O calls: {sorted(candidate_calls & FORBIDDEN_CANDIDATE_CALLS)}",
    )

    _, runner_modules, _ = _import_roots_and_named_calls(RUNNER_PATH)
    leaked_runner_imports = sorted(
        module for module in runner_modules if any(fragment in module for fragment in FORBIDDEN_RUNNER_IMPORT_FRAGMENTS)
    )
    _expect(findings, not leaked_runner_imports, f"runner imports evaluator/holdout modules: {leaked_runner_imports}")
    _expect(
        findings,
        "benchmarks.phase8b.big_candidate" in runner_modules,
        "runner must invoke only the frozen BIG candidate module",
    )

    novelty = record.get("novelty_claim_boundary")
    if not isinstance(novelty, dict):
        findings.append("novelty_claim_boundary must be an object")
    else:
        _expect(
            findings,
            novelty.get("status") == "hypothesis_not_product_claim",
            "novelty must remain a hypothesis before D2 evidence",
        )

    next_gate = record.get("next_gate")
    _expect(
        findings,
        isinstance(next_gate, dict)
        and next_gate.get("id") == "D2-authorization"
        and next_gate.get("state") == "blocked",
        "D2 authorization must remain blocked during preflight",
    )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()

    record = _load_json(PREFLIGHT_PATH)
    findings = validate_preflight(record)
    if args.require_ready and record.get("preflight_status") != "ready":
        findings.append("D2 preflight is not ready")
    if findings:
        raise SystemExit("D2 preflight validation failed:\n" + "\n".join(findings))
    print("D2 blind preflight validation passed")
    print(f"preflight_status={record['preflight_status']}")
    print(f"runner_blob_sha={record['frozen_dependencies']['blind_runner']['git_blob_sha']}")
    print("historical_candidate_observation_state=unobserved")
    print("d2_execution_authorized=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
