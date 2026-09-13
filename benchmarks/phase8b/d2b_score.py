from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from collections import defaultdict
from pathlib import Path
from statistics import fmean
from typing import Any

from benchmarks.phase8b.d2a_seal_outputs import extract_verified_artifact
from benchmarks.phase8b.harness import derive_ground_truth
from benchmarks.phase8b.materialize_gate_d_inputs import MANIFEST_NAME
from benchmarks.phase8b.methods import load_rules, run_method
from benchmarks.phase8b.validate_gate_d_inputs import validate_manifest

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
CORPUS_PATH = PHASE / "corpus.json"
GATE_B_PATH = PHASE / "gate_b.json"
GATE_D_PATH = PHASE / "gate_d.json"
OBSERVATION_PATH = PHASE / "gate_d2a_observation.json"
STATIC_METHODS = ("static_component_v1", "path_rules_v1", "lexical_surface_v1")
ALL_BASELINES = ("full_suite", *STATIC_METHODS, "proofdiff_v0_1_0")
CANDIDATE_ID = "minimal_big_v1"
RUNNER_ID = "phase8b_d2_blind_runner_v1"
START_MARKER_REF_PREFIX = "refs/tags/phase8b-d2a-start-v1/"
EXPECTED_CANDIDATE_RESULT_KEYS = {
    "graph_digest",
    "reasons",
    "review",
    "selected_ids",
    "selected_proofs",
    "skip_proofs",
}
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
RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_blob_sha(path: Path) -> str:
    raw = path.read_bytes()
    return hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()


def _artifact_start_markers(attempt: dict[str, Any]) -> list[dict[str, Any]]:
    attempt_id = attempt.get("attempt_id")
    if not isinstance(attempt_id, str) or not attempt_id:
        raise ValueError("D2a attempt ID missing")

    invocations = attempt.get("invocations")
    if not isinstance(invocations, list) or not invocations:
        raise ValueError("D2a sealed artifact invocation ledger missing")

    result: list[dict[str, Any]] = []
    for expected_sequence, invocation in enumerate(invocations, start=1):
        if not isinstance(invocation, dict):
            raise ValueError("D2a invocation ledger entry must be object")
        if invocation.get("sequence") != expected_sequence:
            raise ValueError("D2a invocation sequence drifted")
        if invocation.get("status") != "completed":
            raise ValueError("sealed D2a invocation must be completed")

        expected_ref = f"{START_MARKER_REF_PREFIX}{attempt_id}/{expected_sequence:03d}"
        marker_ref = invocation.get("start_marker_ref")
        if marker_ref != expected_ref:
            raise ValueError("D2a invocation start-marker ref drifted")

        payload_relpath = invocation.get("payload_relpath")
        input_sha256 = invocation.get("input_sha256")
        if not isinstance(payload_relpath, str) or not payload_relpath:
            raise ValueError("D2a invocation payload path missing")
        if not isinstance(input_sha256, str) or len(input_sha256) != 64:
            raise ValueError("D2a invocation input digest invalid")

        result.append(
            {
                "ref": marker_ref,
                "sequence": expected_sequence,
                "payload_relpath": payload_relpath,
                "input_sha256": input_sha256,
            }
        )
    return result


def _safe_ratio_reduction(candidate: float, baseline: float) -> float:
    if baseline <= 0:
        return 0.0
    return 1.0 - (candidate / baseline)


def _mean(values: list[float]) -> float:
    return fmean(values) if values else 0.0


def _headline(row: dict[str, Any]) -> bool:
    return row.get("arm") == "historical" and row.get("eligibility") == "qualified"


def _risk_at_least(value: str, threshold: str) -> bool:
    return RISK_RANK.get(value, 0) >= RISK_RANK[threshold]


def _manual_interventions(method_id: str, rules: dict[str, Any]) -> int:
    component = sum(len(entries) for entries in rules.get("component_rules", {}).values() if isinstance(entries, list))
    path = sum(len(entries) for entries in rules.get("path_rules", {}).values() if isinstance(entries, list))
    costs = {
        "full_suite": 0,
        "static_component_v1": component,
        "path_rules_v1": path,
        "lexical_surface_v1": component + path,
        "proofdiff_v0_1_0": path,
        CANDIDATE_ID: 0,
    }
    try:
        return costs[method_id]
    except KeyError as exc:
        raise ValueError(f"unknown maintenance accounting method: {method_id}") from exc


def _validate_candidate_output(
    output: dict[str, Any],
    *,
    raw: bytes,
    row: dict[str, Any],
    payload: dict[str, Any],
    expected_candidate_blob: str,
    required_skip_fields: set[str],
) -> dict[str, Any]:
    payload_name = str(row["payload_relpath"])
    if set(output) != EXPECTED_OUTPUT_KEYS:
        raise ValueError(f"{payload_name}: candidate output top-level key set drifted")
    if output.get("schema_version") != "1.0":
        raise ValueError(f"{payload_name}: output schema drifted")
    if output.get("runner_id") != RUNNER_ID:
        raise ValueError(f"{payload_name}: runner identity drifted")
    if output.get("candidate_id") != CANDIDATE_ID:
        raise ValueError(f"{payload_name}: candidate id drifted")
    if output.get("candidate_blob_sha") != expected_candidate_blob:
        raise ValueError(f"{payload_name}: candidate blob drifted")
    if output.get("input_sha256") != row.get("candidate_payload_digest"):
        raise ValueError(f"{payload_name}: input commitment mismatch")
    for field, payload_field in (("repo", "repo"), ("base_sha", "base_sha"), ("head_sha", "head_sha")):
        if output.get(field) != payload.get(payload_field):
            raise ValueError(f"{payload_name}: {field} mismatch")
    if output.get("derived_changed_paths") != row.get("changed_paths"):
        raise ValueError(f"{payload_name}: changed-path derivation mismatch")
    parsed = json.loads(raw)
    if _canonical_bytes(parsed) != raw:
        raise ValueError(f"{payload_name}: candidate output is not canonical JSON")

    result = output.get("candidate_result")
    if not isinstance(result, dict) or set(result) != EXPECTED_CANDIDATE_RESULT_KEYS:
        raise ValueError(f"{payload_name}: candidate result key set drifted")
    selected = result.get("selected_ids")
    if not isinstance(selected, list) or any(not isinstance(item, str) for item in selected):
        raise ValueError(f"{payload_name}: selected_ids must be strings")
    if selected != sorted(set(selected)):
        raise ValueError(f"{payload_name}: selected_ids must be sorted and unique")
    if not isinstance(result.get("review"), bool):
        raise ValueError(f"{payload_name}: review must be boolean")
    if not isinstance(result.get("reasons"), list) or any(not isinstance(item, str) for item in result["reasons"]):
        raise ValueError(f"{payload_name}: reasons must be strings")
    if not isinstance(result.get("graph_digest"), str) or len(result["graph_digest"]) != 64:
        raise ValueError(f"{payload_name}: graph_digest invalid")

    catalog = payload.get("behavior_catalog")
    if not isinstance(catalog, list):
        raise ValueError(f"{payload_name}: behavior catalog missing")
    universe = {
        str(item["behavior_id"])
        for item in catalog
        if isinstance(item, dict) and isinstance(item.get("behavior_id"), str)
    }
    if set(selected) - universe:
        raise ValueError(f"{payload_name}: selected IDs outside behavior catalog")

    selected_proofs = result.get("selected_proofs")
    skip_proofs = result.get("skip_proofs")
    if not isinstance(selected_proofs, dict) or set(selected_proofs) != set(selected):
        raise ValueError(f"{payload_name}: selected proof key set mismatch")
    expected_skips = universe - set(selected)
    if not isinstance(skip_proofs, dict) or set(skip_proofs) != expected_skips:
        raise ValueError(f"{payload_name}: skip proof key set mismatch")

    complete_skips = 0
    for behavior_id, proof in skip_proofs.items():
        if not isinstance(proof, dict):
            raise ValueError(f"{payload_name}:{behavior_id}: skip proof must be object")
        if required_skip_fields <= set(proof):
            complete_skips += 1
    return {
        "selected_ids": selected,
        "review": result["review"],
        "skip_total": len(expected_skips),
        "skip_complete": complete_skips,
        "raw_result": result,
    }


def load_and_validate_sealed_outputs(
    *,
    d1_bundle: Path,
    d2a_bundle: Path,
    expected_candidate_blob: str,
    required_skip_fields: set[str],
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, Any]]:
    manifest = _load_json(d1_bundle / MANIFEST_NAME)
    findings = validate_manifest(manifest, bundle_dir=d1_bundle)
    if findings:
        raise ValueError("D1 validation failed before D2b: " + "; ".join(findings))

    attempt = _load_json(d2a_bundle / "attempt.json")
    commitment = _load_json(d2a_bundle / "output_commitment.json")
    if attempt.get("status") != "sealed":
        raise ValueError("D2a attempt is not sealed")
    artifact_start_markers = _artifact_start_markers(attempt)
    if attempt.get("output_commitment_digest") != commitment.get("commitment_digest"):
        raise ValueError("D2a attempt/commitment digest mismatch")
    if commitment.get("input_manifest_digest") != manifest.get("input_manifest_digest"):
        raise ValueError("D2a commitment points to different D1 manifest")
    if commitment.get("candidate_payload_bundle_digest") != manifest.get("candidate_payload_bundle_digest"):
        raise ValueError("D2a commitment points to different candidate payload bundle")

    rows = manifest.get("rows")
    outputs = commitment.get("outputs")
    if not isinstance(rows, list) or not isinstance(outputs, list):
        raise ValueError("D1/D2a closed sets missing")
    if len(rows) != 46 or sum(1 for row in rows if isinstance(row, dict) and _headline(row)) != 40:
        raise ValueError("frozen D2 experimental-unit cardinality drifted")
    row_by_payload = {
        str(row["payload_relpath"]): row
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("payload_relpath"), str)
    }
    if len(row_by_payload) != len(rows):
        raise ValueError("D1 payload paths are not unique")
    output_by_payload = {
        str(item["payload_relpath"]): item
        for item in outputs
        if isinstance(item, dict) and isinstance(item.get("payload_relpath"), str)
    }
    if len(output_by_payload) != len(outputs) or set(output_by_payload) != set(row_by_payload):
        raise ValueError("D2a output closed set does not exactly equal D1 payload set")
    if commitment.get("output_count") != len(rows):
        raise ValueError("D2a output count does not equal D1 case-direction count")
    if commitment.get("output_bundle_digest") != _sha256(_canonical_bytes(outputs)):
        raise ValueError("D2a output bundle digest mismatch")
    core = {
        "schema_version": commitment.get("schema_version"),
        "attempt_id": commitment.get("attempt_id"),
        "input_manifest_digest": commitment.get("input_manifest_digest"),
        "candidate_payload_bundle_digest": commitment.get("candidate_payload_bundle_digest"),
        "output_count": commitment.get("output_count"),
        "outputs": outputs,
    }
    if commitment.get("commitment_digest") != _sha256(_canonical_bytes(core)):
        raise ValueError("D2a commitment digest mismatch")

    payloads: dict[str, dict[str, Any]] = {}
    candidate: dict[str, dict[str, Any]] = {}
    for payload_relpath in sorted(row_by_payload):
        row = row_by_payload[payload_relpath]
        input_raw = (d1_bundle / payload_relpath).read_bytes()
        if _sha256(input_raw) != row.get("candidate_payload_digest"):
            raise ValueError(f"{payload_relpath}: D1 payload bytes drifted")
        payload = json.loads(input_raw)
        if not isinstance(payload, dict) or _canonical_bytes(payload) != input_raw:
            raise ValueError(f"{payload_relpath}: D1 payload is not canonical JSON")
        payloads[payload_relpath] = payload

        item = output_by_payload[payload_relpath]
        output_relpath = item.get("output_relpath")
        if not isinstance(output_relpath, str):
            raise ValueError(f"{payload_relpath}: D2a output path missing")
        output_raw = (d2a_bundle / output_relpath).read_bytes()
        if _sha256(output_raw) != item.get("output_sha256") or len(output_raw) != item.get("output_bytes"):
            raise ValueError(f"{payload_relpath}: D2a output file commitment mismatch")
        output = json.loads(output_raw)
        if not isinstance(output, dict):
            raise ValueError(f"{payload_relpath}: D2a output must be object")
        candidate[payload_relpath] = _validate_candidate_output(
            output,
            raw=output_raw,
            row=row,
            payload=payload,
            expected_candidate_blob=expected_candidate_blob,
            required_skip_fields=required_skip_fields,
        )
    return (
        manifest,
        payloads,
        candidate,
        {
            "attempt": attempt,
            "commitment": commitment,
            "start_markers": artifact_start_markers,
        },
    )


def _ground_truth_by_case(corpus: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = derive_ground_truth(corpus)
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        case_id = row.get("case_id")
        if not isinstance(case_id, str) or case_id in result:
            raise ValueError("ground truth case IDs must be unique strings")
        result[case_id] = row
    return result


def _score_one(
    *,
    selected_ids: list[str],
    review: bool,
    ground_truth_ids: set[str],
    criticality: str,
) -> dict[str, Any]:
    selected = set(selected_ids)
    missed = ground_truth_ids - selected
    excess = selected - ground_truth_ids
    critical_occurrences = len(ground_truth_ids) if criticality == "critical" else 0
    high_critical_occurrences = len(ground_truth_ids) if _risk_at_least(criticality, "high") else 0
    critical_hits = len(ground_truth_ids & selected) if criticality == "critical" else 0
    high_critical_hits = len(ground_truth_ids & selected) if _risk_at_least(criticality, "high") else 0
    false_safe_critical = len(missed) if criticality == "critical" and not review else 0
    return {
        "selected_count": len(selected),
        "ground_truth_count": len(ground_truth_ids),
        "excess_selection": len(excess),
        "missed_ground_truth_ids": sorted(missed),
        "excess_selected_ids": sorted(excess),
        "critical_occurrences": critical_occurrences,
        "critical_hits": critical_hits,
        "high_critical_occurrences": high_critical_occurrences,
        "high_critical_hits": high_critical_hits,
        "false_safe_critical": false_safe_critical,
        "review": review,
    }


def _aggregate_method(
    method_id: str,
    unit_scores: list[dict[str, Any]],
    *,
    rules: dict[str, Any],
) -> dict[str, Any]:
    headline = [item for item in unit_scores if item["headline"]]
    by_family: dict[str, list[float]] = defaultdict(list)
    by_repo: dict[str, list[float]] = defaultdict(list)
    for item in headline:
        by_family[item["family_id"]].append(float(item["score"]["excess_selection"]))
        by_repo[item["repo"]].append(float(item["score"]["excess_selection"]))

    family_excess = {key: _mean(values) for key, values in sorted(by_family.items())}
    repo_excess = {key: _mean(values) for key, values in sorted(by_repo.items())}
    critical_total = sum(item["score"]["critical_occurrences"] for item in headline)
    critical_hits = sum(item["score"]["critical_hits"] for item in headline)
    high_critical_total = sum(item["score"]["high_critical_occurrences"] for item in headline)
    high_critical_hits = sum(item["score"]["high_critical_hits"] for item in headline)
    false_safe = sum(item["score"]["false_safe_critical"] for item in headline)
    return {
        "headline_unit_count": len(headline),
        "control_unit_count": len(unit_scores) - len(headline),
        "family_excess_selection": family_excess,
        "family_balanced_excess_selection": _mean(list(family_excess.values())),
        "repository_excess_selection": repo_excess,
        "critical_recall": (critical_hits / critical_total) if critical_total else 1.0,
        "high_critical_recall": (high_critical_hits / high_critical_total) if high_critical_total else 1.0,
        "false_safe_critical": false_safe,
        "review_units": sum(1 for item in headline if item["score"]["review"]),
        "manual_interventions": _manual_interventions(method_id, rules),
    }


def _strongest_safe_static(aggregates: dict[str, dict[str, Any]]) -> str:
    eligible = [
        method_id
        for method_id in STATIC_METHODS
        if aggregates[method_id]["false_safe_critical"] == 0 and aggregates[method_id]["critical_recall"] >= 1.0
    ]
    if not eligible:
        raise ValueError("no safe static comparator satisfies frozen eligibility")
    return min(
        eligible,
        key=lambda method_id: (
            aggregates[method_id]["family_balanced_excess_selection"],
            aggregates[method_id]["manual_interventions"],
            method_id,
        ),
    )


def _candidate_auditability(candidate_units: list[dict[str, Any]]) -> dict[str, Any]:
    headline = [item for item in candidate_units if item["headline"]]
    total = sum(item["skip_total"] for item in headline)
    complete = sum(item["skip_complete"] for item in headline)
    return {
        "headline_skip_proofs_total": total,
        "headline_skip_proofs_complete": complete,
        "skip_proof_completeness": (complete / total) if total else 1.0,
    }


def score_experiment(
    *,
    manifest: dict[str, Any],
    payloads: dict[str, dict[str, Any]],
    candidate: dict[str, dict[str, Any]],
    corpus: dict[str, Any],
    gate_b: dict[str, Any],
    gate_d: dict[str, Any],
    rules: dict[str, Any],
    observation: dict[str, Any],
    d2a_meta: dict[str, Any],
) -> dict[str, Any]:
    truth = _ground_truth_by_case(corpus)
    rows = manifest["rows"]
    baseline_raw: dict[str, list[dict[str, Any]]] = {method_id: [] for method_id in ALL_BASELINES}
    baseline_scores: dict[str, list[dict[str, Any]]] = {method_id: [] for method_id in ALL_BASELINES}
    candidate_units: list[dict[str, Any]] = []

    for row in sorted(rows, key=lambda item: (str(item["run_key"]), str(item["direction"]))):
        payload_relpath = str(row["payload_relpath"])
        case_id = str(row["case_id"])
        gt = truth.get(case_id)
        if gt is None:
            raise ValueError(f"missing evaluator ground truth for {case_id}")
        ground_truth_ids = set(str(item) for item in gt["behavior_ids"])
        payload = payloads[payload_relpath]
        behaviors = payload["behavior_catalog"]
        changed_paths = list(row["changed_paths"])
        common = {
            "case_id": case_id,
            "run_key": row["run_key"],
            "direction": row["direction"],
            "repo": row["repo"],
            "family_id": row["family_id"],
            "arm": row["arm"],
            "eligibility": row["eligibility"],
            "headline": _headline(row),
            "criticality": str(gt["criticality"]),
            "ground_truth_behavior_ids": sorted(ground_truth_ids),
        }

        for method_id in ALL_BASELINES:
            result = run_method(
                method_id,
                repo=str(row["repo"]),
                changed_paths=changed_paths,
                behaviors=behaviors,
                rules=rules,
            )
            baseline_raw[method_id].append({**common, "method_id": method_id, "result": result.to_dict()})
            baseline_scores[method_id].append(
                {
                    **common,
                    "method_id": method_id,
                    "score": _score_one(
                        selected_ids=list(result.selected_ids),
                        review=result.review,
                        ground_truth_ids=ground_truth_ids,
                        criticality=str(gt["criticality"]),
                    ),
                }
            )

        observed = candidate[payload_relpath]
        candidate_units.append(
            {
                **common,
                "method_id": CANDIDATE_ID,
                "score": _score_one(
                    selected_ids=list(observed["selected_ids"]),
                    review=bool(observed["review"]),
                    ground_truth_ids=ground_truth_ids,
                    criticality=str(gt["criticality"]),
                ),
                "skip_total": observed["skip_total"],
                "skip_complete": observed["skip_complete"],
                "candidate_result": observed["raw_result"],
            }
        )

    aggregates = {
        method_id: _aggregate_method(method_id, scores, rules=rules) for method_id, scores in baseline_scores.items()
    }
    aggregates[CANDIDATE_ID] = _aggregate_method(CANDIDATE_ID, candidate_units, rules=rules)
    strongest = _strongest_safe_static(aggregates)
    static = aggregates[strongest]
    big = aggregates[CANDIDATE_ID]
    audit = _candidate_auditability(candidate_units)

    selectivity = gate_b["scoring"]["selectivity"]
    safety = gate_b["scoring"]["safety"]
    audit_policy = gate_b["scoring"]["auditability"]
    maintenance_policy = gate_b["maintenance_ledger"]

    headline_reduction = _safe_ratio_reduction(
        big["family_balanced_excess_selection"], static["family_balanced_excess_selection"]
    )
    repo_threshold = float(selectivity["repository_win_excess_reduction_min"])
    repository_reductions: dict[str, float] = {}
    repository_wins: list[str] = []
    for repo in sorted(static["repository_excess_selection"]):
        baseline_value = float(static["repository_excess_selection"][repo])
        candidate_value = float(big["repository_excess_selection"].get(repo, 0.0))
        reduction = _safe_ratio_reduction(candidate_value, baseline_value)
        repository_reductions[repo] = reduction
        if baseline_value > 0 and reduction >= repo_threshold:
            repository_wins.append(repo)
    family_wins = [
        family
        for family, baseline_value in sorted(static["family_excess_selection"].items())
        if float(big["family_excess_selection"].get(family, 0.0)) < float(baseline_value)
    ]

    safety_pass = (
        big["false_safe_critical"] <= int(safety["false_safe_critical_max"])
        and big["critical_recall"] >= float(safety["critical_recall_min"])
        and (big["high_critical_recall"] - static["high_critical_recall"])
        >= float(safety["high_critical_recall_delta_vs_strongest_safe_static_min"])
    )
    auditability_pass = audit["skip_proof_completeness"] >= float(audit_policy["skip_proof_completeness_min"])
    differentiation_pass = (
        headline_reduction >= float(selectivity["headline_excess_reduction_vs_strongest_safe_static_min"])
        and len(repository_wins) >= int(selectivity["minimum_repository_wins"])
        and len(family_wins) >= int(selectivity["minimum_family_wins"])
    )
    candidate_manual = int(big["manual_interventions"])
    static_manual = int(static["manual_interventions"])
    maintenance_pass = candidate_manual <= static_manual
    if static_manual > 0:
        maintenance_ratio: float | None = candidate_manual / static_manual
    elif candidate_manual == 0:
        maintenance_ratio = 1.0
    else:
        maintenance_ratio = None
    if maintenance_ratio is not None:
        maintenance_pass = maintenance_pass and maintenance_ratio <= float(
            maintenance_policy["candidate_vs_strongest_safe_static_max_ratio"]
        )

    static_pareto_dominance = (
        float(static["family_balanced_excess_selection"]) <= float(big["family_balanced_excess_selection"])
        and static_manual <= candidate_manual
    )

    if not safety_pass:
        final_decision = "KILL_OR_NARROW_BIG"
    elif not auditability_pass:
        final_decision = "FAIL_AUDITABILITY_GATE"
    elif static_pareto_dominance:
        final_decision = "KILL_OR_NARROW_BIG"
    elif not differentiation_pass or not maintenance_pass:
        final_decision = "NO_DIFFERENTIATION_CLAIM"
    else:
        final_decision = "THESIS_SURVIVES_PHASE_8B_ONLY"

    observed = observation["observed_execution"]
    result = {
        "schema_version": "1.0",
        "phase": "8B",
        "gate": "D",
        "subgate": "D2b",
        "protocol_blob_sha": _git_blob_sha(GATE_D_PATH),
        "candidate_blob_sha": gate_d["frozen_inputs"]["candidate"]["git_blob_sha"],
        "corpus_blob_sha": _git_blob_sha(CORPUS_PATH),
        "gate_b_blob_sha": _git_blob_sha(GATE_B_PATH),
        "input_manifest_digest": manifest["input_manifest_digest"],
        "started_at": observed["started_at"],
        "completed_at": observed["completed_at"],
        "attempt_history": observation["attempt_history"],
        "d2a_output_commitment": d2a_meta["commitment"],
        "per_case_direction_candidate_outputs": candidate_units,
        "per_method_raw_outputs": baseline_raw,
        "per_case_direction_scores": {**baseline_scores, CANDIDATE_ID: candidate_units},
        "aggregate_scores": {
            "methods": aggregates,
            "candidate_auditability": audit,
            "headline_excess_reduction_vs_strongest_safe_static": headline_reduction,
            "repository_reductions_vs_strongest_safe_static": repository_reductions,
            "repository_wins": repository_wins,
            "family_wins": family_wins,
            "maintenance_ratio_vs_strongest_safe_static": maintenance_ratio,
        },
        "strongest_safe_static_method": strongest,
        "gate_results": {
            "protocol_integrity": "PASS",
            "safety_gate": "PASS" if safety_pass else "FAIL",
            "auditability_gate": "PASS" if auditability_pass else "FAIL",
            "static_pareto_dominance": static_pareto_dominance,
            "differentiation_gate": "PASS" if differentiation_pass else "FAIL",
            "maintenance_gate": "PASS" if maintenance_pass else "FAIL",
            "commercial_interpretation": "phase8b_only_no_market_claim",
        },
        "final_phase8b_decision": final_decision,
    }
    result["result_digest"] = _sha256(_canonical_bytes(result))
    return result


def score_archives(
    *,
    d1_archive: Path,
    d1_sha256: str,
    d2a_archive: Path,
    d2a_sha256: str,
) -> dict[str, Any]:
    corpus = _load_json(CORPUS_PATH)
    gate_b = _load_json(GATE_B_PATH)
    gate_d = _load_json(GATE_D_PATH)
    observation = _load_json(OBSERVATION_PATH)
    if observation.get("observation_status") != "sealed":
        raise ValueError("D2b unblind is forbidden until D2a observation registry is sealed")
    required_skip_fields = set(gate_b["scoring"]["auditability"]["required_skip_proof_fields"])
    expected_candidate_blob = str(gate_d["frozen_inputs"]["candidate"]["git_blob_sha"])
    with tempfile.TemporaryDirectory(prefix="proofdiff-d2b-") as temp:
        root = Path(temp)
        d1_bundle = root / "d1"
        d2a_bundle = root / "d2a"
        extract_verified_artifact(archive=d1_archive, destination=d1_bundle, expected_sha256=d1_sha256)
        extract_verified_artifact(archive=d2a_archive, destination=d2a_bundle, expected_sha256=d2a_sha256)
        manifest, payloads, candidate, d2a_meta = load_and_validate_sealed_outputs(
            d1_bundle=d1_bundle,
            d2a_bundle=d2a_bundle,
            expected_candidate_blob=expected_candidate_blob,
            required_skip_fields=required_skip_fields,
        )
        observed = observation["observed_execution"]
        commitment = d2a_meta["commitment"]
        for field in ("output_count", "output_bundle_digest", "commitment_digest"):
            if observed.get(field) != commitment.get(field):
                raise ValueError(f"D2a observation registry {field} does not match sealed artifact")

        history = observation.get("attempt_history")
        if not isinstance(history, list) or not history:
            raise ValueError("sealed D2a observation registry requires append-only attempt history")
        terminal = history[-1]
        attempt = d2a_meta["attempt"]
        if not isinstance(terminal, dict) or terminal.get("state") != "sealed":
            raise ValueError("D2a observation history does not end in sealed attempt")
        if terminal.get("attempt_id") != attempt.get("attempt_id"):
            raise ValueError("D2a terminal attempt identity does not match sealed artifact")
        invocations = attempt.get("invocations")
        completed_outputs = attempt.get("completed_outputs")
        if not isinstance(invocations, list) or not isinstance(completed_outputs, list):
            raise ValueError("D2a sealed artifact attempt ledger missing")
        if terminal.get("candidate_invocation_count_started") != len(invocations):
            raise ValueError("D2a terminal started-invocation count does not match sealed artifact")
        registry_start_markers = terminal.get("start_markers")
        if registry_start_markers != d2a_meta["start_markers"]:
            raise ValueError("D2a terminal durable start-marker evidence does not match sealed artifact")
        if terminal.get("completed_output_count") != len(completed_outputs):
            raise ValueError("D2a terminal completed-output count does not match sealed artifact")

        return score_experiment(
            manifest=manifest,
            payloads=payloads,
            candidate=candidate,
            corpus=corpus,
            gate_b=gate_b,
            gate_d=gate_d,
            rules=load_rules(),
            observation=observation,
            d2a_meta=d2a_meta,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Score sealed Phase 8B D2a outputs against frozen Gate B.")
    parser.add_argument("--d1-artifact-zip", type=Path, required=True)
    parser.add_argument("--d1-sha256", required=True)
    parser.add_argument("--d2a-artifact-zip", type=Path, required=True)
    parser.add_argument("--d2a-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = score_archives(
        d1_archive=args.d1_artifact_zip,
        d1_sha256=args.d1_sha256,
        d2a_archive=args.d2a_artifact_zip,
        d2a_sha256=args.d2a_sha256,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"strongest_safe_static_method={result['strongest_safe_static_method']}")
    print(f"final_phase8b_decision={result['final_phase8b_decision']}")
    print(f"result_digest={result['result_digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
