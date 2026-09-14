from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
AUTH_PATH = PHASE / "gate_d2a_authorization.json"
D1_PATH = PHASE / "gate_d1.json"
PREFLIGHT_PATH = PHASE / "gate_d2_preflight.json"
DRAFT_AUTHORIZATION_SENTINEL = "NOT_AUTHORIZED"
AUTHORIZATION_IDENTIFIER_RE = re.compile(r"^PHASE8B_D2A_[A-Z0-9_]+_V[1-9][0-9]*$")
CONSUMED_AUTHORIZATION_IDENTIFIERS = {
    "PHASE8B_D2A_FIRST_OBSERVATION_V1",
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


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def validate_authorization(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    d1 = _load_json(D1_PATH)
    preflight = _load_json(PREFLIGHT_PATH)

    _expect(findings, record.get("schema_version") == "1.0", "schema_version must be 1.0")
    _expect(findings, record.get("phase") == "8B", "phase must be 8B")
    _expect(findings, record.get("gate") == "D", "gate must be D")
    _expect(findings, record.get("subgate") == "D2a-authorization", "subgate must be D2a-authorization")
    status = record.get("authorization_status")
    _expect(findings, status in {"draft", "ready"}, "authorization_status must be draft or ready")
    _expect(
        findings,
        record.get("historical_candidate_observation_state") == "unobserved",
        "authorization must precede historical/control observation",
    )
    _expect(findings, d1.get("freeze_status") == "frozen", "Gate D1 must remain frozen")
    _expect(findings, preflight.get("preflight_status") == "ready", "D2 preflight must remain ready")
    _expect(
        findings,
        preflight.get("historical_candidate_observation_state") == "unobserved",
        "D2 preflight observation state drifted",
    )

    if status == "draft":
        _expect(
            findings,
            record.get("d2_execution_authorized") is False,
            "draft authorization must not authorize D2",
        )
    elif status == "ready":
        _expect(
            findings,
            record.get("d2_execution_authorized") is True,
            "ready authorization must explicitly authorize D2a",
        )

    dependencies = record.get("frozen_dependencies")
    expected_paths = {
        "gate_d1": "benchmarks/phase8b/gate_d1.json",
        "d2_preflight": "benchmarks/phase8b/gate_d2_preflight.json",
        "candidate": "benchmarks/phase8b/big_candidate.py",
        "blind_runner": "benchmarks/phase8b/d2_blind_runner.py",
        "d2a_sealer": "benchmarks/phase8b/d2a_seal_outputs.py",
        "d2a_workflow": ".github/workflows/phase8b-gate-d2a.yml",
        "security_acceptance": "benchmarks/phase8b/security_acceptance.json",
        "validate_security_acceptance": "benchmarks/phase8b/validate_security_acceptance.py",
        "sast_gate": "scripts/check_sast.py",
    }
    if not isinstance(dependencies, dict):
        return [*findings, "frozen_dependencies must be an object"]
    _expect(findings, set(dependencies) == set(expected_paths), "D2a frozen dependency set drifted")
    for name, relpath in expected_paths.items():
        item = dependencies.get(name)
        if not isinstance(item, dict):
            findings.append(f"missing frozen dependency: {name}")
            continue
        _expect(findings, item.get("path") == relpath, f"{name}: frozen path drifted")
        path = ROOT / relpath
        blob = item.get("git_blob_sha")
        _expect(
            findings,
            isinstance(blob, str) and len(blob) == 40 and path.is_file() and _git_blob_sha(path) == blob,
            f"{name}: Git blob identity drifted",
        )

    d1_candidate = d1.get("frozen_repository_blobs", {}).get("candidate", {})
    preflight_dependencies = preflight.get("frozen_dependencies", {})
    _expect(
        findings,
        dependencies.get("candidate", {}).get("git_blob_sha")
        == d1_candidate.get("git_blob_sha")
        == preflight_dependencies.get("candidate", {}).get("git_blob_sha"),
        "candidate identity no longer matches D1/preflight",
    )
    _expect(
        findings,
        dependencies.get("blind_runner", {}).get("git_blob_sha")
        == preflight_dependencies.get("blind_runner", {}).get("git_blob_sha"),
        "blind runner identity no longer matches ready preflight",
    )

    artifact = record.get("frozen_input_artifact")
    d1_artifact = d1.get("authoritative_artifact", {})
    d1_bundle = d1.get("candidate_visible_bundle", {})
    if not isinstance(artifact, dict):
        findings.append("frozen_input_artifact must be an object")
    else:
        _expect(
            findings,
            artifact.get("workflow_run_id") == d1_artifact.get("workflow_run_id"),
            "D1 run drifted",
        )
        _expect(
            findings,
            artifact.get("artifact_id") == d1_artifact.get("artifact_id"),
            "D1 artifact ID drifted",
        )
        _expect(
            findings,
            artifact.get("artifact_name") == d1_artifact.get("artifact_name"),
            "D1 artifact name drifted",
        )
        _expect(
            findings,
            artifact.get("outer_sha256") == d1_artifact.get("sha256"),
            "D1 outer digest drifted",
        )
        _expect(
            findings,
            artifact.get("input_manifest_digest") == d1_bundle.get("input_manifest_digest"),
            "D1 manifest digest drifted",
        )
        _expect(
            findings,
            artifact.get("candidate_payload_bundle_digest") == d1_bundle.get("candidate_payload_bundle_digest"),
            "D1 payload bundle digest drifted",
        )
        _expect(
            findings,
            artifact.get("payload_file_count") == d1_bundle.get("payload_file_count") == 46,
            "D1 payload count drifted",
        )

    contract = record.get("execution_contract")
    if not isinstance(contract, dict):
        findings.append("execution_contract must be an object")
    else:
        _expect(
            findings,
            contract.get("trigger") == "workflow_dispatch_only",
            "D2a trigger must remain manual-only",
        )
        phrase = contract.get("authorization_phrase")
        if status == "draft":
            _expect(
                findings,
                phrase == DRAFT_AUTHORIZATION_SENTINEL,
                "draft authorization phrase must be NOT_AUTHORIZED",
            )
        elif status == "ready":
            _expect(
                findings,
                isinstance(phrase, str)
                and bool(AUTHORIZATION_IDENTIFIER_RE.fullmatch(phrase))
                and phrase != DRAFT_AUTHORIZATION_SENTINEL
                and phrase not in CONSUMED_AUTHORIZATION_IDENTIFIERS,
                "ready authorization phrase must be a fresh valid non-consumed identifier",
            )
        _expect(
            findings,
            contract.get("candidate_invocations_per_payload_per_attempt") == 1,
            "D2a must invoke once",
        )
        for field in (
            "input_rematerialization_forbidden",
            "outer_artifact_digest_verification_required",
            "safe_extraction_required",
            "closed_set_D1_validation_required_before_invocation",
            "durable_observation_lock_required_before_invocation",
            "durable_invocation_start_marker_required_before_candidate_subprocess",
            "d2b_scoring_preregistration_anchor_required_in_observation_lock",
            "d2b_scoring_ready_required_before_observation_lock",
            "replacement_security_gate_ready_required_before_observation_lock",
            "per_output_hash_required",
            "closed_set_output_commitment_required",
            "invocation_start_ledger_required",
            "partial_attempt_preservation_required",
            "output_replacement_forbidden",
        ):
            _expect(findings, contract.get(field) is True, f"D2a contract must require {field}")
        _expect(
            findings,
            contract.get("durable_observation_lock_path") == "benchmarks/phase8b/d2a_observation_lock.json",
            "D2a durable observation lock path drifted",
        )
        _expect(
            findings,
            contract.get("durable_observation_lock_write_scope")
            == "fast_forward_commit_from_exact_execution_head_to_main",
            "D2a durable observation lock write scope drifted",
        )
        _expect(
            findings,
            contract.get("main_movement_between_validation_and_lock") == "fail_closed_non_fast_forward_push",
            "D2a main-movement race policy drifted",
        )
        _expect(
            findings,
            contract.get("durable_invocation_start_marker_transport") == "unique_annotated_git_tag",
            "D2a durable invocation-start marker transport drifted",
        )
        _expect(
            findings,
            contract.get("durable_invocation_start_marker_ref_prefix") == "refs/tags/phase8b-d2a-start-v1/",
            "D2a invocation-start marker ref prefix drifted",
        )

        for field in (
            "candidate_network_access",
            "candidate_repository_write_token_access",
            "candidate_evaluator_metadata_access",
            "ground_truth_access_during_D2a",
            "baseline_scoring_during_D2a",
            "aggregate_scoring_during_D2a",
            "D2b_unblind_before_sealed_commitment",
        ):
            _expect(findings, contract.get(field) is False, f"D2a contract must forbid {field}")

    semantics = record.get("first_observation_semantics")
    if not isinstance(semantics, dict):
        findings.append("first_observation_semantics must be an object")
    else:
        boundary = "first historical/control blind runner invocation"
        _expect(
            findings,
            semantics.get("observation_lock_committed_before") == boundary,
            "observation lock persistence boundary drifted",
        )
        _expect(
            findings,
            semantics.get("observation_lock_starts_at") == boundary,
            "observation-lock boundary drifted",
        )
        _expect(
            findings,
            semantics.get("candidate_observation_boundary")
            == ("durable_invocation_start_marker_persisted_immediately_before_candidate_subprocess"),
            "candidate observation boundary drifted",
        )
        _expect(
            findings,
            semantics.get("marker_persisted_but_subprocess_not_confirmed_counts_as_observation") is True,
            "durable start marker must conservatively count as observation",
        )
        _expect(
            findings,
            semantics.get("failed_partial_attempt_is_observation") is True,
            "partial failure must count",
        )
        _expect(
            findings,
            semantics.get("identical_replay_only_for_infrastructure_recovery") is True,
            "replay policy drifted",
        )
        _expect(
            findings,
            semantics.get("all_attempts_append_only") is True,
            "attempt history must be append-only",
        )
        _expect(
            findings,
            semantics.get("candidate_or_protocol_tuning_after_first_invocation") == "invalid_experiment",
            "candidate/protocol rescue tuning rule drifted",
        )
        _expect(
            findings,
            semantics.get("threshold_or_baseline_tuning_after_first_invocation") == "invalid_experiment",
            "threshold/baseline rescue tuning rule drifted",
        )

    workflow = (ROOT / expected_paths["d2a_workflow"]).read_text(encoding="utf-8")
    _expect(findings, "workflow_dispatch:" in workflow, "D2a workflow must expose workflow_dispatch")
    _expect(findings, "pull_request:" not in workflow, "D2a workflow must not run on pull_request")
    _expect(findings, "push:" not in workflow, "D2a workflow must not run on push")
    _expect(findings, "contents: write" in workflow, "D2a workflow must persist durable repository lock")
    _expect(findings, "9946174613" in workflow, "D2a workflow must pin the D1 artifact ID")
    _expect(
        findings,
        str(artifact.get("outer_sha256")) in workflow,
        "D2a workflow must pin the D1 outer digest",
    )
    _expect(
        findings,
        "benchmarks/phase8b/gate_d2a_authorization.json" in workflow
        and 'record["execution_contract"]["authorization_phrase"]' in workflow
        and "D2a authorization phrase mismatch" in workflow,
        "D2a workflow must read the operational authorization phrase from the validated record",
    )
    _expect(
        findings,
        not any(identifier in workflow for identifier in CONSUMED_AUTHORIZATION_IDENTIFIERS),
        "D2a workflow must not hard-code a consumed authorization identifier",
    )
    _expect(
        findings,
        "D2A_D1_MAX_ATTEMPTS: \"3\"" in workflow
        and "D2A_D1_ATTEMPT_TIMEOUT_SECONDS: \"1200\"" in workflow
        and "D2A_D1_BACKOFF_SECONDS: \"5,15\"" in workflow
        and "d1.zip.part." in workflow
        and "timeout=timeout_seconds" in workflow
        and "partial.unlink(missing_ok=True)" in workflow
        and "partial.replace(final_path)" in workflow
        and "PRE_OBSERVATION_INFRASTRUCTURE_TRANSPORT_FAILURE" in workflow,
        "D2a workflow must implement bounded verified restart-from-zero D1 transport",
    )
    _expect(
        findings,
        workflow.count('["gh", "api", endpoint]') == 1
        and "for attempt in range(1, max_attempts + 1):" in workflow,
        "each D1 transport attempt must issue the canonical API request through the bounded loop",
    )
    _expect(
        findings,
        "PRE_OBSERVATION_D1_INTEGRITY_FAILURE" in workflow,
        "D1 digest mismatch must fail closed before observation",
    )
    _expect(
        findings,
        "Verify D1 outer identity before observation lock" in workflow,
        "D2a workflow must retain independent D1 outer verification",
    )
    _expect(
        findings,
        workflow.index("Download and verify the exact frozen D1 artifact")
        < workflow.index("Verify D1 outer identity before observation lock")
        < workflow.index("Prepare isolated sandboxed D2a candidate runtime")
        < workflow.index("Commit irreversible observation lock from exact execution head"),
        "D2a pre-observation ordering drifted",
    )
    _expect(
        findings,
        "validate_d2a_observation.py --require-unobserved" in workflow,
        "D2a workflow must fail closed if observation is no longer unobserved",
    )
    _expect(
        findings,
        "benchmarks/phase8b/d2a_observation_lock.json" in workflow,
        "D2a workflow must create the frozen observation lock path",
    )
    _expect(
        findings,
        'test "$(git rev-parse HEAD)" = "$GITHUB_SHA"' in workflow,
        "D2a workflow must bind observation lock parent to exact execution head",
    )
    _expect(
        findings,
        'test ! -e "$LOCK_PATH"' in workflow,
        "D2a workflow must refuse to overwrite an existing observation lock",
    )
    _expect(
        findings,
        'test "$(git diff --cached --name-only)" = "$LOCK_PATH"' in workflow,
        "D2a workflow must stage only the observation lock",
    )
    _expect(
        findings,
        'git commit -m "phase8b: persist D2a observation lock before candidate invocation"' in workflow,
        "D2a workflow must commit observation lock before candidate invocation",
    )
    _expect(
        findings,
        "HEAD:main" in workflow,
        "D2a workflow must fast-forward exact lock commit to main",
    )
    _expect(
        findings,
        "--method" not in workflow and "branch=main" not in workflow,
        "D2a workflow must not use latest-main Contents API lock semantics",
    )
    _expect(
        findings,
        'if sys.argv[2] != "main":' in workflow,
        "D2a workflow must run only on main",
    )
    _expect(
        findings,
        "D2A_START_MARKER_COMMAND" in workflow,
        "D2a workflow must configure durable invocation-start marker command",
    )
    _expect(
        findings,
        "phase8b-d2a-start-v1/" in workflow,
        "D2a workflow must use frozen durable start-marker ref namespace",
    )
    _expect(
        findings,
        "d2b_scoring_preregistration_blob_sha" in workflow,
        "D2a lock must anchor exact D2b preregistration blob",
    )
    _expect(
        findings,
        "python -m benchmarks.phase8b.validate_d2b_scoring --require-ready" in workflow,
        "D2a workflow must require ready frozen D2b scoring before observation lock",
    )
    _expect(
        findings,
        "python benchmarks/phase8b/validate_security_acceptance.py --require-ready" in workflow,
        "D2a workflow must require frozen replacement security gate before observation lock",
    )
    _expect(
        findings,
        "persist-d2a-start-marker.sh" in workflow,
        "D2a workflow must persist a durable marker before candidate execution",
    )
    _expect(findings, "if: always()" in workflow, "D2a workflow must preserve partial attempts on failure")

    sealer_path = ROOT / expected_paths["d2a_sealer"]
    sealer_modules = _imported_modules(sealer_path)
    forbidden = {"corpus", "gate_b", "methods", "ground_truth"}
    leaked = sorted(module for module in sealer_modules if any(fragment in module for fragment in forbidden))
    _expect(findings, not leaked, f"D2a sealer imports scoring/ground-truth modules: {leaked}")
    _expect(
        findings,
        "benchmarks.phase8b.d2_blind_runner" not in sealer_modules,
        "sealer must invoke runner as process",
    )
    sealer_text = sealer_path.read_text(encoding="utf-8")
    _expect(
        findings,
        '"invocations": []' in sealer_text and '"status": "started"' in sealer_text,
        "D2a sealer must persist invocation-start ledger",
    )
    _expect(
        findings,
        "GH_TOKEN" not in sealer_text,
        "D2a sealer must not expose repository write token to candidate execution",
    )
    _expect(
        findings,
        "START_MARKER_COMMAND_ENV" in sealer_text
        and "_persist_start_marker" in sealer_text
        and '"start_marker_ref"' in sealer_text,
        "D2a sealer must bind every candidate invocation to a durable start marker",
    )

    novelty = record.get("novelty_boundary")
    if not isinstance(novelty, dict):
        findings.append("novelty_boundary must be an object")
    else:
        _expect(
            findings,
            novelty.get("status") == "hypothesis_not_product_claim",
            "novelty must remain hypothesis before D2 evidence",
        )
        _expect(
            findings,
            novelty.get("commit_before_score_is") == "experimental_integrity_mechanism_not_market_novelty_claim",
            "commit-before-score must not be promoted as market novelty",
        )

    next_gate = record.get("next_gate")
    _expect(
        findings,
        isinstance(next_gate, dict)
        and next_gate.get("id") == "D2a-first-observation"
        and next_gate.get("state") == "blocked",
        "historical D2a must remain blocked until authorization transition and mainline verification",
    )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()
    record = _load_json(AUTH_PATH)
    findings = validate_authorization(record)
    if args.require_ready and record.get("authorization_status") != "ready":
        findings.append("D2a authorization is not ready")
    if findings:
        raise SystemExit("D2a authorization validation failed:\n" + "\n".join(findings))
    print("D2a authorization validation passed")
    print(f"authorization_status={record['authorization_status']}")
    print(f"d2_execution_authorized={str(record['d2_execution_authorized']).lower()}")
    print("historical_candidate_observation_state=unobserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
