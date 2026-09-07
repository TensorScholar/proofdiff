from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
OBSERVATION_PATH = PHASE / "gate_d2a_observation.json"
D1_PATH = PHASE / "gate_d1.json"
PREFLIGHT_PATH = PHASE / "gate_d2_preflight.json"
AUTH_PATH = PHASE / "gate_d2a_authorization.json"
CANDIDATE_PATH = PHASE / "big_candidate.py"
RUNNER_PATH = PHASE / "d2_blind_runner.py"
SEALER_PATH = PHASE / "d2a_seal_outputs.py"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MUTABLE_PATHS = [
    "$.observation_status",
    "$.historical_candidate_invocation_count",
    "$.observed_execution.d2a_workflow_run_id",
    "$.observed_execution.run_attempt",
    "$.observed_execution.execution_head_sha",
    "$.observed_execution.artifact_id",
    "$.observed_execution.artifact_name",
    "$.observed_execution.artifact_outer_sha256",
    "$.observed_execution.output_count",
    "$.observed_execution.output_bundle_digest",
    "$.observed_execution.commitment_digest",
    "$.observed_execution.started_at",
    "$.observed_execution.completed_at",
]
OBSERVED_FIELDS = {
    "d2a_workflow_run_id",
    "run_attempt",
    "execution_head_sha",
    "artifact_id",
    "artifact_name",
    "artifact_outer_sha256",
    "output_count",
    "output_bundle_digest",
    "commitment_digest",
    "started_at",
    "completed_at",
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


def validate_observation(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    d1 = _load_json(D1_PATH)
    preflight = _load_json(PREFLIGHT_PATH)
    auth = _load_json(AUTH_PATH)

    _expect(findings, record.get("schema_version") == "1.0", "schema_version must remain 1.0")
    _expect(findings, record.get("phase") == "8B", "phase must remain 8B")
    _expect(findings, record.get("gate") == "D", "gate must remain D")
    _expect(findings, record.get("subgate") == "D2a-observation", "subgate must remain D2a-observation")
    status = record.get("observation_status")
    _expect(findings, status in {"unobserved", "sealed"}, "observation_status must be unobserved or sealed")

    expected = record.get("expected_frozen_inputs")
    if not isinstance(expected, dict):
        return [*findings, "expected_frozen_inputs must be an object"]
    d1_artifact = d1.get("authoritative_artifact", {})
    d1_bundle = d1.get("candidate_visible_bundle", {})
    _expect(findings, expected.get("d1_workflow_run_id") == d1_artifact.get("workflow_run_id"), "D1 run drifted")
    _expect(findings, expected.get("d1_artifact_id") == d1_artifact.get("artifact_id"), "D1 artifact ID drifted")
    _expect(findings, expected.get("d1_outer_sha256") == d1_artifact.get("sha256"), "D1 outer digest drifted")
    _expect(
        findings,
        expected.get("input_manifest_digest") == d1_bundle.get("input_manifest_digest"),
        "D1 manifest digest drifted",
    )
    _expect(
        findings,
        expected.get("candidate_payload_bundle_digest") == d1_bundle.get("candidate_payload_bundle_digest"),
        "D1 payload bundle digest drifted",
    )
    _expect(findings, expected.get("expected_output_count") == d1_bundle.get("payload_file_count") == 46, "output count drifted")
    _expect(
        findings,
        expected.get("candidate_blob_sha") == _git_blob_sha(CANDIDATE_PATH),
        "candidate blob identity drifted",
    )
    _expect(
        findings,
        expected.get("blind_runner_blob_sha") == _git_blob_sha(RUNNER_PATH),
        "blind runner blob identity drifted",
    )
    _expect(
        findings,
        expected.get("d2a_sealer_blob_sha") == _git_blob_sha(SEALER_PATH),
        "D2a sealer blob identity drifted",
    )
    _expect(findings, preflight.get("preflight_status") == "ready", "D2 preflight must remain ready")

    observed = record.get("observed_execution")
    if not isinstance(observed, dict) or set(observed) != OBSERVED_FIELDS:
        findings.append("observed_execution field set drifted")
        observed = {}

    mutation = record.get("post_observation_mutation_contract")
    if not isinstance(mutation, dict):
        findings.append("post_observation_mutation_contract must be an object")
    else:
        _expect(findings, mutation.get("state_transition") == "unobserved_to_sealed_once", "state transition drifted")
        _expect(findings, mutation.get("mutable_paths") == MUTABLE_PATHS, "post-observation mutable path allowlist drifted")
        _expect(
            findings,
            mutation.get("raw_candidate_output_inspection_before_D2b") is False,
            "raw output inspection before D2b must remain forbidden",
        )
        _expect(
            findings,
            mutation.get("artifact_archive_extraction_before_D2b") is False,
            "artifact extraction before D2b must remain forbidden",
        )
        _expect(findings, mutation.get("outer_archive_hashing_before_D2b") is True, "outer archive hashing must remain allowed")
        _expect(
            findings,
            mutation.get("workflow_log_commitment_metadata_read_before_D2b") is True,
            "commitment metadata log reading must remain allowed",
        )
        _expect(
            findings,
            mutation.get("candidate_or_protocol_tuning_after_invocation") == "invalid_experiment",
            "post-invocation tuning rule drifted",
        )

    count = record.get("historical_candidate_invocation_count")
    if status == "unobserved":
        _expect(findings, count == 0, "unobserved registry must record zero candidate invocations")
        _expect(findings, all(value is None for value in observed.values()), "unobserved registry must not contain observed fields")
        _expect(findings, auth.get("d2_execution_authorized") is False, "unobserved preregistration expects D2a still unauthorized")
    elif status == "sealed":
        _expect(findings, isinstance(count, int) and count >= 1, "sealed registry must record at least one invocation")
        _expect(findings, isinstance(observed.get("d2a_workflow_run_id"), int), "sealed registry requires workflow run ID")
        _expect(findings, isinstance(observed.get("run_attempt"), int) and observed.get("run_attempt", 0) >= 1, "sealed registry requires run attempt")
        _expect(
            findings,
            isinstance(observed.get("execution_head_sha"), str) and bool(HEX40.fullmatch(str(observed.get("execution_head_sha")))),
            "sealed registry requires immutable execution head SHA",
        )
        _expect(findings, isinstance(observed.get("artifact_id"), int), "sealed registry requires artifact ID")
        _expect(
            findings,
            isinstance(observed.get("artifact_name"), str)
            and str(observed.get("artifact_name")).startswith("phase8b-d2a-blind-attempt-"),
            "sealed registry requires canonical D2a artifact name",
        )
        for field in ("artifact_outer_sha256", "output_bundle_digest", "commitment_digest"):
            _expect(
                findings,
                isinstance(observed.get(field), str) and bool(HEX64.fullmatch(str(observed.get(field)))),
                f"sealed registry requires 64-hex {field}",
            )
        _expect(
            findings,
            observed.get("output_count") == expected.get("expected_output_count") == 46,
            "sealed registry output count must equal frozen D1 count",
        )
        for field in ("started_at", "completed_at"):
            _expect(findings, isinstance(observed.get(field), str) and bool(observed.get(field)), f"sealed registry requires {field}")

    next_gate = record.get("next_gate")
    _expect(
        findings,
        isinstance(next_gate, dict) and next_gate.get("id") == "D2b-unblind-scoring" and next_gate.get("state") == "blocked",
        "D2b must remain blocked in observation registry",
    )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-unobserved", action="store_true")
    parser.add_argument("--require-sealed", action="store_true")
    args = parser.parse_args()
    record = _load_json(OBSERVATION_PATH)
    findings = validate_observation(record)
    if args.require_unobserved and record.get("observation_status") != "unobserved":
        findings.append("D2a observation registry is not unobserved")
    if args.require_sealed and record.get("observation_status") != "sealed":
        findings.append("D2a observation registry is not sealed")
    if args.require_unobserved and args.require_sealed:
        findings.append("cannot require both unobserved and sealed observation states")
    if findings:
        raise SystemExit("D2a observation registry validation failed:\n" + "\n".join(findings))
    print("D2a observation registry validation passed")
    print(f"observation_status={record['observation_status']}")
    print(f"historical_candidate_invocation_count={record['historical_candidate_invocation_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
