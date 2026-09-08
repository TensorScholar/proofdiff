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
OBSERVATION_LOCK_PATH = PHASE / "d2a_observation_lock.json"
D1_PATH = PHASE / "gate_d1.json"
PREFLIGHT_PATH = PHASE / "gate_d2_preflight.json"
AUTH_PATH = PHASE / "gate_d2a_authorization.json"
CANDIDATE_PATH = PHASE / "big_candidate.py"
RUNNER_PATH = PHASE / "d2_blind_runner.py"
SEALER_PATH = PHASE / "d2a_seal_outputs.py"
D2A_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "phase8b-gate-d2a.yml"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MUTABLE_PATHS = [
    "$.observation_status",
    "$.historical_candidate_invocation_count",
    "$.attempt_history append_only",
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
ATTEMPT_FIELDS = {
    "attempt_id",
    "d2a_workflow_run_id",
    "run_attempt",
    "execution_head_sha",
    "state",
    "candidate_invocation_count_started",
    "completed_output_count",
    "artifact_id",
    "artifact_name",
    "artifact_outer_sha256",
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


def _valid_hex(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def _validate_lock(
    findings: list[str],
    *,
    status: str | None,
    expected: dict[str, Any],
    history: list[dict[str, Any]],
) -> None:
    if status == "unobserved":
        _expect(
            findings,
            not OBSERVATION_LOCK_PATH.exists(),
            "unobserved registry is invalid once durable observation lock exists",
        )
        return

    _expect(
        findings,
        OBSERVATION_LOCK_PATH.is_file(),
        "observed registry requires durable observation lock file",
    )
    if not OBSERVATION_LOCK_PATH.is_file():
        return
    lock = _load_json(OBSERVATION_LOCK_PATH)
    _expect(
        findings,
        lock.get("schema_version") == "phase8b_d2a_observation_lock_v1",
        "observation lock schema drifted",
    )
    _expect(findings, lock.get("phase") == "8B", "observation lock phase drifted")
    _expect(findings, lock.get("gate") == "D", "observation lock gate drifted")
    _expect(findings, lock.get("subgate") == "D2a", "observation lock subgate drifted")
    _expect(
        findings,
        lock.get("lock_semantics") == "created_before_first_candidate_invocation_and_never_overwritten",
        "observation lock semantics drifted",
    )
    _expect(
        findings,
        lock.get("d1_artifact_id") == expected.get("d1_artifact_id"),
        "observation lock D1 artifact drifted",
    )
    _expect(
        findings,
        lock.get("d1_outer_sha256") == expected.get("d1_outer_sha256"),
        "observation lock D1 digest drifted",
    )
    _expect(
        findings,
        lock.get("candidate_blob_sha") == expected.get("candidate_blob_sha"),
        "observation lock candidate blob drifted",
    )
    _expect(
        findings,
        lock.get("d2a_sealer_blob_sha") == expected.get("d2a_sealer_blob_sha"),
        "observation lock sealer blob drifted",
    )
    if history:
        first = history[0]
        for lock_field, attempt_field in (
            ("workflow_run_id", "d2a_workflow_run_id"),
            ("run_attempt", "run_attempt"),
            ("execution_head_sha", "execution_head_sha"),
            ("attempt_id", "attempt_id"),
        ):
            _expect(
                findings,
                lock.get(lock_field) == first.get(attempt_field),
                f"observation lock {lock_field} does not match first attempt",
            )


def _validate_attempt(
    findings: list[str],
    *,
    attempt: dict[str, Any],
    index: int,
    expected_output_count: int,
) -> None:
    prefix = f"attempt_history[{index}]"
    _expect(findings, set(attempt) == ATTEMPT_FIELDS, f"{prefix} field set drifted")
    _expect(
        findings,
        isinstance(attempt.get("attempt_id"), str) and bool(attempt.get("attempt_id")),
        f"{prefix} attempt_id missing",
    )
    _expect(
        findings,
        isinstance(attempt.get("d2a_workflow_run_id"), int),
        f"{prefix} workflow run ID missing",
    )
    _expect(
        findings,
        isinstance(attempt.get("run_attempt"), int) and attempt.get("run_attempt", 0) >= 1,
        f"{prefix} run_attempt invalid",
    )
    _expect(
        findings,
        _valid_hex(attempt.get("execution_head_sha"), HEX40),
        f"{prefix} execution head SHA invalid",
    )
    state = attempt.get("state")
    _expect(findings, state in {"partial", "sealed"}, f"{prefix} state invalid")
    started = attempt.get("candidate_invocation_count_started")
    completed = attempt.get("completed_output_count")
    _expect(
        findings,
        isinstance(started, int) and 1 <= started <= expected_output_count,
        f"{prefix} started invocation count invalid",
    )
    _expect(
        findings,
        isinstance(completed, int) and 0 <= completed <= expected_output_count,
        f"{prefix} completed output count invalid",
    )
    if isinstance(started, int) and isinstance(completed, int):
        _expect(findings, completed <= started, f"{prefix} completed outputs exceed started invocations")
    _expect(
        findings,
        isinstance(attempt.get("started_at"), str) and bool(attempt.get("started_at")),
        f"{prefix} started_at missing",
    )

    if state == "partial":
        _expect(findings, attempt.get("commitment_digest") is None, f"{prefix} partial attempt has commitment")
        _expect(
            findings,
            attempt.get("output_bundle_digest") is None,
            f"{prefix} partial attempt has output bundle commitment",
        )
    elif state == "sealed":
        _expect(
            findings,
            started == expected_output_count,
            f"{prefix} sealed attempt must start every frozen payload",
        )
        _expect(
            findings,
            completed == expected_output_count,
            f"{prefix} sealed attempt must complete every frozen payload",
        )
        _expect(
            findings,
            isinstance(attempt.get("artifact_id"), int),
            f"{prefix} sealed artifact ID missing",
        )
        _expect(
            findings,
            isinstance(attempt.get("artifact_name"), str)
            and str(attempt.get("artifact_name")).startswith("phase8b-d2a-blind-attempt-"),
            f"{prefix} sealed artifact name invalid",
        )
        for field in ("artifact_outer_sha256", "output_bundle_digest", "commitment_digest"):
            _expect(
                findings,
                _valid_hex(attempt.get(field), HEX64),
                f"{prefix} sealed {field} invalid",
            )
        _expect(
            findings,
            isinstance(attempt.get("completed_at"), str) and bool(attempt.get("completed_at")),
            f"{prefix} sealed completed_at missing",
        )


def _validate_history(
    findings: list[str],
    *,
    status: str | None,
    history_value: Any,
    count: Any,
    expected_output_count: int,
) -> list[dict[str, Any]]:
    if not isinstance(history_value, list):
        findings.append("attempt_history must be a list")
        return []
    history = [item for item in history_value if isinstance(item, dict)]
    _expect(findings, len(history) == len(history_value), "attempt_history entries must be objects")
    seen_attempt_ids: set[str] = set()
    seen_runs: set[tuple[int, int]] = set()
    sealed_seen = False
    for index, attempt in enumerate(history):
        _validate_attempt(
            findings,
            attempt=attempt,
            index=index,
            expected_output_count=expected_output_count,
        )
        attempt_id = attempt.get("attempt_id")
        if isinstance(attempt_id, str):
            _expect(findings, attempt_id not in seen_attempt_ids, "attempt_history attempt IDs must be unique")
            seen_attempt_ids.add(attempt_id)
        run_id = attempt.get("d2a_workflow_run_id")
        run_attempt = attempt.get("run_attempt")
        if isinstance(run_id, int) and isinstance(run_attempt, int):
            key = (run_id, run_attempt)
            _expect(findings, key not in seen_runs, "attempt_history workflow attempts must be unique")
            seen_runs.add(key)
        if sealed_seen:
            findings.append("attempt_history cannot contain entries after a sealed attempt")
        if attempt.get("state") == "sealed":
            sealed_seen = True

    total_started = sum(
        int(item.get("candidate_invocation_count_started", 0))
        for item in history
        if isinstance(item.get("candidate_invocation_count_started"), int)
    )
    _expect(
        findings,
        isinstance(count, int) and count == total_started,
        "historical_candidate_invocation_count must equal append-only attempt history",
    )
    if status == "unobserved":
        _expect(findings, history == [], "unobserved registry must have empty attempt history")
        _expect(findings, count == 0, "unobserved registry must record zero candidate invocations")
    elif status == "partial_observed":
        _expect(findings, bool(history), "partial_observed registry requires attempt history")
        if history:
            _expect(
                findings,
                history[-1].get("state") == "partial",
                "partial_observed registry must end in a partial attempt",
            )
    elif status == "sealed":
        _expect(findings, bool(history), "sealed registry requires attempt history")
        if history:
            _expect(
                findings,
                history[-1].get("state") == "sealed",
                "sealed registry must end in a sealed attempt",
            )
    return history


def _validate_observed_execution(
    findings: list[str],
    *,
    status: str | None,
    observed_value: Any,
    history: list[dict[str, Any]],
    expected_output_count: int,
) -> None:
    if not isinstance(observed_value, dict) or set(observed_value) != OBSERVED_FIELDS:
        findings.append("observed_execution field set drifted")
        return
    observed = observed_value
    if status == "unobserved":
        _expect(
            findings,
            all(value is None for value in observed.values()),
            "unobserved registry must not contain observed fields",
        )
        return

    if not history:
        return
    terminal = history[-1]
    for observed_field, history_field in (
        ("d2a_workflow_run_id", "d2a_workflow_run_id"),
        ("run_attempt", "run_attempt"),
        ("execution_head_sha", "execution_head_sha"),
        ("artifact_id", "artifact_id"),
        ("artifact_name", "artifact_name"),
        ("artifact_outer_sha256", "artifact_outer_sha256"),
        ("output_count", "completed_output_count"),
        ("output_bundle_digest", "output_bundle_digest"),
        ("commitment_digest", "commitment_digest"),
        ("started_at", "started_at"),
        ("completed_at", "completed_at"),
    ):
        _expect(
            findings,
            observed.get(observed_field) == terminal.get(history_field),
            f"observed_execution {observed_field} must match terminal attempt",
        )

    if status == "partial_observed":
        _expect(
            findings,
            observed.get("commitment_digest") is None,
            "partial_observed registry cannot contain a sealed commitment",
        )
        return

    if status == "sealed":
        _expect(
            findings,
            observed.get("output_count") == expected_output_count,
            "sealed registry output count must equal frozen D1 count",
        )
        _expect(
            findings,
            isinstance(observed.get("artifact_id"), int),
            "sealed registry requires artifact ID",
        )
        for field in ("artifact_outer_sha256", "output_bundle_digest", "commitment_digest"):
            _expect(
                findings,
                _valid_hex(observed.get(field), HEX64),
                f"sealed registry requires 64-hex {field}",
            )


def validate_observation(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    d1 = _load_json(D1_PATH)
    preflight = _load_json(PREFLIGHT_PATH)
    auth = _load_json(AUTH_PATH)

    _expect(findings, record.get("schema_version") == "1.1", "schema_version must remain 1.1")
    _expect(findings, record.get("phase") == "8B", "phase must remain 8B")
    _expect(findings, record.get("gate") == "D", "gate must remain D")
    _expect(findings, record.get("subgate") == "D2a-observation", "subgate must remain D2a-observation")
    status = record.get("observation_status")
    _expect(
        findings,
        status in {"unobserved", "partial_observed", "sealed"},
        "observation_status must be unobserved, partial_observed, or sealed",
    )

    expected = record.get("expected_frozen_inputs")
    if not isinstance(expected, dict):
        return [*findings, "expected_frozen_inputs must be an object"]
    d1_artifact = d1.get("authoritative_artifact", {})
    d1_bundle = d1.get("candidate_visible_bundle", {})
    _expect(
        findings,
        expected.get("d1_workflow_run_id") == d1_artifact.get("workflow_run_id"),
        "D1 run drifted",
    )
    _expect(
        findings,
        expected.get("d1_artifact_id") == d1_artifact.get("artifact_id"),
        "D1 artifact ID drifted",
    )
    _expect(
        findings,
        expected.get("d1_outer_sha256") == d1_artifact.get("sha256"),
        "D1 outer digest drifted",
    )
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
    _expect(
        findings,
        expected.get("expected_output_count") == d1_bundle.get("payload_file_count") == 46,
        "output count drifted",
    )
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
    _expect(
        findings,
        expected.get("d2a_workflow_blob_sha") == _git_blob_sha(D2A_WORKFLOW_PATH),
        "D2a workflow blob identity drifted",
    )
    _expect(
        findings,
        expected.get("observation_lock_path") == "benchmarks/phase8b/d2a_observation_lock.json",
        "observation lock path drifted",
    )
    _expect(findings, preflight.get("preflight_status") == "ready", "D2 preflight must remain ready")

    mutation = record.get("post_observation_mutation_contract")
    if not isinstance(mutation, dict):
        findings.append("post_observation_mutation_contract must be an object")
    else:
        _expect(
            findings,
            mutation.get("state_transition") == "unobserved_to_partial_observed_or_sealed_once",
            "state transition drifted",
        )
        _expect(
            findings,
            mutation.get("partial_observed_meaning")
            == "at_least_one_historical_or_control_candidate_invocation_started_but_no_complete_output_commitment_exists",
            "partial_observed meaning drifted",
        )
        _expect(
            findings,
            mutation.get("durable_observation_lock_created_before_candidate_invocation") is True,
            "durable observation lock must precede candidate invocation",
        )
        _expect(
            findings,
            mutation.get("durable_observation_lock_path") == expected.get("observation_lock_path"),
            "durable observation lock path drifted",
        )
        _expect(
            findings,
            mutation.get("durable_observation_lock_overwrite_or_deletion") == "invalid_experiment",
            "observation lock mutation rule drifted",
        )
        _expect(
            findings,
            mutation.get("attempt_history_semantics") == "append_only_in_invocation_order",
            "attempt history semantics drifted",
        )
        _expect(
            findings,
            mutation.get("historical_candidate_invocation_count_semantics")
            == "sum_candidate_invocations_started_across_all_attempts",
            "candidate invocation count semantics drifted",
        )
        _expect(findings, mutation.get("mutable_paths") == MUTABLE_PATHS, "post-observation mutable path allowlist drifted")
        _expect(
            findings,
            mutation.get("raw_candidate_output_inspection_before_D2b") is False,
            "raw output inspection before D2b must remain forbidden",
        )
        _expect(
            findings,
            mutation.get("artifact_archive_raw_output_extraction_before_D2b") is False,
            "raw artifact output extraction before D2b must remain forbidden",
        )
        _expect(
            findings,
            mutation.get("outer_archive_hashing_before_D2b") is True,
            "outer archive hashing must remain allowed",
        )
        _expect(
            findings,
            mutation.get("workflow_log_commitment_or_attempt_metadata_read_before_D2b") is True,
            "commitment or attempt metadata reading must remain allowed",
        )
        _expect(
            findings,
            mutation.get("candidate_or_protocol_tuning_after_invocation") == "invalid_experiment",
            "post-invocation tuning rule drifted",
        )
        _expect(
            findings,
            mutation.get("partial_observed_recovery")
            == "only_identical_frozen_replay_may_be_considered_and_every_attempt_remains_append_only",
            "partial-observed recovery rule drifted",
        )

    count = record.get("historical_candidate_invocation_count")
    expected_output_count = int(expected.get("expected_output_count", 0))
    history = _validate_history(
        findings,
        status=status if isinstance(status, str) else None,
        history_value=record.get("attempt_history"),
        count=count,
        expected_output_count=expected_output_count,
    )
    _validate_observed_execution(
        findings,
        status=status if isinstance(status, str) else None,
        observed_value=record.get("observed_execution"),
        history=history,
        expected_output_count=expected_output_count,
    )
    _validate_lock(
        findings,
        status=status if isinstance(status, str) else None,
        expected=expected,
        history=history,
    )

    if status == "unobserved":
        _expect(
            findings,
            auth.get("d2_execution_authorized") is False,
            "unobserved preregistration expects D2a still unauthorized",
        )

    next_gate = record.get("next_gate")
    _expect(
        findings,
        isinstance(next_gate, dict)
        and next_gate.get("id") == "D2b-unblind-scoring"
        and next_gate.get("state") == "blocked",
        "D2b must remain blocked in observation registry",
    )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-unobserved", action="store_true")
    parser.add_argument("--require-partial-observed", action="store_true")
    parser.add_argument("--require-sealed", action="store_true")
    args = parser.parse_args()
    record = _load_json(OBSERVATION_PATH)
    findings = validate_observation(record)
    required = [
        ("unobserved", args.require_unobserved),
        ("partial_observed", args.require_partial_observed),
        ("sealed", args.require_sealed),
    ]
    selected = [state for state, enabled in required if enabled]
    if len(selected) > 1:
        findings.append("cannot require multiple observation states")
    elif selected and record.get("observation_status") != selected[0]:
        findings.append(f"D2a observation registry is not {selected[0]}")
    if findings:
        raise SystemExit("D2a observation registry validation failed:\n" + "\n".join(findings))
    print("D2a observation registry validation passed")
    print(f"observation_status={record['observation_status']}")
    print(f"historical_candidate_invocation_count={record['historical_candidate_invocation_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
