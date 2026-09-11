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
CANDIDATE_PATH = PHASE / "big_candidate.py"
RUNNER_PATH = PHASE / "d2_blind_runner.py"
SEALER_PATH = PHASE / "d2a_seal_outputs.py"
D2A_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "phase8b-gate-d2a.yml"
D2B_SCORING_PATH = PHASE / "gate_d2b_scoring.json"
START_MARKER_REF_PREFIX = "refs/tags/phase8b-d2a-start-v1/"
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
    "lock_commit_sha",
    "state",
    "candidate_invocation_count_started",
    "completed_output_count",
    "start_markers",
    "artifact_id",
    "artifact_name",
    "artifact_outer_sha256",
    "output_bundle_digest",
    "commitment_digest",
    "started_at",
    "completed_at",
}

START_MARKER_FIELDS = {
    "ref",
    "sequence",
    "payload_relpath",
    "input_sha256",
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


def _validate_expected_inputs(findings: list[str], expected: dict[str, Any]) -> int:
    d1 = _load_json(D1_PATH)
    preflight = _load_json(PREFLIGHT_PATH)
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
    return int(expected.get("expected_output_count", 0))


def _validate_mutation_contract(findings: list[str], record: dict[str, Any], expected: dict[str, Any]) -> None:
    mutation = record.get("post_observation_mutation_contract")
    if not isinstance(mutation, dict):
        findings.append("post_observation_mutation_contract must be an object")
        return
    _expect(
        findings,
        mutation.get("state_transition") == "unobserved_to_partial_observed_or_sealed_once",
        "state transition drifted",
    )
    _expect(
        findings,
        mutation.get("partial_observed_meaning")
        == (
            "at_least_one_durable_candidate_invocation_start_marker_persisted_but_no_complete_output_commitment_exists"
        ),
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
        mutation.get("durable_observation_lock_semantics")
        == (
            "pre_invocation_reservation_blocks_new_first_observation_"
            "but_does_not_by_itself_increment_candidate_invocation_count"
        ),
        "durable observation lock reservation semantics drifted",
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
        == "sum_durable_candidate_invocation_start_markers_across_all_attempts",
        "candidate invocation count semantics drifted",
    )
    _expect(
        findings,
        mutation.get("durable_invocation_start_markers_required") is True,
        "durable invocation-start markers must remain required",
    )
    _expect(
        findings,
        mutation.get("durable_invocation_start_marker_ref_prefix") == START_MARKER_REF_PREFIX,
        "durable invocation-start marker prefix drifted",
    )
    _expect(
        findings,
        mutation.get("marker_persisted_but_subprocess_not_confirmed_counts_as_observation") is True,
        "durable marker persistence must conservatively count as observation",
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


def _validate_start_markers(
    findings: list[str],
    *,
    attempt: dict[str, Any],
    prefix: str,
) -> int:
    value = attempt.get("start_markers")
    if not isinstance(value, list):
        findings.append(f"{prefix} start_markers must be a list")
        return 0

    attempt_id = attempt.get("attempt_id")
    refs: set[str] = set()
    for expected_sequence, marker in enumerate(value, start=1):
        marker_prefix = f"{prefix}.start_markers[{expected_sequence - 1}]"
        if not isinstance(marker, dict):
            findings.append(f"{marker_prefix} must be object")
            continue
        _expect(
            findings,
            set(marker) == START_MARKER_FIELDS,
            f"{marker_prefix} field set drifted",
        )
        sequence = marker.get("sequence")
        _expect(
            findings,
            sequence == expected_sequence,
            f"{marker_prefix} sequence must be contiguous and ordered",
        )
        expected_ref = f"{START_MARKER_REF_PREFIX}{attempt_id}/{expected_sequence:03d}"
        ref = marker.get("ref")
        _expect(
            findings,
            ref == expected_ref,
            f"{marker_prefix} ref does not match frozen namespace",
        )
        if isinstance(ref, str):
            _expect(
                findings,
                ref not in refs,
                f"{prefix} start marker refs must be unique",
            )
            refs.add(ref)
        _expect(
            findings,
            isinstance(marker.get("payload_relpath"), str) and bool(marker.get("payload_relpath")),
            f"{marker_prefix} payload_relpath missing",
        )
        _expect(
            findings,
            _valid_hex(marker.get("input_sha256"), HEX64),
            f"{marker_prefix} input_sha256 invalid",
        )
    return len(value)


def _validate_attempt(findings: list[str], attempt: dict[str, Any], index: int, expected_count: int) -> None:
    prefix = f"attempt_history[{index}]"
    _expect(findings, set(attempt) == ATTEMPT_FIELDS, f"{prefix} field set drifted")
    _expect(findings, bool(attempt.get("attempt_id")), f"{prefix} attempt_id missing")
    _expect(findings, isinstance(attempt.get("d2a_workflow_run_id"), int), f"{prefix} workflow run ID missing")
    _expect(
        findings,
        isinstance(attempt.get("run_attempt"), int) and attempt.get("run_attempt", 0) >= 1,
        f"{prefix} run_attempt invalid",
    )
    _expect(findings, _valid_hex(attempt.get("execution_head_sha"), HEX40), f"{prefix} execution head SHA invalid")
    _expect(findings, _valid_hex(attempt.get("lock_commit_sha"), HEX40), f"{prefix} lock commit SHA invalid")
    state = attempt.get("state")
    _expect(findings, state in {"partial", "sealed"}, f"{prefix} state invalid")

    started = attempt.get("candidate_invocation_count_started")
    completed = attempt.get("completed_output_count")
    _expect(
        findings,
        isinstance(started, int) and 1 <= started <= expected_count,
        f"{prefix} started invocation count invalid",
    )
    _expect(
        findings,
        isinstance(completed, int) and 0 <= completed <= expected_count,
        f"{prefix} completed output count invalid",
    )
    if isinstance(started, int) and isinstance(completed, int):
        _expect(findings, completed <= started, f"{prefix} completed outputs exceed started invocations")
    marker_count = _validate_start_markers(
        findings,
        attempt=attempt,
        prefix=prefix,
    )
    if isinstance(started, int):
        _expect(
            findings,
            marker_count == started,
            f"{prefix} durable start-marker count must equal started invocation count",
        )
    _expect(findings, bool(attempt.get("started_at")), f"{prefix} started_at missing")

    if state == "partial":
        _expect(findings, attempt.get("commitment_digest") is None, f"{prefix} partial attempt has commitment")
        _expect(
            findings,
            attempt.get("output_bundle_digest") is None,
            f"{prefix} partial attempt has output bundle commitment",
        )
    elif state == "sealed":
        _expect(findings, started == expected_count, f"{prefix} sealed attempt must start every frozen payload")
        _expect(findings, completed == expected_count, f"{prefix} sealed attempt must complete every frozen payload")
        _expect(findings, isinstance(attempt.get("artifact_id"), int), f"{prefix} sealed artifact ID missing")
        _expect(
            findings,
            isinstance(attempt.get("artifact_name"), str)
            and str(attempt.get("artifact_name")).startswith("phase8b-d2a-blind-attempt-"),
            f"{prefix} sealed artifact name invalid",
        )
        for field in ("artifact_outer_sha256", "output_bundle_digest", "commitment_digest"):
            _expect(findings, _valid_hex(attempt.get(field), HEX64), f"{prefix} sealed {field} invalid")
        _expect(findings, bool(attempt.get("completed_at")), f"{prefix} sealed completed_at missing")


def _validate_history(
    findings: list[str],
    *,
    status: str | None,
    history_value: Any,
    count: Any,
    expected_count: int,
) -> list[dict[str, Any]]:
    if not isinstance(history_value, list):
        findings.append("attempt_history must be a list")
        return []
    history = [item for item in history_value if isinstance(item, dict)]
    _expect(findings, len(history) == len(history_value), "attempt_history entries must be objects")

    attempt_ids: set[str] = set()
    workflow_attempts: set[tuple[int, int]] = set()
    sealed_seen = False
    for index, attempt in enumerate(history):
        _validate_attempt(findings, attempt, index, expected_count)
        attempt_id = attempt.get("attempt_id")
        if isinstance(attempt_id, str):
            _expect(findings, attempt_id not in attempt_ids, "attempt_history attempt IDs must be unique")
            attempt_ids.add(attempt_id)
        run_id = attempt.get("d2a_workflow_run_id")
        run_attempt = attempt.get("run_attempt")
        if isinstance(run_id, int) and isinstance(run_attempt, int):
            key = (run_id, run_attempt)
            _expect(findings, key not in workflow_attempts, "attempt_history workflow attempts must be unique")
            workflow_attempts.add(key)
        if sealed_seen:
            findings.append("attempt_history cannot contain entries after a sealed attempt")
        sealed_seen = sealed_seen or attempt.get("state") == "sealed"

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
        _expect(findings, not history, "unobserved registry must have empty attempt history")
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
            _expect(findings, history[-1].get("state") == "sealed", "sealed registry must end in a sealed attempt")
    return history


def _validate_observed_execution(
    findings: list[str],
    *,
    status: str | None,
    observed_value: Any,
    history: list[dict[str, Any]],
    expected_count: int,
) -> None:
    if not isinstance(observed_value, dict) or set(observed_value) != OBSERVED_FIELDS:
        findings.append("observed_execution field set drifted")
        return
    if status == "unobserved":
        _expect(
            findings,
            all(value is None for value in observed_value.values()),
            "unobserved registry must not contain observed fields",
        )
        return
    if not history:
        return

    terminal = history[-1]
    field_map = {
        "d2a_workflow_run_id": "d2a_workflow_run_id",
        "run_attempt": "run_attempt",
        "execution_head_sha": "execution_head_sha",
        "artifact_id": "artifact_id",
        "artifact_name": "artifact_name",
        "artifact_outer_sha256": "artifact_outer_sha256",
        "output_count": "completed_output_count",
        "output_bundle_digest": "output_bundle_digest",
        "commitment_digest": "commitment_digest",
        "started_at": "started_at",
        "completed_at": "completed_at",
    }
    for observed_field, history_field in field_map.items():
        _expect(
            findings,
            observed_value.get(observed_field) == terminal.get(history_field),
            f"observed_execution {observed_field} must match terminal attempt",
        )

    if status == "partial_observed":
        _expect(
            findings,
            observed_value.get("commitment_digest") is None,
            "partial_observed registry cannot contain a sealed commitment",
        )
    elif status == "sealed":
        _expect(
            findings,
            observed_value.get("output_count") == expected_count,
            "sealed registry output count must equal frozen D1 count",
        )
        _expect(findings, isinstance(observed_value.get("artifact_id"), int), "sealed registry requires artifact ID")
        for field in ("artifact_outer_sha256", "output_bundle_digest", "commitment_digest"):
            _expect(findings, _valid_hex(observed_value.get(field), HEX64), f"sealed registry requires 64-hex {field}")


def _validate_lock(
    findings: list[str],
    *,
    status: str | None,
    expected: dict[str, Any],
    history: list[dict[str, Any]],
) -> None:
    if status == "unobserved" and not OBSERVATION_LOCK_PATH.exists():
        return
    if status in {"partial_observed", "sealed"}:
        _expect(findings, OBSERVATION_LOCK_PATH.is_file(), "observed registry requires durable observation lock file")
    if not OBSERVATION_LOCK_PATH.is_file():
        return

    lock = _load_json(OBSERVATION_LOCK_PATH)
    _expect(
        findings, lock.get("schema_version") == "phase8b_d2a_observation_lock_v1", "observation lock schema drifted"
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
        findings, lock.get("d1_artifact_id") == expected.get("d1_artifact_id"), "observation lock D1 artifact drifted"
    )
    _expect(
        findings, lock.get("d1_outer_sha256") == expected.get("d1_outer_sha256"), "observation lock D1 digest drifted"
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
    _expect(
        findings,
        _valid_hex(lock.get("d2b_scoring_preregistration_blob_sha"), HEX40),
        "observation lock D2b preregistration blob invalid",
    )
    _expect(
        findings,
        lock.get("d2b_scoring_preregistration_blob_sha") == _git_blob_sha(D2B_SCORING_PATH),
        "observation lock D2b preregistration blob drifted",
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


def validate_observation(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    _expect(findings, record.get("schema_version") == "1.2", "schema_version must remain 1.2")
    _expect(findings, record.get("phase") == "8B", "phase must remain 8B")
    _expect(findings, record.get("gate") == "D", "gate must remain D")
    _expect(findings, record.get("subgate") == "D2a-observation", "subgate must remain D2a-observation")

    status = record.get("observation_status")
    _expect(
        findings,
        status in {"unobserved", "partial_observed", "sealed"},
        "observation_status must be unobserved, partial_observed, or sealed",
    )
    normalized_status = status if isinstance(status, str) else None

    expected = record.get("expected_frozen_inputs")
    if not isinstance(expected, dict):
        return [*findings, "expected_frozen_inputs must be an object"]
    expected_count = _validate_expected_inputs(findings, expected)
    _validate_mutation_contract(findings, record, expected)

    history = _validate_history(
        findings,
        status=normalized_status,
        history_value=record.get("attempt_history"),
        count=record.get("historical_candidate_invocation_count"),
        expected_count=expected_count,
    )
    _validate_observed_execution(
        findings,
        status=normalized_status,
        observed_value=record.get("observed_execution"),
        history=history,
        expected_count=expected_count,
    )
    _validate_lock(findings, status=normalized_status, expected=expected, history=history)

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
