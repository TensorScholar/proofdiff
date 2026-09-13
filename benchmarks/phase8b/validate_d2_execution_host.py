from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RECORD_PATH = ROOT / "benchmarks" / "phase8b" / "gate_d2_execution_host.json"

EXPECTED_RUNNER = {
    "routing_label": "proofdiff-d2",
    "default_labels_disabled": True,
    "platform": "macOS",
    "architecture": "ARM64",
    "runner_version": "2.337.0",
    "automatic_updates_disabled": True,
    "dedicated_runner": True,
    "persistent_runner": True,
}
EXPECTED_RUNTIME = {
    "python_version": "3.13.15",
    "runtime_dependency_install": "none_for_d2_execution",
    "candidate_runtime_bundle": "isolated_frozen_runner_and_candidate_only",
}
EXPECTED_SANDBOX = {
    "mechanism": "macos_sandbox_exec",
    "scope": "candidate_subprocess_only",
    "candidate_network_access": False,
    "github_token_visible_to_candidate": False,
    "repository_checkout_visible_to_candidate": False,
    "host_home_visible_to_candidate": False,
    "candidate_write_scope": "isolated_candidate_temp_only",
    "isolation_claim": "sandbox_profile_capability_boundary_not_vm_isolation",
}
VERIFICATION_KEYS = {
    "dedicated_runner_registration",
    "sandbox_smoke",
    "d2_workflow_migration",
    "frozen_blob_rebind",
    "exact_head_ci",
}


def _load(path: Path = RECORD_PATH) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("D2 execution-host record must be a JSON object")
    return value


def validate_record(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if not condition:
            findings.append(message)

    expect(record.get("schema_version") == "phase8b_d2_execution_host_v1", "schema_version drifted")
    expect(record.get("phase") == "8B", "phase must remain 8B")
    status = record.get("status")
    expect(status in {"draft", "ready"}, "status must be draft or ready")
    expect(
        record.get("historical_candidate_observation_state") == "unobserved",
        "execution-host hardening must remain pre-observation",
    )
    expect(record.get("d2_execution_authorized") is False, "execution-host readiness must never authorize D2")
    expect(record.get("target_runner_contract") == EXPECTED_RUNNER, "target runner contract drifted")
    expect(record.get("target_runtime_contract") == EXPECTED_RUNTIME, "target runtime contract drifted")
    expect(record.get("target_sandbox_contract") == EXPECTED_SANDBOX, "target sandbox contract drifted")

    verification = record.get("verification")
    if not isinstance(verification, dict):
        findings.append("verification must be an object")
    else:
        expect(set(verification) == VERIFICATION_KEYS, "verification key set drifted")
        expect(
            verification.get("dedicated_runner_registration") in {"operator_reported_registered", "verified"},
            "dedicated runner registration state invalid",
        )
        for key in ("sandbox_smoke", "d2_workflow_migration", "frozen_blob_rebind", "exact_head_ci"):
            expect(verification.get(key) in {"pending", "passed"}, f"{key} verification state invalid")

        if status == "ready":
            expect(
                verification.get("dedicated_runner_registration") == "verified",
                "ready host requires independently verified dedicated runner registration",
            )
            for key in ("sandbox_smoke", "d2_workflow_migration", "frozen_blob_rebind", "exact_head_ci"):
                expect(verification.get(key) == "passed", f"ready host requires {key}=passed")

    next_gate = record.get("next_gate")
    if not isinstance(next_gate, dict):
        findings.append("next_gate must be an object")
    else:
        expect(next_gate.get("state") == "blocked", "execution-host record must not independently open D2")
        condition = next_gate.get("condition")
        expect(
            isinstance(condition, str) and "does not itself authorize D2a or D2b" in condition,
            "next gate scope drifted",
        )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()

    record = _load()
    findings = validate_record(record)
    if args.require_ready and record.get("status") != "ready":
        findings.append("D2 execution host is not ready")

    if findings:
        for finding in findings:
            print(f"D2 execution-host validation failed: {finding}")
        return 1

    print("D2 execution-host validation passed")
    print(f"status={record['status']}")
    print(f"historical_candidate_observation_state={record['historical_candidate_observation_state']}")
    print(f"d2_execution_authorized={str(record['d2_execution_authorized']).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
