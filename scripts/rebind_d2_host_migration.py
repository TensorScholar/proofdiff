from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PHASE = ROOT / "benchmarks" / "phase8b"
AUTH_PATH = PHASE / "gate_d2a_authorization.json"
OBSERVATION_PATH = PHASE / "gate_d2a_observation.json"
SCORING_PATH = PHASE / "gate_d2b_scoring.json"
HOST_PATH = PHASE / "gate_d2_execution_host.json"
SEALER_PATH = PHASE / "d2a_seal_outputs.py"
D2A_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "phase8b-gate-d2a.yml"
D2B_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "phase8b-gate-d2b.yml"
BINDING_VALIDATOR_PATH = PHASE / "validate_d2_host_binding.py"
SANDBOX_SMOKE_PATH = ROOT / "scripts" / "check_d2_sandbox.py"
SAST_GATE_PATH = ROOT / "scripts" / "check_sast.py"


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _write(path: Path, value: dict[str, Any]) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _git_blob_sha(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(
        f"blob {len(data)}\0".encode() + data,
        usedforsecurity=False,
    ).hexdigest()


def _binding() -> dict[str, str]:
    return {
        "validator_path": "benchmarks/phase8b/validate_d2_host_binding.py",
        "validator_git_blob_sha": _git_blob_sha(BINDING_VALIDATOR_PATH),
        "sandbox_smoke_path": "scripts/check_d2_sandbox.py",
        "sandbox_smoke_git_blob_sha": _git_blob_sha(SANDBOX_SMOKE_PATH),
    }


def _assert_pre_observation(observation: dict[str, Any]) -> None:
    if observation.get("observation_status") != "unobserved":
        raise RuntimeError("refuse rebind: D2 observation state is not unobserved")
    if observation.get("historical_candidate_invocation_count") != 0:
        raise RuntimeError("refuse rebind: historical candidate invocation count is non-zero")
    if observation.get("attempt_history") != []:
        raise RuntimeError("refuse rebind: attempt history is not empty")
    observed = observation.get("observed_execution")
    if not isinstance(observed, dict) or any(value is not None for value in observed.values()):
        raise RuntimeError("refuse rebind: observed execution metadata is not empty")


def _assert_host_migration_surface() -> None:
    d2a = D2A_WORKFLOW_PATH.read_text(encoding="utf-8")
    d2b = D2B_WORKFLOW_PATH.read_text(encoding="utf-8")
    sealer = SEALER_PATH.read_text(encoding="utf-8")
    for label, workflow in (("D2a", d2a), ("D2b", d2b)):
        required = (
            "runs-on: [proofdiff-d2]",
            'test "$(python3.13 --version)" = "Python 3.13.15"',
            "validate_d2_execution_host.py --require-ready",
            "validate_d2_host_binding.py --require-host-ready",
        )
        for fragment in required:
            if fragment not in workflow:
                raise RuntimeError(f"refuse rebind: {label} workflow missing {fragment!r}")
        if "ubuntu-24.04" in workflow or "actions/setup-python" in workflow:
            raise RuntimeError(f"refuse rebind: {label} still contains hosted/runtime-mutation assumptions")
        if "sha256sum" in workflow:
            raise RuntimeError(f"refuse rebind: {label} still contains Linux-specific sha256sum")

    for fragment in (
        "D2A_CANDIDATE_ROOT",
        "D2A_CANDIDATE_TEMP",
        "D2A_SANDBOX_PROFILE",
        "/usr/bin/sandbox-exec",
    ):
        if fragment not in sealer:
            raise RuntimeError(f"refuse rebind: hardened sealer missing {fragment!r}")


def expected_updates() -> dict[str, str]:
    return {
        "d2a_sealer": _git_blob_sha(SEALER_PATH),
        "d2a_workflow": _git_blob_sha(D2A_WORKFLOW_PATH),
        "d2b_workflow": _git_blob_sha(D2B_WORKFLOW_PATH),
        "binding_validator": _git_blob_sha(BINDING_VALIDATOR_PATH),
        "sandbox_smoke": _git_blob_sha(SANDBOX_SMOKE_PATH),
        "sast_gate": _git_blob_sha(SAST_GATE_PATH),
    }


def apply_rebind() -> dict[str, str]:
    auth = _load(AUTH_PATH)
    observation = _load(OBSERVATION_PATH)
    scoring = _load(SCORING_PATH)
    host = _load(HOST_PATH)
    _assert_pre_observation(observation)
    _assert_host_migration_surface()

    hashes = expected_updates()
    binding = _binding()

    auth_deps = auth.get("frozen_dependencies")
    if not isinstance(auth_deps, dict):
        raise RuntimeError("D2a frozen_dependencies missing")
    auth_deps["d2a_sealer"]["git_blob_sha"] = hashes["d2a_sealer"]
    auth_deps["d2a_workflow"]["git_blob_sha"] = hashes["d2a_workflow"]
    auth_deps["sast_gate"]["git_blob_sha"] = hashes["sast_gate"]
    auth["execution_host_binding"] = binding
    contract = auth.get("execution_contract")
    if not isinstance(contract, dict):
        raise RuntimeError("D2a execution_contract missing")
    contract.update(
        {
            "d2_execution_host_ready_required_before_observation_lock": True,
            "dedicated_d2_runner_required_before_observation_lock": True,
            "candidate_sandbox_required_before_subprocess": True,
            "candidate_isolated_runtime_required_before_subprocess": True,
            "candidate_repository_checkout_access": False,
            "candidate_host_home_access": False,
        }
    )
    next_gate = auth.get("next_gate")
    if isinstance(next_gate, dict):
        next_gate["authorization_condition"] = (
            "Authorization may become ready only after the dedicated D2 execution host is ready, "
            "the frozen sandbox/host binding is verified, synthetic-only CI and Conformance pass "
            "on exact frozen blobs, and merge/mainline verification succeeds. CodeQL remains "
            "explicitly unavailable and is not treated as pass."
        )
    _write(AUTH_PATH, auth)

    expected_inputs = observation.get("expected_frozen_inputs")
    if not isinstance(expected_inputs, dict):
        raise RuntimeError("observation expected_frozen_inputs missing")
    expected_inputs["d2a_sealer_blob_sha"] = hashes["d2a_sealer"]
    expected_inputs["d2a_workflow_blob_sha"] = hashes["d2a_workflow"]
    _write(OBSERVATION_PATH, observation)
    observation_blob = _git_blob_sha(OBSERVATION_PATH)

    scoring_deps = scoring.get("frozen_dependencies")
    if not isinstance(scoring_deps, dict):
        raise RuntimeError("D2b frozen_dependencies missing")
    scoring_deps["d2a_sealer"]["git_blob_sha"] = hashes["d2a_sealer"]
    scoring_deps["d2a_workflow"]["git_blob_sha"] = hashes["d2a_workflow"]
    scoring_deps["d2b_workflow"]["git_blob_sha"] = hashes["d2b_workflow"]
    scoring_deps["sast_gate"]["git_blob_sha"] = hashes["sast_gate"]
    scoring["execution_host_binding"] = binding
    registry = scoring.get("pre_observation_registry")
    if not isinstance(registry, dict):
        raise RuntimeError("D2b pre_observation_registry missing")
    registry["git_blob_sha_at_preregistration"] = observation_blob
    unblind = scoring.get("unblind_boundary")
    if not isinstance(unblind, dict):
        raise RuntimeError("D2b unblind_boundary missing")
    unblind["d2_execution_host_ready_required_before_unblind"] = True
    next_scoring = scoring.get("next_gate")
    if isinstance(next_scoring, dict):
        next_scoring["condition"] = (
            "D2b scorer/workflow and the dedicated D2 host binding must pass exact-head "
            "synthetic-only CI, replacement security and Conformance, then merge/mainline "
            "verification, before a separate state-only D2a authorization transition."
        )
    _write(SCORING_PATH, scoring)

    verification = host.get("verification")
    if not isinstance(verification, dict):
        raise RuntimeError("execution-host verification record missing")
    verification["d2_workflow_migration"] = "passed"
    verification["frozen_blob_rebind"] = "passed"
    _write(HOST_PATH, host)

    return {**hashes, "observation_registry": observation_blob}


def check_rebind() -> list[str]:
    findings: list[str] = []
    auth = _load(AUTH_PATH)
    observation = _load(OBSERVATION_PATH)
    scoring = _load(SCORING_PATH)
    host = _load(HOST_PATH)
    try:
        _assert_pre_observation(observation)
        _assert_host_migration_surface()
    except RuntimeError as exc:
        findings.append(str(exc))
        return findings

    hashes = expected_updates()
    binding = _binding()
    auth_deps = auth.get("frozen_dependencies", {})
    scoring_deps = scoring.get("frozen_dependencies", {})
    expected_inputs = observation.get("expected_frozen_inputs", {})
    registry = scoring.get("pre_observation_registry", {})
    checks = {
        "auth sealer": auth_deps.get("d2a_sealer", {}).get("git_blob_sha") == hashes["d2a_sealer"],
        "auth D2a workflow": auth_deps.get("d2a_workflow", {}).get("git_blob_sha") == hashes["d2a_workflow"],
        "auth SAST gate": auth_deps.get("sast_gate", {}).get("git_blob_sha") == hashes["sast_gate"],
        "observation sealer": expected_inputs.get("d2a_sealer_blob_sha") == hashes["d2a_sealer"],
        "observation D2a workflow": expected_inputs.get("d2a_workflow_blob_sha") == hashes["d2a_workflow"],
        "D2b sealer": scoring_deps.get("d2a_sealer", {}).get("git_blob_sha") == hashes["d2a_sealer"],
        "D2b D2a workflow": scoring_deps.get("d2a_workflow", {}).get("git_blob_sha") == hashes["d2a_workflow"],
        "D2b workflow": scoring_deps.get("d2b_workflow", {}).get("git_blob_sha") == hashes["d2b_workflow"],
        "D2b SAST gate": scoring_deps.get("sast_gate", {}).get("git_blob_sha") == hashes["sast_gate"],
        "auth binding": auth.get("execution_host_binding") == binding,
        "scoring binding": scoring.get("execution_host_binding") == binding,
        "registry anchor": registry.get("git_blob_sha_at_preregistration") == _git_blob_sha(OBSERVATION_PATH),
        "host migration": host.get("verification", {}).get("d2_workflow_migration") == "passed",
        "host rebind": host.get("verification", {}).get("frozen_blob_rebind") == "passed",
    }
    findings.extend(label for label, passed in checks.items() if not passed)
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if args.apply:
        hashes = apply_rebind()
        print("PRE-OBSERVATION D2 HOST REBIND COMPLETE")
        for key, value in hashes.items():
            print(f"{key}={value}")
    findings = check_rebind()
    if findings:
        raise SystemExit("D2 host rebind check failed:\n" + "\n".join(findings))
    print("D2 host rebind check passed")
    print("observation_status=unobserved")
    print("historical_candidate_invocation_count=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
