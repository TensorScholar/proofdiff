from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

if __package__:
    from .validate_d2_execution_host import RECORD_PATH as HOST_PATH
    from .validate_d2_execution_host import validate_record as validate_host
else:
    from validate_d2_execution_host import RECORD_PATH as HOST_PATH
    from validate_d2_execution_host import validate_record as validate_host


ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
AUTH_PATH = PHASE / "gate_d2a_authorization.json"
SCORING_PATH = PHASE / "gate_d2b_scoring.json"
OBSERVATION_PATH = PHASE / "gate_d2a_observation.json"
D2A_WORKFLOW = ROOT / ".github" / "workflows" / "phase8b-gate-d2a.yml"
D2B_WORKFLOW = ROOT / ".github" / "workflows" / "phase8b-gate-d2b.yml"
SANDBOX_SMOKE = ROOT / "scripts" / "check_d2_sandbox.py"
SELF_PATH = Path(__file__).resolve()


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _git_blob_sha(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(
        f"blob {len(data)}\0".encode() + data,
        usedforsecurity=False,
    ).hexdigest()


def validate_binding(*, require_host_ready: bool = False) -> list[str]:
    findings: list[str] = []

    def expect(condition: bool, message: str) -> None:
        if not condition:
            findings.append(message)

    host = _load(HOST_PATH)
    auth = _load(AUTH_PATH)
    scoring = _load(SCORING_PATH)
    observation = _load(OBSERVATION_PATH)
    findings.extend(f"host: {item}" for item in validate_host(host))

    observation_status = observation.get("observation_status")
    invocation_count = observation.get("historical_candidate_invocation_count")
    auth_status = auth.get("authorization_status")
    d2a_authorized = auth.get("d2_execution_authorized")
    scoring_status = scoring.get("scoring_status")
    d2b_authorized = scoring.get("d2b_unblind_authorized")

    expect(
        observation_status in {"unobserved", "partial_observed", "sealed"},
        "D2 observation status is invalid",
    )
    expect(
        isinstance(invocation_count, int) and not isinstance(invocation_count, bool) and invocation_count >= 0,
        "D2 invocation count must be a non-negative integer",
    )

    if observation_status == "unobserved":
        expect(
            invocation_count == 0,
            "unobserved D2 binding must keep invocation count zero",
        )
    elif observation_status in {"partial_observed", "sealed"}:
        expect(
            isinstance(invocation_count, int) and not isinstance(invocation_count, bool) and invocation_count > 0,
            "observed D2 binding requires a positive invocation count",
        )

    expect(
        (auth_status == "draft" and d2a_authorized is False) or (auth_status == "ready" and d2a_authorized is True),
        "D2a authorization status/flag mismatch",
    )
    expect(
        (scoring_status == "draft" and d2b_authorized is False)
        or (scoring_status == "ready" and d2b_authorized is True),
        "D2b scoring status/authorization mismatch",
    )

    host_status = host.get("status")

    if require_host_ready:
        expect(
            host_status == "ready",
            "D2 execution host is not ready",
        )

    if scoring_status == "ready":
        expect(
            host_status == "ready",
            "ready D2b scoring requires ready D2 host",
        )

    if auth_status == "ready":
        expect(
            host_status == "ready",
            "ready D2a authorization requires ready D2 host",
        )
        expect(
            scoring_status == "ready" and d2b_authorized is True,
            "ready D2a authorization requires ready D2b scoring",
        )

    if observation_status in {"partial_observed", "sealed"}:
        expect(
            host_status == "ready",
            "observed D2 state requires ready D2 host",
        )
        expect(
            auth_status == "ready" and d2a_authorized is True,
            "observed D2 state requires ready D2a authorization",
        )
        expect(
            scoring_status == "ready" and d2b_authorized is True,
            "observed D2 state requires ready D2b scoring",
        )

    expected_binding = {
        "validator_path": "benchmarks/phase8b/validate_d2_host_binding.py",
        "validator_git_blob_sha": _git_blob_sha(SELF_PATH),
        "sandbox_smoke_path": "scripts/check_d2_sandbox.py",
        "sandbox_smoke_git_blob_sha": _git_blob_sha(SANDBOX_SMOKE),
    }
    expect(auth.get("execution_host_binding") == expected_binding, "D2a execution-host binding drifted")
    expect(scoring.get("execution_host_binding") == expected_binding, "D2b execution-host binding drifted")

    auth_contract = auth.get("execution_contract")
    if not isinstance(auth_contract, dict):
        findings.append("D2a execution_contract missing")
    else:
        for key in (
            "d2_execution_host_ready_required_before_observation_lock",
            "dedicated_d2_runner_required_before_observation_lock",
            "candidate_sandbox_required_before_subprocess",
            "candidate_isolated_runtime_required_before_subprocess",
        ):
            expect(auth_contract.get(key) is True, f"D2a contract must require {key}")
        for key in ("candidate_repository_checkout_access", "candidate_host_home_access"):
            expect(auth_contract.get(key) is False, f"D2a contract must forbid {key}")

    unblind = scoring.get("unblind_boundary")
    if not isinstance(unblind, dict):
        findings.append("D2b unblind_boundary missing")
    else:
        expect(
            unblind.get("d2_execution_host_ready_required_before_unblind") is True,
            "D2b must require ready execution host before unblind",
        )

    d2a = D2A_WORKFLOW.read_text(encoding="utf-8")
    d2b = D2B_WORKFLOW.read_text(encoding="utf-8")
    for label, workflow in (("D2a", d2a), ("D2b", d2b)):
        expect("runs-on: [proofdiff-d2]" in workflow, f"{label} must route only to proofdiff-d2")
        expect("ubuntu-24.04" not in workflow, f"{label} must not use GitHub-hosted Ubuntu")
        expect("actions/setup-python" not in workflow, f"{label} must not mutate the frozen runtime")
        expect('test "$(python3.13 --version)" = "Python 3.13.15"' in workflow, f"{label} must pin Python 3.13.15")
        expect(
            "validate_d2_execution_host.py --require-ready" in workflow,
            f"{label} must require ready D2 execution host",
        )
        expect(
            "validate_d2_host_binding.py --require-host-ready" in workflow,
            f"{label} must require frozen host binding",
        )
        expect("sha256sum" not in workflow, f"{label} must use portable archive hashing")

    for fragment in (
        "D2A_CANDIDATE_ROOT",
        "D2A_CANDIDATE_TEMP",
        "D2A_SANDBOX_PROFILE",
        "check_d2_sandbox.py",
        "d2a-candidate-runtime",
    ):
        expect(fragment in d2a, f"D2a sandbox boundary missing {fragment}")
    expect("SEALER_BLOB_SHA" in d2a, "D2a lock must bind the hardened sealer blob")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-host-ready", action="store_true")
    args = parser.parse_args()
    findings = validate_binding(require_host_ready=args.require_host_ready)
    if findings:
        raise SystemExit("D2 host-binding validation failed:\n" + "\n".join(findings))
    print("D2 host-binding validation passed")
    print(f"host_status={_load(HOST_PATH)['status']}")
    print("observation_status=unobserved")
    print("historical_candidate_invocation_count=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
