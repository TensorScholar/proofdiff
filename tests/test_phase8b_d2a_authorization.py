from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from benchmarks.phase8b import validate_d2a_authorization as auth


WORKFLOW_PATH = auth.ROOT / ".github" / "workflows" / "phase8b-gate-d2a.yml"
OBSERVATION_PATH = auth.PHASE / "gate_d2a_observation.json"
SYNTHETIC_READY_IDENTIFIER = "PHASE8B_D2A_SYNTHETIC_RECOVERY_V2"


def _record() -> dict[str, object]:
    return json.loads(auth.AUTH_PATH.read_text(encoding="utf-8"))


def _workflow() -> str:
    return WORKFLOW_PATH.read_text(encoding="utf-8")


def _transport_script() -> str:
    workflow = _workflow()
    start_marker = "python3.13 - <<'PYTRANSPORT'\n"
    end_marker = "\n          PYTRANSPORT"
    start = workflow.index(start_marker) + len(start_marker)
    end = workflow.index(end_marker, start)
    lines = workflow[start:end].splitlines()
    return "\n".join(line[10:] if line.startswith("          ") else line for line in lines) + "\n"


def _configure_transport_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, expected_sha256: str) -> None:
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("D2A_D1_ARTIFACT_ID", "9946174613")
    monkeypatch.setenv("D2A_D1_EXPECTED_SHA256", expected_sha256)
    monkeypatch.setenv("D2A_D1_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("D2A_D1_ATTEMPT_TIMEOUT_SECONDS", "1200")
    monkeypatch.setenv("D2A_D1_BACKOFF_SECONDS", "5,15")


def test_current_authorization_is_structurally_valid() -> None:
    record = _record()
    assert record["authorization_status"] == "draft"
    assert record["d2_execution_authorized"] is False
    assert record["execution_contract"]["authorization_phrase"] == "NOT_AUTHORIZED"
    assert auth.validate_authorization(record) == []


def test_draft_cannot_authorize_execution() -> None:
    record = copy.deepcopy(_record())
    record["d2_execution_authorized"] = True
    assert any("draft authorization must not authorize" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["execution_contract"]["authorization_phrase"] = SYNTHETIC_READY_IDENTIFIER
    assert any(
        "draft authorization phrase must be NOT_AUTHORIZED" in finding
        for finding in auth.validate_authorization(record)
    )


def test_ready_must_explicitly_authorize_d2a() -> None:
    record = copy.deepcopy(_record())
    record["authorization_status"] = "ready"
    record["d2_execution_authorized"] = False
    record["execution_contract"]["authorization_phrase"] = SYNTHETIC_READY_IDENTIFIER
    assert any(
        "ready authorization must explicitly authorize" in finding for finding in auth.validate_authorization(record)
    )


def test_ready_authorization_can_be_validated_without_code_or_workflow_change() -> None:
    workflow_before = _workflow()
    validator_before = Path(auth.__file__).read_text(encoding="utf-8")
    record = copy.deepcopy(_record())
    record["authorization_status"] = "ready"
    record["d2_execution_authorized"] = True
    record["execution_contract"]["authorization_phrase"] = SYNTHETIC_READY_IDENTIFIER
    assert auth.validate_authorization(record) == []
    assert _workflow() == workflow_before
    assert Path(auth.__file__).read_text(encoding="utf-8") == validator_before


def test_ready_authorization_rejects_consumed_or_malformed_identifier() -> None:
    record = copy.deepcopy(_record())
    record["authorization_status"] = "ready"
    record["d2_execution_authorized"] = True
    record["execution_contract"]["authorization_phrase"] = "PHASE8B_D2A_FIRST_OBSERVATION_V1"
    assert any("fresh valid non-consumed identifier" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["authorization_status"] = "ready"
    record["d2_execution_authorized"] = True
    record["execution_contract"]["authorization_phrase"] = "future-auth"
    assert any("fresh valid non-consumed identifier" in finding for finding in auth.validate_authorization(record))


def test_workflow_reads_validated_authorization_record_without_hard_coded_identifier() -> None:
    workflow = _workflow()
    assert "benchmarks/phase8b/gate_d2a_authorization.json" in workflow
    assert 'record["execution_contract"]["authorization_phrase"]' in workflow
    assert "PHASE8B_D2A_FIRST_OBSERVATION_V1" not in workflow
    assert SYNTHETIC_READY_IDENTIFIER not in workflow


def test_authorization_rejects_candidate_or_artifact_drift() -> None:
    record = copy.deepcopy(_record())
    record["frozen_dependencies"]["candidate"]["git_blob_sha"] = "0" * 40
    findings = auth.validate_authorization(record)
    assert any("candidate: Git blob identity drifted" in finding for finding in findings)
    assert any("candidate identity no longer matches" in finding for finding in findings)

    record = copy.deepcopy(_record())
    record["frozen_input_artifact"]["outer_sha256"] = "0" * 64
    assert any("D1 outer digest drifted" in finding for finding in auth.validate_authorization(record))


def test_authorization_rejects_weakened_first_observation_contract() -> None:
    record = copy.deepcopy(_record())
    record["execution_contract"]["candidate_invocations_per_payload_per_attempt"] = 2
    assert any("must invoke once" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["execution_contract"]["ground_truth_access_during_D2a"] = True
    assert any(
        "must forbid ground_truth_access_during_D2a" in finding for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["first_observation_semantics"]["failed_partial_attempt_is_observation"] = False
    assert any("partial failure must count" in finding for finding in auth.validate_authorization(record))


def test_authorization_rejects_weakened_durable_lock_or_invocation_ledger() -> None:
    record = copy.deepcopy(_record())
    record["execution_contract"]["durable_observation_lock_required_before_invocation"] = False
    assert any(
        "must require durable_observation_lock_required_before_invocation" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["invocation_start_ledger_required"] = False
    assert any(
        "must require invocation_start_ledger_required" in finding for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["durable_invocation_start_marker_required_before_candidate_subprocess"] = False
    assert any(
        "durable_invocation_start_marker_required_before_candidate_subprocess" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["d2b_scoring_preregistration_anchor_required_in_observation_lock"] = False
    assert any(
        "d2b_scoring_preregistration_anchor_required_in_observation_lock" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["execution_contract"]["candidate_repository_write_token_access"] = True
    assert any(
        "must forbid candidate_repository_write_token_access" in finding
        for finding in auth.validate_authorization(record)
    )

    record = copy.deepcopy(_record())
    record["first_observation_semantics"]["observation_lock_committed_before"] = "after first invocation"
    assert any(
        "observation lock persistence boundary drifted" in finding for finding in auth.validate_authorization(record)
    )


def test_authorization_rejects_premature_unblock_or_novelty_overclaim() -> None:
    record = copy.deepcopy(_record())
    record["next_gate"]["state"] = "authorized"
    assert any("must remain blocked" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["novelty_boundary"]["status"] = "proven_novel"
    assert any("novelty must remain hypothesis" in finding for finding in auth.validate_authorization(record))


def test_authorization_rejects_atomic_lock_policy_drift() -> None:
    record = copy.deepcopy(_record())
    record["execution_contract"]["durable_observation_lock_write_scope"] = "create_only_fixed_path_on_main"
    assert any("write scope drifted" in finding for finding in auth.validate_authorization(record))

    record = copy.deepcopy(_record())
    record["execution_contract"]["main_movement_between_validation_and_lock"] = "allow_rebase_or_retry"
    assert any("main-movement race policy drifted" in finding for finding in auth.validate_authorization(record))


def test_transport_retries_are_bounded_fresh_restart_from_zero_and_cleanup(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    payload = b"synthetic-d1-archive"
    _configure_transport_env(monkeypatch, tmp_path, hashlib.sha256(payload).hexdigest())
    outcomes = iter(["fail", "timeout", "success"])
    calls: list[tuple[list[str], str, int]] = []
    sleeps: list[int] = []

    def fake_run(args: list[str], *, stdout: object, stderr: object, timeout: int, check: bool) -> object:
        del stderr, check
        outcome = next(outcomes)
        calls.append((args, str(getattr(stdout, "name")), timeout))
        if outcome == "fail":
            stdout.write(b"partial-one")
            return SimpleNamespace(returncode=1)
        if outcome == "timeout":
            stdout.write(b"partial-two")
            raise subprocess.TimeoutExpired(args, timeout)
        stdout.write(payload)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda seconds: sleeps.append(seconds))
    exec(_transport_script(), {})

    assert len(calls) == 3
    assert all(
        args == ["gh", "api", "repos/TensorScholar/proofdiff/actions/artifacts/9946174613/zip"] for args, _, _ in calls
    )
    assert all(timeout == 1200 for _, _, timeout in calls)
    partial_names = [name for _, name, _ in calls]
    assert len(set(partial_names)) == 3
    assert all("d1.zip.part." in name for name in partial_names)
    assert sleeps == [5, 15]
    assert (tmp_path / "d1.zip").read_bytes() == payload
    assert list(tmp_path.glob("d1.zip.part.*")) == []


def test_transport_exhaustion_is_pre_observation_failure_and_leaves_no_canonical_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = b"synthetic-d1-archive"
    _configure_transport_env(monkeypatch, tmp_path, hashlib.sha256(payload).hexdigest())
    call_count = 0

    def fake_run(args: list[str], *, stdout: object, stderr: object, timeout: int, check: bool) -> object:
        nonlocal call_count
        del args, stderr, timeout, check
        call_count += 1
        stdout.write(f"partial-{call_count}".encode())
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)

    with pytest.raises(SystemExit, match="D1 transport exhausted bounded attempts"):
        exec(_transport_script(), {})

    assert call_count == 3
    assert "PRE_OBSERVATION_INFRASTRUCTURE_TRANSPORT_FAILURE" in capsys.readouterr().err
    assert not (tmp_path / "d1.zip").exists()
    assert list(tmp_path.glob("d1.zip.part.*")) == []


def test_transport_sha_mismatch_fails_closed_without_promotion_or_retry(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    expected_payload = b"expected"
    _configure_transport_env(monkeypatch, tmp_path, hashlib.sha256(expected_payload).hexdigest())
    call_count = 0

    def fake_run(args: list[str], *, stdout: object, stderr: object, timeout: int, check: bool) -> object:
        nonlocal call_count
        del args, stderr, timeout, check
        call_count += 1
        stdout.write(b"wrong-bytes")
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(subprocess, "run", fake_run)

    with pytest.raises(SystemExit, match="D1 outer SHA-256 mismatch before observation lock"):
        exec(_transport_script(), {})

    assert call_count == 1
    assert "PRE_OBSERVATION_D1_INTEGRITY_FAILURE" in capsys.readouterr().err
    assert not (tmp_path / "d1.zip").exists()
    assert list(tmp_path.glob("d1.zip.part.*")) == []


def test_transport_and_observation_order_remain_fail_closed() -> None:
    workflow = _workflow()
    transport = workflow.index("Download and verify the exact frozen D1 artifact")
    independent_hash = workflow.index("Verify D1 outer identity before observation lock")
    candidate_runtime = workflow.index("Prepare isolated sandboxed D2a candidate runtime")
    lock = workflow.index("Commit irreversible observation lock from exact execution head")
    marker = workflow.index("Prepare durable invocation-start marker command")
    candidate = workflow.index("Blindly execute and seal candidate outputs")
    assert transport < independent_hash < candidate_runtime < lock < marker < candidate
    assert "if: always()" not in workflow[transport:lock]


def test_unobserved_registry_remains_unobserved() -> None:
    observation = json.loads(OBSERVATION_PATH.read_text(encoding="utf-8"))
    assert observation["observation_status"] == "unobserved"
    assert observation["historical_candidate_invocation_count"] == 0
    assert observation["attempt_history"] == []
    assert all(value is None for value in observation["observed_execution"].values())
