from __future__ import annotations

import sys
from pathlib import Path

import pytest
from benchmarks.phase8b import d2a_seal_outputs as d2a


def test_candidate_process_fails_closed_on_partial_sandbox_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(d2a.CANDIDATE_ROOT_ENV, "/tmp/runtime")
    monkeypatch.delenv(d2a.CANDIDATE_TEMP_ENV, raising=False)
    monkeypatch.delenv(d2a.SANDBOX_PROFILE_ENV, raising=False)

    with pytest.raises(RuntimeError, match="incomplete D2 candidate sandbox configuration"):
        d2a._candidate_process()


def test_candidate_process_uses_macos_sandbox_and_strips_repository_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    candidate_root = tmp_path / "runtime"
    candidate_temp = tmp_path / "temp"
    profile = tmp_path / "profile.sb"
    sandbox_exec = tmp_path / "sandbox-exec"
    candidate_root.mkdir()
    candidate_temp.mkdir()
    profile.write_text("(version 1)\n", encoding="utf-8")
    sandbox_exec.write_text("synthetic", encoding="utf-8")

    monkeypatch.setenv(d2a.CANDIDATE_ROOT_ENV, str(candidate_root))
    monkeypatch.setenv(d2a.CANDIDATE_TEMP_ENV, str(candidate_temp))
    monkeypatch.setenv(d2a.SANDBOX_PROFILE_ENV, str(profile))
    monkeypatch.setenv("GH_TOKEN", "must-not-cross-boundary")
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(d2a, "SANDBOX_EXEC", sandbox_exec)

    command, cwd, env = d2a._candidate_process()

    assert command[0] == str(sandbox_exec)
    assert command[1:3] == ["-f", str(profile.resolve())]
    assert command[-3:] == ["-B", "-m", d2a.RUNNER_MODULE]
    assert cwd == candidate_root.resolve()
    assert env["PYTHONPATH"] == str(candidate_root.resolve())
    assert env["HOME"] == str(candidate_temp.resolve())
    assert env["TMPDIR"] == str(candidate_temp.resolve())
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert env["PYTHONNOUSERSITE"] == "1"
    assert "GH_TOKEN" not in env


def test_candidate_process_keeps_unsandboxed_path_only_for_synthetic_tests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in (
        d2a.CANDIDATE_ROOT_ENV,
        d2a.CANDIDATE_TEMP_ENV,
        d2a.SANDBOX_PROFILE_ENV,
    ):
        monkeypatch.delenv(name, raising=False)

    command, cwd, env = d2a._candidate_process()

    assert command == [sys.executable, "-m", d2a.RUNNER_MODULE]
    assert cwd == d2a.ROOT
    assert "GH_TOKEN" not in env
