from __future__ import annotations

import json
from pathlib import Path

from benchmarks.phase8b import validate_d2_host_binding as binding


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: dict) -> None:
    path.write_text(
        json.dumps(value, indent=2) + "\n",
        encoding="utf-8",
    )


def _state_copies(tmp_path, monkeypatch):
    result = {}
    for attr in (
        "AUTH_PATH",
        "SCORING_PATH",
        "OBSERVATION_PATH",
    ):
        source = getattr(binding, attr)
        target = tmp_path / source.name
        target.write_bytes(source.read_bytes())
        monkeypatch.setattr(binding, attr, target)
        result[attr] = target
    return result


def test_current_host_binding_is_valid() -> None:
    assert (
        binding.validate_binding(
            require_host_ready=True,
        )
        == []
    )


def test_ready_d2b_is_valid_before_d2a_authorization(
    tmp_path,
    monkeypatch,
) -> None:
    paths = _state_copies(tmp_path, monkeypatch)

    scoring = _load(paths["SCORING_PATH"])
    scoring["scoring_status"] = "ready"
    scoring["d2b_unblind_authorized"] = True
    _write(paths["SCORING_PATH"], scoring)

    assert (
        binding.validate_binding(
            require_host_ready=True,
        )
        == []
    )


def test_ready_d2a_requires_ready_d2b(
    tmp_path,
    monkeypatch,
) -> None:
    paths = _state_copies(tmp_path, monkeypatch)

    auth = _load(paths["AUTH_PATH"])
    auth["authorization_status"] = "ready"
    auth["d2_execution_authorized"] = True
    _write(paths["AUTH_PATH"], auth)

    scoring = _load(paths["SCORING_PATH"])
    scoring["scoring_status"] = "draft"
    scoring["d2b_unblind_authorized"] = False
    _write(paths["SCORING_PATH"], scoring)

    findings = binding.validate_binding(
        require_host_ready=True,
    )

    assert any("ready D2a authorization requires ready D2b scoring" in item for item in findings)

    scoring["scoring_status"] = "ready"
    scoring["d2b_unblind_authorized"] = True
    _write(paths["SCORING_PATH"], scoring)

    assert (
        binding.validate_binding(
            require_host_ready=True,
        )
        == []
    )


def test_observed_state_requires_ready_d2a_and_d2b(
    tmp_path,
    monkeypatch,
) -> None:
    paths = _state_copies(tmp_path, monkeypatch)

    observation = _load(paths["OBSERVATION_PATH"])
    observation["observation_status"] = "sealed"
    observation["historical_candidate_invocation_count"] = 1
    _write(paths["OBSERVATION_PATH"], observation)

    auth = _load(paths["AUTH_PATH"])
    auth["authorization_status"] = "draft"
    auth["d2_execution_authorized"] = False
    _write(paths["AUTH_PATH"], auth)

    scoring = _load(paths["SCORING_PATH"])
    scoring["scoring_status"] = "draft"
    scoring["d2b_unblind_authorized"] = False
    _write(paths["SCORING_PATH"], scoring)

    findings = binding.validate_binding(
        require_host_ready=True,
    )

    assert any("observed D2 state requires ready D2a authorization" in item for item in findings)
    assert any("observed D2 state requires ready D2b scoring" in item for item in findings)

    auth["authorization_status"] = "ready"
    auth["d2_execution_authorized"] = True
    _write(paths["AUTH_PATH"], auth)

    scoring["scoring_status"] = "ready"
    scoring["d2b_unblind_authorized"] = True
    _write(paths["SCORING_PATH"], scoring)

    assert (
        binding.validate_binding(
            require_host_ready=True,
        )
        == []
    )


def test_draft_flags_cannot_authorize(
    tmp_path,
    monkeypatch,
) -> None:
    paths = _state_copies(tmp_path, monkeypatch)

    auth = _load(paths["AUTH_PATH"])
    auth["authorization_status"] = "draft"
    auth["d2_execution_authorized"] = True
    _write(paths["AUTH_PATH"], auth)

    scoring = _load(paths["SCORING_PATH"])
    scoring["scoring_status"] = "draft"
    scoring["d2b_unblind_authorized"] = True
    _write(paths["SCORING_PATH"], scoring)

    findings = binding.validate_binding(
        require_host_ready=True,
    )

    assert any("D2a authorization status/flag mismatch" in item for item in findings)
    assert any("D2b scoring status/authorization mismatch" in item for item in findings)
