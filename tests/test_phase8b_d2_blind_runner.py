from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
from benchmarks.phase8b import d2_blind_runner as d2

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE_PATH = ROOT / "benchmarks" / "phase8b" / "big_candidate.py"
RUNNER_PATH = ROOT / "benchmarks" / "phase8b" / "d2_blind_runner.py"


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _behavior(
    behavior_id: str,
    *,
    description: str,
    surface_tags: list[str],
    risk: str = "medium",
) -> dict[str, object]:
    return {
        "behavior_id": behavior_id,
        "repo": "example/project",
        "description": description,
        "surface_tags": surface_tags,
        "risk": risk,
    }


def _payload(*, production_diff: str | None = None) -> dict[str, object]:
    baseline = {
        "pkg/core.py": "def compute_result():\n    return 1\n",
        "pkg/service.py": "from pkg.core import compute_result\n\ndef serve():\n    return compute_result()\n",
    }
    candidate = {
        "pkg/core.py": "def compute_result():\n    return 2\n",
        "pkg/service.py": "from pkg.core import compute_result\n\ndef serve():\n    return compute_result()\n",
    }
    diff = production_diff or (
        "diff --git a/pkg/core.py b/pkg/core.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/pkg/core.py\n"
        "+++ b/pkg/core.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def compute_result():\n"
        "-    return 1\n"
        "+    return 2\n"
    )
    return {
        "repo": "example/project",
        "base_sha": "1" * 40,
        "head_sha": "2" * 40,
        "sanitized_baseline_source": baseline,
        "sanitized_candidate_source": candidate,
        "production_diff": diff,
        "behavior_catalog": [
            _behavior("b_service", description="service dispatch behavior", surface_tags=["serve"]),
            _behavior("b_unrelated", description="unrelated cache behavior", surface_tags=["cache"]),
        ],
        "method_config": {"calibration_freshness": "not_yet_calibrated"},
    }


def test_blind_runner_selects_transitive_behavior_and_is_byte_deterministic() -> None:
    raw = _canonical_bytes(_payload())
    first = d2.execute_raw_payload(raw)
    second = d2.execute_raw_payload(raw)
    assert first == second

    output = json.loads(first)
    assert output["input_sha256"] == hashlib.sha256(raw).hexdigest()
    assert output["derived_changed_paths"] == ["pkg/core.py"]
    assert output["candidate_result"]["review"] is True  # frozen cold-start state is intentionally uncertain
    assert "b_service" in output["candidate_result"]["selected_ids"]
    proof = output["candidate_result"]["selected_proofs"]["b_service"]
    assert "static_program" in proof["edge_classes"]
    assert "declared_semantic" in proof["edge_classes"]


def test_non_python_production_change_is_preserved_as_uncertainty() -> None:
    diff = (
        "diff --git a/config/policy.yaml b/config/policy.yaml\n"
        "index 1111111..2222222 100644\n"
        "--- a/config/policy.yaml\n"
        "+++ b/config/policy.yaml\n"
        "@@ -1 +1 @@\n"
        "-mode: old\n"
        "+mode: new\n"
    )
    payload = _payload(production_diff=diff)
    payload["behavior_catalog"] = [
        _behavior("b_high", description="high risk behavior", surface_tags=["safety"], risk="high"),
        _behavior("b_low", description="low risk behavior", surface_tags=["cosmetic"], risk="low"),
    ]
    output = json.loads(d2.execute_raw_payload(_canonical_bytes(payload)))
    assert output["derived_changed_paths"] == ["config/policy.yaml"]
    assert output["candidate_result"]["review"] is True
    assert "b_high" in output["candidate_result"]["selected_ids"]
    assert "b_low" not in output["candidate_result"]["selected_ids"]
    assert any(reason.startswith("unresolved_changed_paths=1") for reason in output["candidate_result"]["reasons"])


def test_git_diff_path_parser_handles_quoted_spaces_and_utf8_octal() -> None:
    assert d2.changed_paths_from_production_diff('diff --git "a/pkg/my file.py" "b/pkg/my file.py"\n') == [
        "pkg/my file.py"
    ]
    assert d2.changed_paths_from_production_diff('diff --git "a/pkg/\\303\\251.py" "b/pkg/\\303\\251.py"\n') == [
        "pkg/é.py"
    ]


def test_git_diff_path_parser_rejects_rename_or_unsafe_path() -> None:
    with pytest.raises(ValueError, match="forbids renames"):
        d2.changed_paths_from_production_diff("diff --git a/old.py b/new.py\n")
    with pytest.raises(ValueError, match="unsafe changed path"):
        d2.changed_paths_from_production_diff("diff --git a/../escape.py b/../escape.py\n")


def test_runner_rejects_noncanonical_or_evaluator_leaking_payload() -> None:
    payload = _payload()
    pretty = json.dumps(payload, indent=2).encode()
    with pytest.raises(ValueError, match="canonical JSON"):
        d2.execute_raw_payload(pretty)

    leaking = _payload()
    leaking["behavior_catalog"][0]["oracle"] = {"expected": "secret"}
    with pytest.raises(ValueError, match="evaluator-only keys"):
        d2.execute_raw_payload(_canonical_bytes(leaking))


def test_runner_rejects_calibration_or_behavior_catalog_drift() -> None:
    payload = _payload()
    payload["method_config"] = {"calibration_freshness": "fresh"}
    with pytest.raises(ValueError, match="cold-start"):
        d2.execute_raw_payload(_canonical_bytes(payload))

    payload = _payload()
    payload["behavior_catalog"][0]["repo"] = "other/project"
    with pytest.raises(ValueError, match="repository does not match"):
        d2.execute_raw_payload(_canonical_bytes(payload))


def test_cli_process_is_stdin_to_stdout_only_for_synthetic_payload() -> None:
    raw = _canonical_bytes(_payload())
    completed = subprocess.run(
        [sys.executable, "-m", "benchmarks.phase8b.d2_blind_runner"],
        input=raw,
        capture_output=True,
        check=True,
        cwd=ROOT,
    )
    assert completed.stderr == b""
    assert completed.stdout == d2.execute_raw_payload(raw)


def test_frozen_candidate_has_no_io_or_dynamic_execution_affordances() -> None:
    tree = ast.parse(CANDIDATE_PATH.read_text(encoding="utf-8"))
    forbidden_import_roots = {
        "aiohttp",
        "http",
        "importlib",
        "os",
        "requests",
        "shutil",
        "socket",
        "subprocess",
        "sys",
        "tempfile",
        "urllib",
    }
    forbidden_calls = {"open", "eval", "exec", "compile", "input", "Path"}
    allowed_import_roots = {
        "__future__",
        "ast",
        "collections",
        "dataclasses",
        "hashlib",
        "json",
        "pathlib",
        "re",
        "typing",
    }

    observed_roots: set[str] = set()
    pathlib_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            observed_roots.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            observed_roots.add(node.module.split(".", 1)[0])
            if node.module == "pathlib":
                pathlib_names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_calls

    assert not (observed_roots & forbidden_import_roots)
    assert observed_roots <= allowed_import_roots
    assert "Path" not in pathlib_names
    assert "PurePosixPath" in pathlib_names


def test_blind_runner_does_not_import_evaluator_or_frozen_holdout_modules() -> None:
    tree = ast.parse(RUNNER_PATH.read_text(encoding="utf-8"))
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)

    forbidden_fragments = {"corpus", "gate_b", "gate_d", "gate_d1", "harness", "methods", "ground_truth"}
    assert all(not any(fragment in module for fragment in forbidden_fragments) for module in imported_modules)
    assert "benchmarks.phase8b.big_candidate" in imported_modules
