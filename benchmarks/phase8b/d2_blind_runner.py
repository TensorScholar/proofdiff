from __future__ import annotations

import ast
import hashlib
import json
import re
import shlex
import sys
from pathlib import Path, PurePosixPath
from typing import Any

from benchmarks.phase8b.big_candidate import select_with_big

ROOT = Path(__file__).resolve().parents[2]
CANDIDATE_PATH = ROOT / "benchmarks" / "phase8b" / "big_candidate.py"
RUNNER_ID = "phase8b_d2_blind_runner_v1"
CANDIDATE_ID = "minimal_big_v1"
CALIBRATION_STATE = "not_yet_calibrated"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
PAYLOAD_KEYS = {
    "repo",
    "base_sha",
    "head_sha",
    "sanitized_baseline_source",
    "sanitized_candidate_source",
    "production_diff",
    "behavior_catalog",
    "method_config",
}
FORBIDDEN_EVALUATOR_KEYS = {
    "case_id",
    "family_id",
    "criticality",
    "confounding_risk",
    "protected_invariants",
    "oracle",
    "ground_truth_behavior_ids",
    "source_url",
    "pr_number",
    "upstream_reference",
    "discrimination_reason",
    "notes",
    "title",
}


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_blob_sha(path: Path) -> str:
    data = path.read_bytes()
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def _walk_keys(value: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            keys.add(str(key))
            keys.update(_walk_keys(child))
    elif isinstance(value, list):
        for child in value:
            keys.update(_walk_keys(child))
    return keys


def _normalize_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    pure = PurePosixPath(normalized)
    if not normalized or pure.is_absolute() or ".." in pure.parts:
        raise ValueError(f"unsafe changed path: {path!r}")
    return str(pure)


def _decode_git_path_token(token: str) -> str:
    if not (token.startswith('"') and token.endswith('"')):
        return token
    value = ast.literal_eval(token)
    if not isinstance(value, str):
        raise ValueError("Git diff path token did not decode to text")
    try:
        raw = value.encode("latin-1")
    except UnicodeEncodeError:
        return value
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return value


def changed_paths_from_production_diff(diff: str) -> list[str]:
    paths: set[str] = set()
    for line in diff.splitlines():
        if not line.startswith("diff --git "):
            continue
        tokens = shlex.split(line[len("diff --git ") :], posix=False)
        if len(tokens) != 2:
            raise ValueError(f"malformed Git diff header: {line!r}")
        left = _decode_git_path_token(tokens[0])
        right = _decode_git_path_token(tokens[1])
        if not left.startswith("a/") or not right.startswith("b/"):
            raise ValueError(f"unexpected Git diff path prefixes: {line!r}")
        left_path = _normalize_path(left[2:])
        right_path = _normalize_path(right[2:])
        if left_path != right_path:
            raise ValueError("D1 diff policy forbids renames; differing diff header paths are invalid")
        paths.add(right_path)
    if diff and not paths:
        raise ValueError("production_diff contains no parseable Git file headers")
    if not paths:
        raise ValueError("candidate payload must contain at least one changed production path")
    return sorted(paths)


def _validate_source_snapshot(value: Any, *, field: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be an object")
    normalized: dict[str, str] = {}
    for path, source in value.items():
        if not isinstance(path, str) or not isinstance(source, str):
            raise ValueError(f"{field} must map string paths to UTF-8 source text")
        clean = _normalize_path(path)
        if not clean.endswith(".py"):
            raise ValueError(f"{field} contains non-Python source: {clean}")
        if clean in normalized:
            raise ValueError(f"{field} contains duplicate normalized path: {clean}")
        normalized[clean] = source
    return {path: normalized[path] for path in sorted(normalized)}


def _validate_behavior_catalog(value: Any, *, repo: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ValueError("behavior_catalog must be a non-empty array")
    behaviors: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in value:
        if not isinstance(raw, dict):
            raise ValueError("behavior_catalog entries must be objects")
        if set(raw) != {"behavior_id", "repo", "description", "surface_tags", "risk"}:
            raise ValueError("behavior_catalog entry key set drifted")
        behavior_id = raw.get("behavior_id")
        if not isinstance(behavior_id, str) or not behavior_id:
            raise ValueError("behavior_id must be a non-empty string")
        if behavior_id in seen:
            raise ValueError(f"duplicate behavior_id: {behavior_id}")
        seen.add(behavior_id)
        if raw.get("repo") != repo:
            raise ValueError("behavior catalog repository does not match payload repository")
        if not isinstance(raw.get("description"), str):
            raise ValueError("behavior description must be text")
        tags = raw.get("surface_tags")
        if not isinstance(tags, list) or any(not isinstance(tag, str) for tag in tags):
            raise ValueError("behavior surface_tags must be an array of strings")
        if raw.get("risk") not in {"low", "medium", "high", "critical"}:
            raise ValueError("unsupported behavior risk")
        behaviors.append(dict(raw))
    return behaviors


def validate_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_KEYS:
        raise ValueError("candidate payload top-level key set drifted")
    leaked = sorted(_walk_keys(payload) & FORBIDDEN_EVALUATOR_KEYS)
    if leaked:
        raise ValueError(f"candidate payload contains evaluator-only keys: {', '.join(leaked)}")

    repo = payload.get("repo")
    if not isinstance(repo, str) or repo.count("/") != 1:
        raise ValueError("repo must be an owner/name slug")
    for field in ("base_sha", "head_sha"):
        value = payload.get(field)
        if not isinstance(value, str) or not SHA40_RE.fullmatch(value):
            raise ValueError(f"{field} must be an immutable 40-character SHA")
    if payload["base_sha"] == payload["head_sha"]:
        raise ValueError("base_sha and head_sha must differ")

    baseline_sources = _validate_source_snapshot(
        payload.get("sanitized_baseline_source"), field="sanitized_baseline_source"
    )
    candidate_sources = _validate_source_snapshot(
        payload.get("sanitized_candidate_source"), field="sanitized_candidate_source"
    )
    production_diff = payload.get("production_diff")
    if not isinstance(production_diff, str):
        raise ValueError("production_diff must be text")
    changed_paths = changed_paths_from_production_diff(production_diff)
    behaviors = _validate_behavior_catalog(payload.get("behavior_catalog"), repo=repo)
    method_config = payload.get("method_config")
    if method_config != {"calibration_freshness": CALIBRATION_STATE}:
        raise ValueError("method_config must preserve the frozen cold-start calibration state")

    return {
        "repo": repo,
        "base_sha": payload["base_sha"],
        "head_sha": payload["head_sha"],
        "baseline_sources": baseline_sources,
        "candidate_sources": candidate_sources,
        "production_diff": production_diff,
        "changed_paths": changed_paths,
        "behaviors": behaviors,
        "calibration_freshness": CALIBRATION_STATE,
    }


def execute_raw_payload(raw: bytes) -> bytes:
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("stdin must contain exactly one UTF-8 JSON payload") from exc
    if _canonical_bytes(payload) != raw:
        raise ValueError("candidate input must use the frozen canonical JSON byte representation")
    validated = validate_payload(payload)
    result = select_with_big(
        sources=validated["candidate_sources"],
        changed_paths=validated["changed_paths"],
        behaviors=validated["behaviors"],
        calibration_freshness=validated["calibration_freshness"],
    )
    output = {
        "schema_version": "1.0",
        "runner_id": RUNNER_ID,
        "candidate_id": CANDIDATE_ID,
        "candidate_blob_sha": _git_blob_sha(CANDIDATE_PATH),
        "input_sha256": _sha256(raw),
        "repo": validated["repo"],
        "base_sha": validated["base_sha"],
        "head_sha": validated["head_sha"],
        "derived_changed_paths": validated["changed_paths"],
        "candidate_result": result.to_dict(),
    }
    return _canonical_bytes(output)


def main() -> int:
    raw = sys.stdin.buffer.read()
    try:
        output = execute_raw_payload(raw)
    except (ValueError, TypeError) as exc:
        print(f"D2 blind runner rejected input: {exc}", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
