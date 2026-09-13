from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from benchmarks.phase8b.materialize_gate_d_inputs import MANIFEST_NAME
from benchmarks.phase8b.validate_gate_d_inputs import validate_manifest

ROOT = Path(__file__).resolve().parents[2]
RUNNER_MODULE = "benchmarks.phase8b.d2_blind_runner"
ATTEMPT_SCHEMA = "phase8b_d2a_attempt_v3"
COMMITMENT_SCHEMA = "phase8b_d2a_output_commitment_v1"
START_MARKER_COMMAND_ENV = "D2A_START_MARKER_COMMAND"
START_MARKER_REF_PREFIX = "refs/tags/phase8b-d2a-start-v1/"
CANDIDATE_ROOT_ENV = "D2A_CANDIDATE_ROOT"
CANDIDATE_TEMP_ENV = "D2A_CANDIDATE_TEMP"
SANDBOX_PROFILE_ENV = "D2A_SANDBOX_PROFILE"
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_member_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if not name or path.is_absolute() or ".." in path.parts or "" in path.parts:
        raise ValueError(f"unsafe artifact member path: {name!r}")
    return path


def extract_verified_artifact(*, archive: Path, destination: Path, expected_sha256: str) -> None:
    if _sha256_file(archive) != expected_sha256:
        raise ValueError("D1 artifact outer SHA-256 mismatch")
    destination.mkdir(parents=True, exist_ok=False)
    seen: set[str] = set()
    with zipfile.ZipFile(archive) as source:
        for info in source.infolist():
            member = _safe_member_path(info.filename)
            normalized = str(member)
            if normalized in seen:
                raise ValueError(f"duplicate artifact member: {normalized}")
            seen.add(normalized)
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"artifact symlink forbidden: {normalized}")
            target = destination.joinpath(*member.parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read(info))


def _load_manifest(bundle_dir: Path) -> dict[str, Any]:
    value = json.loads((bundle_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("D1 manifest must be an object")
    findings = validate_manifest(value, bundle_dir=bundle_dir)
    if findings:
        raise ValueError("D1 bundle validation failed: " + "; ".join(findings))
    return value


def _output_relpath(payload_relpath: str) -> str:
    path = PurePosixPath(payload_relpath)
    if path.suffix != ".json" or path.parent != PurePosixPath("payloads"):
        raise ValueError(f"unexpected D1 payload path: {payload_relpath!r}")
    return str(PurePosixPath("outputs") / f"{path.stem}.output.json")


def _restricted_env() -> dict[str, str]:
    keep = {"PATH", "LANG", "LC_ALL", "SYSTEMROOT"}
    return {key: value for key, value in os.environ.items() if key in keep}


def _candidate_process() -> tuple[list[str], Path, dict[str, str]]:
    candidate_root_value = os.environ.get(CANDIDATE_ROOT_ENV)
    candidate_temp_value = os.environ.get(CANDIDATE_TEMP_ENV)
    sandbox_profile_value = os.environ.get(SANDBOX_PROFILE_ENV)
    configured = [candidate_root_value, candidate_temp_value, sandbox_profile_value]

    if any(configured) and not all(configured):
        raise RuntimeError("incomplete D2 candidate sandbox configuration")

    if not all(configured):
        return [sys.executable, "-m", RUNNER_MODULE], ROOT, _restricted_env()

    if sys.platform != "darwin":
        raise RuntimeError("configured D2 candidate sandbox requires macOS")
    if not SANDBOX_EXEC.is_file():
        raise RuntimeError("configured D2 candidate sandbox executable is missing")

    candidate_root = Path(str(candidate_root_value)).resolve()
    candidate_temp = Path(str(candidate_temp_value)).resolve()
    sandbox_profile = Path(str(sandbox_profile_value)).resolve()
    if not candidate_root.is_dir():
        raise RuntimeError("configured D2 candidate runtime root is missing")
    if not candidate_temp.is_dir():
        raise RuntimeError("configured D2 candidate temp root is missing")
    if not sandbox_profile.is_file():
        raise RuntimeError("configured D2 candidate sandbox profile is missing")

    env = _restricted_env()
    env.update(
        {
            "PYTHONPATH": str(candidate_root),
            "HOME": str(candidate_temp),
            "TMPDIR": str(candidate_temp),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
        }
    )
    command = [
        str(SANDBOX_EXEC),
        "-f",
        str(sandbox_profile),
        sys.executable,
        "-B",
        "-m",
        RUNNER_MODULE,
    ]
    return command, candidate_root, env


def _invoke_once(raw: bytes) -> bytes:
    command, cwd, env = _candidate_process()
    completed = subprocess.run(
        command,
        input=raw,
        capture_output=True,
        cwd=cwd,
        env=env,
        check=False,
    )
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"blind runner failed with exit {completed.returncode}: {message}")
    if completed.stderr:
        raise RuntimeError("blind runner emitted unexpected stderr")
    parsed = json.loads(completed.stdout)
    if _canonical_bytes(parsed) != completed.stdout:
        raise RuntimeError("blind runner output is not canonical JSON")
    return completed.stdout


def _persist_attempt(path: Path, attempt: dict[str, Any]) -> None:
    path.write_bytes(_canonical_bytes(attempt))


def _persist_start_marker(
    *,
    attempt_id: str,
    sequence: int,
    payload_relpath: str,
    input_sha256: str,
) -> str:
    command = os.environ.get(START_MARKER_COMMAND_ENV)
    if not command:
        raise RuntimeError("durable invocation-start marker command is not configured")

    expected_ref = f"{START_MARKER_REF_PREFIX}{attempt_id}/{sequence:03d}"
    completed = subprocess.run(
        [
            command,
            attempt_id,
            str(sequence),
            payload_relpath,
            input_sha256,
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env=os.environ.copy(),
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("durable invocation-start marker persistence failed")

    marker_ref = completed.stdout.strip()
    if marker_ref != expected_ref:
        raise RuntimeError("durable invocation-start marker returned unexpected ref")
    return marker_ref


def seal_bundle_once(*, bundle_dir: Path, output_dir: Path, attempt_id: str) -> dict[str, Any]:
    manifest = _load_manifest(bundle_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    (output_dir / "outputs").mkdir()

    attempt: dict[str, Any] = {
        "schema_version": ATTEMPT_SCHEMA,
        "attempt_id": attempt_id,
        "status": "in_progress",
        "input_manifest_digest": manifest["input_manifest_digest"],
        "candidate_payload_bundle_digest": manifest["candidate_payload_bundle_digest"],
        "invocations": [],
        "completed_outputs": [],
    }
    attempt_path = output_dir / "attempt.json"
    _persist_attempt(attempt_path, attempt)

    rows = manifest.get("rows")
    if not isinstance(rows, list):
        raise ValueError("D1 manifest rows missing")
    ordered = sorted(rows, key=lambda row: (str(row.get("run_key")), str(row.get("direction"))))
    commitments: list[dict[str, Any]] = []
    active_invocation: dict[str, Any] | None = None
    try:
        for sequence, row in enumerate(ordered, start=1):
            payload_relpath = row.get("payload_relpath")
            if not isinstance(payload_relpath, str):
                raise ValueError("D1 row payload_relpath missing")
            raw = (bundle_dir / payload_relpath).read_bytes()
            expected_input = row.get("candidate_payload_digest")
            if _sha256(raw) != expected_input:
                raise ValueError(f"payload digest drift before invocation: {payload_relpath}")

            start_marker_ref = _persist_start_marker(
                attempt_id=attempt_id,
                sequence=sequence,
                payload_relpath=payload_relpath,
                input_sha256=expected_input,
            )
            active_invocation = {
                "sequence": sequence,
                "payload_relpath": payload_relpath,
                "input_sha256": expected_input,
                "start_marker_ref": start_marker_ref,
                "status": "started",
            }
            attempt["invocations"].append(active_invocation)
            _persist_attempt(attempt_path, attempt)

            output = _invoke_once(raw)
            parsed = json.loads(output)
            if parsed.get("input_sha256") != expected_input:
                raise RuntimeError(f"runner input commitment mismatch: {payload_relpath}")
            output_relpath = _output_relpath(payload_relpath)
            target = output_dir / output_relpath
            target.write_bytes(output)
            item = {
                "payload_relpath": payload_relpath,
                "input_sha256": expected_input,
                "output_relpath": output_relpath,
                "output_sha256": _sha256(output),
                "output_bytes": len(output),
            }
            commitments.append(item)
            active_invocation["status"] = "completed"
            active_invocation["output_relpath"] = output_relpath
            active_invocation["output_sha256"] = item["output_sha256"]
            active_invocation["output_bytes"] = item["output_bytes"]
            attempt["completed_outputs"] = list(commitments)
            _persist_attempt(attempt_path, attempt)
            active_invocation = None
    except Exception:
        if active_invocation is not None and active_invocation.get("status") == "started":
            active_invocation["status"] = "failed"
        attempt["status"] = "failed"
        _persist_attempt(attempt_path, attempt)
        raise

    commitment_core = {
        "schema_version": COMMITMENT_SCHEMA,
        "attempt_id": attempt_id,
        "input_manifest_digest": manifest["input_manifest_digest"],
        "candidate_payload_bundle_digest": manifest["candidate_payload_bundle_digest"],
        "output_count": len(commitments),
        "outputs": commitments,
    }
    commitment = dict(commitment_core)
    commitment["output_bundle_digest"] = _sha256(_canonical_bytes(commitments))
    commitment["commitment_digest"] = _sha256(_canonical_bytes(commitment_core))
    (output_dir / "output_commitment.json").write_bytes(_canonical_bytes(commitment))
    attempt["status"] = "sealed"
    attempt["output_commitment_digest"] = commitment["commitment_digest"]
    _persist_attempt(attempt_path, attempt)
    return commitment


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--artifact-zip", type=Path, required=True)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--attempt-id", required=True)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="proofdiff-d2a-") as temp:
        bundle = Path(temp) / "bundle"
        extract_verified_artifact(
            archive=args.artifact_zip,
            destination=bundle,
            expected_sha256=args.artifact_sha256,
        )
        commitment = seal_bundle_once(bundle_dir=bundle, output_dir=args.output_dir, attempt_id=args.attempt_id)
    print(f"output_count={commitment['output_count']}")
    print(f"output_bundle_digest={commitment['output_bundle_digest']}")
    print(f"commitment_digest={commitment['commitment_digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
