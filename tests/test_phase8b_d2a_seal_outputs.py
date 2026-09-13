from __future__ import annotations

import hashlib
import json
import stat
import zipfile
from pathlib import Path

import pytest
from benchmarks.phase8b import d2a_seal_outputs as d2a


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _zip(path: Path, members: list[tuple[str, bytes]]) -> str:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members:
            archive.writestr(name, data)
    return d2a._sha256_file(path)


@pytest.fixture(autouse=True)
def _synthetic_durable_start_marker(monkeypatch: pytest.MonkeyPatch) -> None:
    def persist(
        *,
        attempt_id: str,
        sequence: int,
        payload_relpath: str,
        input_sha256: str,
    ) -> str:
        del payload_relpath, input_sha256
        return f"refs/tags/phase8b-d2a-start-v1/{attempt_id}/{sequence:03d}"

    monkeypatch.setattr(d2a, "_persist_start_marker", persist)


def test_verified_artifact_rejects_wrong_digest_and_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    digest = _zip(archive, [("payloads/a.json", b"{}")])
    with pytest.raises(ValueError, match="outer SHA-256 mismatch"):
        d2a.extract_verified_artifact(
            archive=archive,
            destination=tmp_path / "wrong",
            expected_sha256="0" * 64,
        )
    assert digest != "0" * 64

    unsafe = tmp_path / "unsafe.zip"
    unsafe_digest = _zip(unsafe, [("../escape.json", b"{}")])
    with pytest.raises(ValueError, match="unsafe artifact member"):
        d2a.extract_verified_artifact(
            archive=unsafe,
            destination=tmp_path / "unsafe-out",
            expected_sha256=unsafe_digest,
        )


def test_verified_artifact_rejects_symlink_entry(tmp_path: Path) -> None:
    archive = tmp_path / "symlink.zip"
    with zipfile.ZipFile(archive, "w") as source:
        info = zipfile.ZipInfo("payloads/link.json")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        source.writestr(info, "target")
    with pytest.raises(ValueError, match="symlink forbidden"):
        d2a.extract_verified_artifact(
            archive=archive,
            destination=tmp_path / "out",
            expected_sha256=d2a._sha256_file(archive),
        )


def test_sealer_invokes_each_payload_once_and_commits_closed_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = tmp_path / "bundle"
    (bundle / "payloads").mkdir(parents=True)
    raw_a = _canonical({"value": "a"})
    raw_b = _canonical({"value": "b"})
    (bundle / "payloads" / "a.forward.json").write_bytes(raw_a)
    (bundle / "payloads" / "b.reverse.json").write_bytes(raw_b)
    manifest = {
        "input_manifest_digest": "1" * 64,
        "candidate_payload_bundle_digest": "2" * 64,
        "rows": [
            {
                "run_key": "a",
                "direction": "forward",
                "payload_relpath": "payloads/a.forward.json",
                "candidate_payload_digest": _sha(raw_a),
            },
            {
                "run_key": "b",
                "direction": "reverse",
                "payload_relpath": "payloads/b.reverse.json",
                "candidate_payload_digest": _sha(raw_b),
            },
        ],
    }
    monkeypatch.setattr(d2a, "_load_manifest", lambda _bundle: manifest)
    calls: list[bytes] = []

    def fake_invoke(raw: bytes) -> bytes:
        calls.append(raw)
        return _canonical({"input_sha256": _sha(raw), "selected_ids": []})

    monkeypatch.setattr(d2a, "_invoke_once", fake_invoke)
    output_dir = tmp_path / "outputs"
    commitment = d2a.seal_bundle_once(bundle_dir=bundle, output_dir=output_dir, attempt_id="synthetic-1")

    assert calls == [raw_a, raw_b]
    assert commitment["output_count"] == 2
    assert len(commitment["outputs"]) == 2
    assert (output_dir / "output_commitment.json").is_file()
    attempt = json.loads((output_dir / "attempt.json").read_text())
    assert attempt["schema_version"] == "phase8b_d2a_attempt_v3"
    assert attempt["status"] == "sealed"
    assert [item["status"] for item in attempt["invocations"]] == ["completed", "completed"]
    assert [item["sequence"] for item in attempt["invocations"]] == [1, 2]
    assert attempt["output_commitment_digest"] == commitment["commitment_digest"]


def test_invocation_start_is_persisted_before_runner_is_called(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = tmp_path / "bundle"
    (bundle / "payloads").mkdir(parents=True)
    raw = _canonical({"value": "a"})
    name = "payloads/a.forward.json"
    (bundle / name).write_bytes(raw)
    manifest = {
        "input_manifest_digest": "1" * 64,
        "candidate_payload_bundle_digest": "2" * 64,
        "rows": [
            {
                "run_key": "a",
                "direction": "forward",
                "payload_relpath": name,
                "candidate_payload_digest": _sha(raw),
            }
        ],
    }
    monkeypatch.setattr(d2a, "_load_manifest", lambda _bundle: manifest)
    output_dir = tmp_path / "outputs"

    def fail_after_reading_ledger(_raw: bytes) -> bytes:
        attempt = json.loads((output_dir / "attempt.json").read_text())
        assert attempt["status"] == "in_progress"
        assert attempt["invocations"] == [
            {
                "sequence": 1,
                "payload_relpath": name,
                "input_sha256": _sha(raw),
                "start_marker_ref": ("refs/tags/phase8b-d2a-start-v1/synthetic-start/001"),
                "status": "started",
            }
        ]
        raise RuntimeError("synthetic crash after invocation start")

    monkeypatch.setattr(d2a, "_invoke_once", fail_after_reading_ledger)
    with pytest.raises(RuntimeError, match="synthetic crash after invocation start"):
        d2a.seal_bundle_once(bundle_dir=bundle, output_dir=output_dir, attempt_id="synthetic-start")

    attempt = json.loads((output_dir / "attempt.json").read_text())
    assert attempt["status"] == "failed"
    assert attempt["invocations"][0]["status"] == "failed"
    assert attempt["completed_outputs"] == []


def test_marker_persistence_failure_prevents_candidate_subprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = tmp_path / "bundle"
    (bundle / "payloads").mkdir(parents=True)
    raw = _canonical({"value": "a"})
    name = "payloads/a.forward.json"
    (bundle / name).write_bytes(raw)
    manifest = {
        "input_manifest_digest": "1" * 64,
        "candidate_payload_bundle_digest": "2" * 64,
        "rows": [
            {
                "run_key": "a",
                "direction": "forward",
                "payload_relpath": name,
                "candidate_payload_digest": _sha(raw),
            }
        ],
    }
    monkeypatch.setattr(d2a, "_load_manifest", lambda _bundle: manifest)

    def marker_failure(**_kwargs: object) -> str:
        raise RuntimeError("synthetic durable marker failure")

    candidate_called = False

    def should_not_run(_raw: bytes) -> bytes:
        nonlocal candidate_called
        candidate_called = True
        raise AssertionError("candidate subprocess must not start")

    monkeypatch.setattr(d2a, "_persist_start_marker", marker_failure)
    monkeypatch.setattr(d2a, "_invoke_once", should_not_run)

    output_dir = tmp_path / "outputs"
    with pytest.raises(RuntimeError, match="synthetic durable marker failure"):
        d2a.seal_bundle_once(
            bundle_dir=bundle,
            output_dir=output_dir,
            attempt_id="marker-fail",
        )

    assert candidate_called is False
    attempt = json.loads((output_dir / "attempt.json").read_text())
    assert attempt["status"] == "failed"
    assert attempt["invocations"] == []


def test_partial_failure_is_persisted_and_never_sealed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = tmp_path / "bundle"
    (bundle / "payloads").mkdir(parents=True)
    raws = [_canonical({"value": "a"}), _canonical({"value": "b"})]
    names = ["payloads/a.forward.json", "payloads/b.forward.json"]
    for name, raw in zip(names, raws, strict=True):
        (bundle / name).write_bytes(raw)
    manifest = {
        "input_manifest_digest": "1" * 64,
        "candidate_payload_bundle_digest": "2" * 64,
        "rows": [
            {
                "run_key": chr(ord("a") + index),
                "direction": "forward",
                "payload_relpath": name,
                "candidate_payload_digest": _sha(raw),
            }
            for index, (name, raw) in enumerate(zip(names, raws, strict=True))
        ],
    }
    monkeypatch.setattr(d2a, "_load_manifest", lambda _bundle: manifest)
    calls = 0

    def fail_second(raw: bytes) -> bytes:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("synthetic infrastructure failure")
        return _canonical({"input_sha256": _sha(raw)})

    monkeypatch.setattr(d2a, "_invoke_once", fail_second)
    output_dir = tmp_path / "outputs"
    with pytest.raises(RuntimeError, match="synthetic infrastructure failure"):
        d2a.seal_bundle_once(bundle_dir=bundle, output_dir=output_dir, attempt_id="synthetic-fail")

    attempt = json.loads((output_dir / "attempt.json").read_text())
    assert attempt["status"] == "failed"
    assert len(attempt["completed_outputs"]) == 1
    assert [item["status"] for item in attempt["invocations"]] == ["completed", "failed"]
    assert [item["sequence"] for item in attempt["invocations"]] == [1, 2]
    assert not (output_dir / "output_commitment.json").exists()
    assert len(list((output_dir / "outputs").glob("*.json"))) == 1
