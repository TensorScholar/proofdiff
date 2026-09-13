from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from importlib.metadata import version
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "benchmarks" / "phase8b" / "security_acceptance.json"


def _load_policy(path: Path = POLICY_PATH) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("security acceptance policy must be an object")
    return value


def _relative_filename(value: str) -> str:
    path = Path(value)
    if not path.is_absolute():
        return path.as_posix()
    return path.resolve().relative_to(ROOT.resolve()).as_posix()


def _finding_key(item: dict[str, Any]) -> tuple[str, str, str, str]:
    return (
        _relative_filename(str(item["filename"])),
        str(item["test_id"]),
        str(item["issue_severity"]).upper(),
        str(item["issue_confidence"]).upper(),
    )


def _expected_counter(policy: dict[str, Any]) -> Counter[tuple[str, str, str, str]]:
    reviewed = policy["replacement_gate"]["bandit"]["reviewed_findings"]
    return Counter(
        (
            str(item["path"]),
            str(item["test_id"]),
            str(item["severity"]).upper(),
            str(item["confidence"]).upper(),
        )
        for item in reviewed
    )


def validate_findings(
    policy: dict[str, Any],
    findings: list[dict[str, Any]],
) -> list[str]:
    errors: list[str] = []
    expected = _expected_counter(policy)
    actual = Counter(_finding_key(item) for item in findings)

    unexpected = actual - expected
    missing = expected - actual

    for key, count in sorted(unexpected.items()):
        errors.append(f"unexpected Bandit finding x{count}: {key}")
    for key, count in sorted(missing.items()):
        errors.append(f"missing reviewed Bandit finding x{count}: {key}")

    for item in findings:
        path, test_id, _, _ = _finding_key(item)
        code = str(item.get("code", ""))

        if (
            test_id == "B324"
            and (path, test_id, "HIGH", "HIGH") in expected
            and "hashlib.sha1" not in code
            and "sha1(" not in code
        ):
            errors.append(f"{path}: reviewed B324 no longer points to SHA-1 Git-object code")

        if path == "src/proofdiff/engine/io.py" and test_id == "B506":
            source = (ROOT / path).read_text(encoding="utf-8")
            required = (
                "class UniqueKeySafeLoader(yaml.SafeLoader)",
                "yaml.load(text, Loader=UniqueKeySafeLoader)",
            )
            for fragment in required:
                if fragment not in source:
                    errors.append(f"io.py reviewed B506 SafeLoader contract drifted: missing {fragment!r}")

    return errors


def run_bandit(policy: dict[str, Any]) -> list[dict[str, Any]]:
    bandit = policy["replacement_gate"]["bandit"]
    expected_version = str(bandit["version"])
    installed = version("bandit")
    if installed != expected_version:
        raise RuntimeError(f"Bandit version drifted: expected {expected_version}, got {installed}")

    command = [
        sys.executable,
        "-m",
        "bandit",
        "-q",
        "-r",
        *[str(item) for item in bandit["roots"]],
        "--severity-level",
        str(bandit["severity_threshold"]).lower(),
        "--confidence-level",
        str(bandit["confidence_threshold"]).lower(),
        "-f",
        "json",
    ]

    completed = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode not in {0, 1}:
        raise RuntimeError("Bandit execution failed:\n" + completed.stderr.strip())

    value = json.loads(completed.stdout)
    results = value.get("results")
    if not isinstance(results, list):
        raise RuntimeError("Bandit JSON results missing")
    return [item for item in results if isinstance(item, dict)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--policy",
        type=Path,
        default=POLICY_PATH,
    )
    args = parser.parse_args()

    policy = _load_policy(args.policy)
    findings = run_bandit(policy)
    errors = validate_findings(policy, findings)

    if errors:
        raise SystemExit("SAST gate failed:\n" + "\n".join(f"- {item}" for item in errors))

    print("SAST gate passed")
    print(f"bandit_version={policy['replacement_gate']['bandit']['version']}")
    print(f"reviewed_findings={len(findings)}")
    print("unexpected_findings=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
