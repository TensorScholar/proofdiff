from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
PHASE = ROOT / "benchmarks" / "phase8b"
RECORD_PATH = PHASE / "security_acceptance.json"
SAST_PATH = ROOT / "scripts" / "check_sast.py"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CODEQL_PATH = ROOT / ".github" / "workflows" / "codeql.yml"


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _expect(findings: list[str], condition: bool, message: str) -> None:
    if not condition:
        findings.append(message)


def validate_security_acceptance(record: dict[str, Any]) -> list[str]:
    findings: list[str] = []

    _expect(
        findings,
        record.get("schema_version") == "phase8b_security_acceptance_v1",
        "security acceptance schema drifted",
    )
    _expect(findings, record.get("phase") == "8B", "phase must remain 8B")
    _expect(
        findings,
        record.get("status") == "ready",
        "security replacement gate must remain ready",
    )
    _expect(
        findings,
        record.get("historical_candidate_observation_state") == "unobserved",
        "security acceptance must precede candidate observation",
    )

    codeql = record.get("codeql")
    if not isinstance(codeql, dict):
        findings.append("codeql record missing")
    else:
        _expect(
            findings,
            codeql.get("status") == "unavailable",
            "CodeQL status must remain unavailable, not pass",
        )
        _expect(
            findings,
            codeql.get("classification") == "github_account_billing_prevented_job_start",
            "CodeQL unavailability classification drifted",
        )
        _expect(
            findings,
            codeql.get("workflow_run_id") == 34622519900,
            "CodeQL evidence run drifted",
        )
        _expect(
            findings,
            codeql.get("head_sha") == "46ca92aeb1393ccf33db732addd946c8dc93a35d",
            "CodeQL evidence head drifted",
        )
        _expect(
            findings,
            codeql.get("job_started") is False,
            "CodeQL job must remain recorded as never started",
        )
        _expect(
            findings,
            codeql.get("treated_as_pass") is False,
            "CodeQL unavailable must never be represented as pass",
        )
        _expect(
            findings,
            codeql.get("replacement_required") is True,
            "CodeQL unavailability must require replacement gate",
        )

    replacement = record.get("replacement_gate")
    if not isinstance(replacement, dict):
        findings.append("replacement_gate missing")
    else:
        _expect(
            findings,
            replacement.get("runner_labels") == ["self-hosted", "macOS", "ARM64"],
            "replacement runner labels drifted",
        )
        _expect(
            findings,
            replacement.get("python_version") == "3.13",
            "replacement Python version drifted",
        )

        bandit = replacement.get("bandit")
        if not isinstance(bandit, dict):
            findings.append("Bandit policy missing")
        else:
            _expect(findings, bandit.get("version") == "1.9.4", "Bandit version drifted")
            _expect(
                findings,
                bandit.get("roots") == ["src", "scripts", "benchmarks"],
                "Bandit scan roots drifted",
            )
            _expect(
                findings,
                bandit.get("severity_threshold") == "MEDIUM",
                "Bandit severity threshold drifted",
            )
            _expect(
                findings,
                bandit.get("confidence_threshold") == "MEDIUM",
                "Bandit confidence threshold drifted",
            )
            _expect(
                findings,
                bandit.get("policy") == "exact_reviewed_finding_multiset",
                "Bandit allowlist semantics drifted",
            )
            reviewed = bandit.get("reviewed_findings")
            _expect(
                findings,
                isinstance(reviewed, list) and len(reviewed) == 11,
                "Bandit reviewed finding cardinality must remain 11",
            )
            if isinstance(reviewed, list):
                ids = [item.get("test_id") for item in reviewed if isinstance(item, dict)]
                _expect(
                    findings,
                    ids.count("B324") == 10 and ids.count("B506") == 1,
                    "Bandit reviewed finding topology drifted",
                )

        audit = replacement.get("dependency_audit")
        _expect(
            findings,
            isinstance(audit, dict)
            and audit.get("tool") == "pip-audit"
            and audit.get("version") == "2.10.1"
            and audit.get("zero_known_vulnerabilities_required") is True,
            "dependency audit contract drifted",
        )

        native = replacement.get("native_security_scan")
        _expect(
            findings,
            isinstance(native, dict)
            and native.get("path") == "scripts/security_scan.py"
            and native.get("required") is True,
            "native security scan contract drifted",
        )

    semantics = record.get("acceptance_semantics")
    if not isinstance(semantics, dict):
        findings.append("acceptance_semantics missing")
    else:
        _expect(
            findings,
            semantics.get("unexpected_bandit_finding_at_or_above_threshold") == "fail",
            "new Bandit finding policy drifted",
        )
        _expect(
            findings,
            semantics.get("global_bandit_test_id_suppression") is False,
            "global Bandit suppression must remain forbidden",
        )
        _expect(
            findings,
            semantics.get("codeql_unavailable_is_not_codeql_pass") is True,
            "CodeQL unavailable/pass distinction drifted",
        )
        _expect(
            findings,
            semantics.get("replacement_gate_must_pass_before_d2_authorization") is True,
            "replacement security gate must precede D2 authorization",
        )

    _expect(findings, SAST_PATH.is_file(), "SAST gate script missing")
    _expect(
        findings,
        not CODEQL_PATH.exists(),
        "unavailable hosted CodeQL workflow must remain removed",
    )

    ci = CI_PATH.read_text(encoding="utf-8")
    for fragment in (
        '"bandit==1.9.4"',
        '"pip-audit==2.10.1"',
        "python scripts/check_sast.py",
        "python scripts/security_scan.py",
        "python -m pip_audit",
    ):
        _expect(
            findings,
            fragment in ci,
            f"CI replacement security gate missing {fragment}",
        )

    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()

    record = _load_json(RECORD_PATH)
    findings = validate_security_acceptance(record)
    if findings:
        raise SystemExit("Security acceptance validation failed:\n" + "\n".join(f"- {item}" for item in findings))

    if args.require_ready and record.get("status") != "ready":
        raise SystemExit("security acceptance is not ready")

    print("Security acceptance validation passed")
    print(f"security_status={record['status']}")
    print("codeql_status=unavailable")
    print("replacement_gate=bandit+native_scan+pip_audit")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
