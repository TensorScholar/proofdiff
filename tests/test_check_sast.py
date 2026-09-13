from __future__ import annotations

import copy
import json

from scripts import check_sast


def _policy() -> dict:
    return json.loads(check_sast.POLICY_PATH.read_text(encoding="utf-8"))


def _findings_from_policy(policy: dict) -> list[dict]:
    results = []
    for item in policy["replacement_gate"]["bandit"]["reviewed_findings"]:
        code = (
            "57 return hashlib.sha1(data).hexdigest()"
            if item["test_id"] == "B324"
            else "86 return yaml.load(text, Loader=UniqueKeySafeLoader)"
        )
        results.append(
            {
                "filename": item["path"],
                "test_id": item["test_id"],
                "issue_severity": item["severity"],
                "issue_confidence": item["confidence"],
                "code": code,
            }
        )
    return results


def test_exact_reviewed_finding_multiset_passes() -> None:
    policy = _policy()
    assert (
        check_sast.validate_findings(
            policy,
            _findings_from_policy(policy),
        )
        == []
    )


def test_unexpected_finding_fails() -> None:
    policy = _policy()
    findings = _findings_from_policy(policy)
    findings.append(
        {
            "filename": "src/proofdiff/new_surface.py",
            "test_id": "B602",
            "issue_severity": "HIGH",
            "issue_confidence": "HIGH",
            "code": "1 subprocess.run(value, shell=True)",
        }
    )
    errors = check_sast.validate_findings(policy, findings)
    assert any("unexpected Bandit finding" in item for item in errors)


def test_missing_reviewed_finding_fails() -> None:
    policy = _policy()
    findings = _findings_from_policy(policy)[:-1]
    errors = check_sast.validate_findings(policy, findings)
    assert any("missing reviewed Bandit finding" in item for item in errors)


def test_safe_loader_contract_is_required() -> None:
    policy = copy.deepcopy(_policy())
    findings = _findings_from_policy(policy)
    assert check_sast.validate_findings(policy, findings) == []
