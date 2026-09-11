from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_security_acceptance as security


def _record() -> dict:
    return json.loads(security.RECORD_PATH.read_text(encoding="utf-8"))


def test_security_acceptance_is_valid() -> None:
    assert security.validate_security_acceptance(_record()) == []


def test_codeql_unavailable_cannot_be_represented_as_pass() -> None:
    record = copy.deepcopy(_record())
    record["codeql"]["treated_as_pass"] = True
    findings = security.validate_security_acceptance(record)
    assert any("never be represented as pass" in item for item in findings)


def test_bandit_threshold_cannot_be_weakened() -> None:
    record = copy.deepcopy(_record())
    record["replacement_gate"]["bandit"]["severity_threshold"] = "HIGH"
    findings = security.validate_security_acceptance(record)
    assert any("severity threshold drifted" in item for item in findings)


def test_global_bandit_suppression_is_forbidden() -> None:
    record = copy.deepcopy(_record())
    record["acceptance_semantics"]["global_bandit_test_id_suppression"] = True
    findings = security.validate_security_acceptance(record)
    assert any("global Bandit suppression" in item for item in findings)
