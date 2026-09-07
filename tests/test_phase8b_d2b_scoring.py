from __future__ import annotations

import copy
import json

from benchmarks.phase8b import validate_d2b_scoring as scoring


def _record() -> dict[str, object]:
    return json.loads(scoring.GATE_PATH.read_text(encoding="utf-8"))


def test_current_draft_scoring_preregistration_is_structurally_valid() -> None:
    record = _record()
    assert record["scoring_status"] == "draft"
    assert scoring.validate_scoring(record) == []


def test_draft_cannot_authorize_unblind_and_ready_must_authorize_frozen_scorer() -> None:
    record = copy.deepcopy(_record())
    record["d2b_unblind_authorized"] = True
    assert any("draft scoring must not authorize" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["scoring_status"] = "ready"
    assert any("ready scoring must authorize" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_scorer_blob_drift_and_comparator_reordering() -> None:
    record = copy.deepcopy(_record())
    record["frozen_dependencies"]["d2b_scorer"]["git_blob_sha"] = "0" * 40
    assert any("d2b_scorer: Git blob identity drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["strongest_safe_static"]["order"] = list(reversed(record["strongest_safe_static"]["order"]))
    assert any("ordering drifted" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_zero_excess_policy_weakening_and_new_selected_proof_gate() -> None:
    record = copy.deepcopy(_record())
    record["scoring_semantics"]["zero_static_excess_policy"] = "candidate_wins_if_candidate_is_zero"
    assert any("zero-static-excess policy drifted" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["scoring_semantics"]["selected_proof_quality"] = "new_headline_gate"
    assert any("may not invent a selected-proof gate" in finding for finding in scoring.validate_scoring(record))


def test_scoring_rejects_novelty_overclaim_and_premature_next_gate() -> None:
    record = copy.deepcopy(_record())
    record["novelty_boundary"]["status"] = "proven_market_novelty"
    assert any("novelty must remain a hypothesis" in finding for finding in scoring.validate_scoring(record))

    record = copy.deepcopy(_record())
    record["next_gate"]["state"] = "authorized"
    assert any("authorization must remain blocked" in finding for finding in scoring.validate_scoring(record))
