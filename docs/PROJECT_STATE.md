# Project State

This document is the canonical repository-level engineering state summary for ProofDiff. It records durable facts only. Machine-readable Phase 8B records remain authoritative for their individual protocol fields.

## Canonical repository

- Repository: `TensorScholar/proofdiff`
- Canonical integration branch: `refs/heads/main`
- Canonical main SHA at this state capture: `19bba68f815b6ce8cc807d872b2e23ef465b1937`
- Canonical main tree at this state capture: `02917ac0843f6021962c071c41deedc1f4a97872`
- Latest completed engineering merge at this state capture: PR #36, `phase8b: transport-only D2a refreeze validation`
- GitHub `main` is the canonical integration source. Local repositories are mirrors only and must not be used as independent sources of repository truth.

A documentation-only canonicalization merge may advance `main` beyond the captured SHA above. The live `refs/heads/main` ref is authoritative for the current integration head.

## Engineering readiness versus scientific validation

Phase 8B pre-observation engineering is present on canonical `main`, including the D2a and D2b workflows, D2 execution-host validation, host binding, D2a authorization and observation validation, D2b scoring validation, replacement security acceptance, sandbox validation, SAST validation, and corresponding tests.

This is engineering readiness only. It is not evidence that the Phase 8B D2 scientific observation succeeded or even began.

## Current scientific state

Canonical repository state is pre-observation:

- `authorization_status = draft`
- `d2_execution_authorized = false`
- `authorization_phrase = NOT_AUTHORIZED`
- `observation_status = unobserved`
- `historical_candidate_invocation_count = 0`
- `attempt_history = []`
- no D2a observation lock is present
- no durable D2a invocation-start marker is present
- no candidate-output evidence is recorded
- no empirical D2 evidence is recorded
- D2b scientific execution remains blocked on a sealed D2a observation

Historical D2a workflow failures occurred before the observation boundary and did not create an observation lock, durable invocation-start marker, candidate invocation, candidate output, or empirical D2 result.

## Runner separation

General engineering CI uses the general self-hosted macOS ARM64 runner pool, including the `proofdiff-mac` runner.

Scientific D2 execution is isolated to the dedicated `proofdiff-d2-mac` runner through the dedicated D2 routing contract. General engineering work and Phase 9 engineering must not use the D2 runner.

## Next phase

The next engineering phase is the **Phase 9.0 Implementation Reality Audit**: a read-only assessment of what ProofDiff actually enforces today versus what the research protocol expects.

Phase 9 implementation is not authorized by this state record.
