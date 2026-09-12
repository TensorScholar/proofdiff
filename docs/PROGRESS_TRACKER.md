# ProofDiff Progress Tracker

## Project phase

Phase 8B — pre-observation D2 protocol hardening and execution-host verification.

Maturity ladder:

`DESIGN ONLY → IMPLEMENTED → ENGINEERING VERIFIED → EXTERNALLY VALIDATED → PILOT VALIDATED → PRODUCTION VALIDATED → COMMERCIALLY VALIDATED`

Current position: **ENGINEERING VERIFIED for the pre-host-hardening baseline; D2 execution readiness remains blocked pending exact-head sandbox and host verification.**

## Verified main SHA

`165937ad4598abe05c8d24c9b53c7b2091af110c`

## Branch

`phase-8b-gate-d2b-scoring-freeze`

## Pull request

PR #33 — `phase8b: freeze D2b scorer before first historical observation`

Status: **Draft / open**.

## Engineering progress

Completed and machine-validated before the execution-host amendment:

- Python 3.11–3.14 CI passed on exact PR head `e748c76098116b2a6614c1f95d16056cb7a568ce`.
- Conformance passed on that exact head.
- Ruff format/lint, mypy, tests, schemas, architecture and release checks passed.
- Replacement security gate passed with pinned Bandit, native security scan and pinned pip-audit.
- CodeQL is explicitly **unavailable**, not treated as pass, because the GitHub job could not start under the account billing state.
- D2a authorization, observation registry and D2b scoring validators are implemented.
- Durable pre-observation lock and invocation-start marker semantics are implemented.
- Partial attempts conservatively count as observations.
- D2b scorer/comparator/decision semantics are frozen before first historical/control observation.

Execution-host hardening now added in draft form:

- machine-enforced macOS sandbox smoke script;
- sandbox unit tests;
- draft dedicated D2 execution-host contract and validator;
- dedicated route target `proofdiff-d2`;
- exact target runtime Python `3.13.15`;
- target candidate boundary: no network, no GitHub token, no repository checkout or host-home visibility, isolated write scope;
- host readiness explicitly does **not** authorize D2.

## External validation

Not yet established for the Phase 8B D2 thesis.

No independent replication, peer review, external lab validation or customer production evidence is claimed.

## Product readiness

Current product boundary:

> Behavioral change validation, evidence-obligation derivation and auditable omission proof for evolving AI/software systems.

Engineering capability is substantial, but product readiness is not yet validated by external users or production workloads.

## Commercial validation

Not established.

Buyer, budget owner, willingness to pay, urgency, deployment friction and ROI remain unvalidated.

## Completed milestones

- Gate B thresholds frozen.
- Gate D protocol frozen.
- Gate D1 evidence/input bundle frozen.
- D2 preflight frozen on synthetic-only inputs.
- D2a blind execution/sealing protocol implemented.
- D2 observation registry implemented.
- D2b scorer and unblind boundary implemented.
- Architecture/security/scientific/full-diff reviews completed.
- Durable invocation-start provenance added.
- Replacement OSS security gate implemented and exact-head verified.
- Separate development checkout established outside Actions `_work`.
- Dedicated D2 self-hosted runner registration prepared by the operator.
- D2 execution-host contract preregistered in draft form.

## Active work

1. Validate the macOS `sandbox-exec` capability boundary using the machine-enforced CI smoke test.
2. Migrate D2a/D2b from GitHub-hosted Ubuntu to the dedicated `proofdiff-d2` route only after sandbox verification.
3. Isolate the candidate runtime from the repository checkout and host home.
4. Replace Linux-specific archive verification with portable Python SHA-256 verification.
5. Rebind every affected workflow/sealer/registry/preregistration blob while observation remains zero.
6. Re-run full local and exact-head GitHub validation.

## Remaining checklist

- [ ] Sandbox smoke passes on macOS ARM64.
- [ ] Dedicated D2 runner registration independently verified.
- [ ] D2a workflow migrated to dedicated D2 runner.
- [ ] D2b workflow migrated to dedicated D2 runner.
- [ ] Candidate subprocess sandbox integrated and validated.
- [ ] Portable archive SHA verification integrated.
- [ ] Controlled pre-observation blob rebind completed.
- [ ] Full local quality gate passes after migration.
- [ ] Exact-head CI/Conformance/replacement security gate pass after migration.
- [ ] D2b draft → ready state-only transition reviewed.
- [ ] PR #33 merged and mainline verified.
- [ ] Separate state-only D2a authorization PR reviewed and merged.
- [ ] First blind D2a observation executed exactly once under the frozen protocol.
- [ ] D2a artifact/attempt metadata sealed and registered.
- [ ] D2b unblind and frozen scoring executed.
- [ ] Evidence/README/tracker/claims updated from the observed result.
- [ ] External validation initiated.
- [ ] Commercial validation initiated.

## Blockers

Primary blocker: **D2 execution-host isolation is not yet verified.**

GitHub-hosted Ubuntu execution is not currently dependable under the account billing state. A simple switch to the general persistent self-hosted runner is not accepted because routing is not isolation and the candidate boundary must be stronger than environment-variable filtering alone.

## Risks

- Candidate may fail one or more frozen safety/differentiation/maintenance gates.
- Strong static baselines may Pareto-dominate the candidate.
- Persistent self-hosted execution can leak host capabilities unless the candidate subprocess is explicitly sandboxed.
- Protocol complexity itself is an operational/error surface.
- No independent replication exists yet.
- Product-market fit and commercial willingness-to-pay remain untested.

## Supported claims

Supported at the current stage:

- D2b frozen scoring machinery exists and is synthetically validated.
- Frozen comparator/threshold/decision semantics are machine-validated.
- D2 remains pre-observation.
- Historical/control candidate invocation count remains zero.
- Auditability metric is structural completeness of the frozen omission-proof fields, not semantic truth.
- The replacement security gate passed on the last exact engineering-verified head.

## Unsupported claims

Do **not** currently claim:

- D2 superiority over strong static baselines;
- general or production safety;
- market novelty;
- product-market fit;
- customer validation;
- production readiness;
- cryptographic inaccessibility of candidate outputs;
- successful D2 experiment outcome;
- CodeQL pass.

## Latest tests / CI evidence

Last exact engineering-verified pre-host-hardening head:

`e748c76098116b2a6614c1f95d16056cb7a568ce`

Evidence on that head:

- CI #167: success;
- Conformance #165: success;
- security replacement job: success;
- Python 3.11–3.14 jobs: success.

Execution-host hardening commits after that baseline require a new exact-head validation before they may be treated as engineering verified.

## Local / GitHub sync

A dedicated development checkout was created at `~/proofdiff-dev` by the operator and was initially synchronized to `e748c76098116b2a6614c1f95d16056cb7a568ce`.

GitHub branch has since advanced with pre-observation host-hardening commits. The local development checkout must be fetched/fast-forwarded before further terminal work.

## Next critical action

Obtain an exact-head machine result for `scripts/check_d2_sandbox.py` on the macOS ARM64 self-hosted CI runner. Do not migrate or authorize D2 until that evidence is green.

## Important decisions

- No fabricated benchmark or security evidence.
- CodeQL unavailable is not equivalent to CodeQL pass.
- No candidate/corpus/baseline/threshold rescue tuning after observation.
- No first observation until protocol, scorer, security, architecture, tracker and execution host are all verified.
- Dedicated runner routing is necessary but not sufficient for isolation.
- Host readiness does not authorize D2.
- PR #33 remains Draft until all acceptance gates are satisfied.
