# Architecture

ProofDiff is a local-first modular monolith with a functional core and imperative shell. The
architecture is intentionally small: release assurance benefits more from transparent semantics
and reproducibility than from distributed infrastructure.

```text
Untrusted files / CLI
        │
        ▼
Input validation and canonicalization
        │
        ├── manifest snapshot and semantic diff
        ├── impact-based contract selection
        ├── deterministic fixture replay
        ├── baseline/candidate comparison
        ├── decision policy
        └── closed-set evidence generation
```

## Modules

- `domain/models.py`: immutable release-assurance data structures and enums.\n- `domain/assurance.py`: assurance-state, evidence-class, lifecycle, environment, and verifier-result models.
- `engine/io.py`: bounded strict JSON/JSONL and optional safe YAML I/O; atomic writes.
- `engine/canonical.py`: finite JSON normalization, digests, and secret-key helpers.
- `engine/manifest.py`: manifest validation, snapshotting, and secret-value protection.
- `engine/diff.py`: conservative change classification and schema-direction analysis.
- `engine/contracts.py`: behavioral-contract parsing and semantic validation.
- `engine/selector.py`: declared-impact selection plus fail-safe fallback.
- `engine/traces.py`: normalized deterministic fixture traces.
- `engine/replay.py`: invariant evaluation with no network or code execution.
- `engine/comparison.py`: paired baseline/candidate classifications.
- `engine/decision.py`: explicit PASS/REVIEW/BLOCK policy.
- `engine/evidence.py`: scoped claims, provenance, closed-set checksums, and verification.\n- `engine/assurance.py`: Assurance Contract v1 loading, identity semantics, lifecycle checks, and environment equivalence.
- `verifier/core.py`: read-only independent bundle, binding, comparison, and decision-semantic verification.
- `engine/pipeline.py`: application orchestration.
- `cli/main.py`: exit-code-stable command-line shell.

## Dependency rules

1. Domain models import no engine, CLI, or reporting modules.
2. Deterministic engines do not perform network access.
3. Filesystem effects are limited to I/O, pipeline, evidence, snapshot, and CLI boundaries.
4. Decision logic consumes normalized domain values; it does not read files or invoke models.
5. Reporting renders existing decisions; it cannot change decision status.
6. Critical release decisions do not depend on an LLM judge.

## Trust boundaries

Manifests, contracts, traces, and policies are untrusted. Input parsers reject duplicate keys,
non-finite values, malformed identifiers, unsafe symlinks, ambiguous types, and configured size
limits. Tool-schema property names remain visible for compatibility analysis, while credential
literals in secret-like configuration fields and schema defaults/examples are replaced with
one-way digests before persistence.

The evidence verifier treats a bundle as a closed set. It rejects path traversal, duplicate
checksum entries, symlinks, directories, missing files, extra files, and content mismatches.
Checksums do not authenticate the producer; use an external signature or build attestation.

## Determinism

Identical normalized inputs produce identical semantic digests, selections, replay results, and
decisions. Evidence provenance contains generation time and platform metadata, so the entire bundle
is not byte-identical across runs; the decision inputs and content digests remain inspectable.

## Assurance contract boundary

Phase 9 introduces a versioned **Evidence & Assurance Contract v1** without changing Phase 8B
scientific state or execution semantics. The canonical contract is packaged at
`proofdiff/assurance/contract-v1.json` and is structurally governed by checked-in JSON Schemas.

The contract keeps three independent dimensions:

- execution state: whether an attempt did not start, completed, hit an infrastructure error, or
  timed out;
- assurance state: `VALID`, `INVALID`, or `UNVERIFIABLE`;
- product/benchmark outcome: existing `PASS`, `REVIEW`, or `BLOCK` semantics.

A completed execution can therefore be integrity-valid while producing a `BLOCK` outcome.
Assurance status is never a substitute for product or benchmark judgment.

Identity definitions state what each identifier binds and what it cannot prove. In particular, Git
object identities bind declared Git objects but do not by themselves prove which bytes a host
executed. Environment equivalence is policy-based rather than a host fingerprint: platform,
architecture, dependencies, runner class, sandbox policy, and critical environment are
integrity-relevant; Python patch versions may be equivalent within a declared major/minor policy;
hostname, timestamps, and temporary paths are informational.

Lifecycle semantics are monotonic and versioned separately from Phase 8B observation state.
`quarantined` and `released` are terminal for a given verifier result; later evidence requires a
new verification result rather than mutation of the old one. P9-01 defines quarantine semantics
only. It does not implement release enforcement, external attestation, protected observation state,
or scientific execution.

## Independent verifier boundary

P9-02 adds a read-only verifier under `proofdiff.verifier`. It does not call
`engine/pipeline.py`, `engine/decision.py`, or the evidence writer to establish its result.
Shared dependencies are limited to low-level parsing, canonical hashing, Assurance Contract v1
types/semantics, and immutable domain enums.

For the current product evidence bundle, verifier v1 independently checks:

- the fixed bundle inventory and actual file digests;
- the checksum manifest against observed bytes;
- manifest content digests against changeset/provenance bindings;
- policy and selected-contract provenance digests;
- the selected contract/result/comparison identifier closed set;
- comparison classifications reconstructed from baseline/candidate result records;
- trace-digest partition consistency with the selected set;
- PASS/REVIEW/BLOCK status and decision summary reconstructed from the included derived evidence;
- claims scope consistency;
- an optional expected bundle identity for cross-run substitution detection.

A `VALID` verifier result is deliberately scoped. It means the supplied product evidence bundle is
internally integrity-valid and its release decision is independently reconstructable from the
evidence included in that bundle. It does **not** prove producer authenticity, which source bytes a
host executed, or replay raw traces that are intentionally not persisted in the product bundle.
Those boundaries require later attestation/protected-observation work or additional evidence.
`INVALID` means supplied authoritative evidence contradicts observed bytes or other included
evidence. `UNVERIFIABLE` means essential evidence is absent or unavailable without inventing
certainty.

Legacy `proofdiff verify --evidence ...` retains checksum-only compatibility. Independent assurance
is opt-in via `proofdiff verify --evidence ... --assurance`.

## Compatibility contract for v0.1.x

This section records the compatibility decisions accepted for the stable `v0.1.0` line. Release
candidates remain pre-stable, but any deviation from these decisions before `v0.1.0` must be
intentional and documented.

### Runtime and platform

- Supported CPython versions are 3.11, 3.12, 3.13, and 3.14.
- The release-blocking CI matrix covers CPython 3.11–3.14 on the general self-hosted macOS ARM64
  runner pool. The canonical release build additionally reruns validation on GitHub-hosted Ubuntu
  with CPython 3.13. Windows is not a compatibility guarantee until equivalent CI coverage exists.
- YAML input is an optional capability exposed through the `proofdiff[yaml]` extra; JSON-only use
  has no mandatory runtime dependency.
- The canonical distribution channel for the `0.1.x` line is GitHub Releases. PyPI is not part of
  the compatibility contract unless it is explicitly introduced in a later release decision.

### Stable public surfaces

The following surfaces are compatibility-controlled after stable `v0.1.0`:

1. The documented CLI commands and required flags for `init`, `snapshot`, `diff`, `select`, `check`,
   and `verify`, plus `proofdiff --version`.
2. CLI process status semantics: `0` for PASS/success, `1` for REVIEW, `2` for BLOCK, and `3` for
   input, integrity, or verification errors. Human-readable console wording is not a machine API.
3. The package-level Python interface exported by `proofdiff.__all__`: `CheckRequest`, `Decision`,
   `DecisionStatus`, `run_check`, and `__version__`. Imports from internal `proofdiff.engine`,
   `proofdiff.domain`, `proofdiff.cli`, or `proofdiff.reporting` modules are not compatibility
   promises unless separately documented.
4. The checked-in manifest, contract, trace, and policy JSON Schemas under `schemas/`.
5. The documented closed-set evidence-bundle file layout and the semantics required by
   `proofdiff verify`.

### Schema evolution

The current input schemas are versioned with the ProofDiff package rather than by a required
in-document schema-version field. Within `0.1.x`, additive optional fields are permitted when older
readers remain functional. Adding new required fields, removing accepted fields, changing an
existing field's meaning, or tightening validation in a way that rejects previously valid `0.1.x`
inputs is a breaking change and requires either a new explicitly versioned schema surface or the
`0.2.0` line.

The same rule applies to evidence semantics: additive metadata may be introduced only when the
closed-set verifier and supported `0.1.x` consumers remain compatible. Renaming/removing evidence
files or changing the meaning of decision/provenance fields is breaking.

### Versioning and deprecation

After stable `v0.1.0`, patch releases in the `0.1.x` line must not intentionally break the public
surfaces above. A breaking change requires `0.2.0` or a separately versioned opt-in surface. When a
surface can be retired without an urgent security requirement, deprecation should be documented
before removal. Security fixes may reject previously accepted unsafe input when preserving the old
behavior would violate an explicit security invariant; such changes must be called out in release
notes.

Benchmark values, report prose, internal module layout, implementation details, and ordering of
non-contractual diagnostic text are not compatibility guarantees.

## Canonical repository and engineering state

GitHub is the canonical integration source for ProofDiff. The canonical repository is
`TensorScholar/proofdiff`, and the live `refs/heads/main` ref is authoritative. Local repositories
are mirrors only and must not be treated as independent sources of repository truth.

The Phase 9.0 state audit began from canonical `main`
`19bba68f815b6ce8cc807d872b2e23ef465b1937` (tree
`02917ac0843f6021962c071c41deedc1f4a97872`), whose latest completed engineering merge was PR
#36, `phase8b: transport-only D2a refreeze validation`. Documentation-only canonicalization may
advance `main`; the live branch ref remains authoritative rather than this historical state-capture
SHA.

Phase 8B pre-observation engineering is present on canonical `main`, including D2a/D2b workflows,
execution-host and host-binding validation, D2a authorization and observation validation, D2b
scoring validation, replacement security acceptance, sandbox validation, SAST validation, and
corresponding tests. This is engineering readiness, not scientific validation or experimental
success.

The canonical scientific state remains pre-observation:

- `authorization_status = draft`;
- `d2_execution_authorized = false`;
- `authorization_phrase = NOT_AUTHORIZED`;
- `observation_status = unobserved`;
- `historical_candidate_invocation_count = 0`;
- `attempt_history = []`;
- no D2a observation lock or durable invocation-start marker exists;
- no candidate-output or empirical D2 evidence is recorded;
- D2b scientific execution remains blocked on a sealed D2a observation.

Historical D2a transport failures occurred before the observation boundary and did not create an
observation lock, durable invocation-start marker, candidate invocation, candidate output, or
empirical D2 result.

General engineering CI uses the general self-hosted macOS ARM64 runner pool, including
`proofdiff-mac`. Scientific D2 execution is isolated behind the dedicated `proofdiff-d2` routing
contract used by `proofdiff-d2-mac`; general engineering and Phase 9 engineering must not use that
runner.

The next engineering phase is the **Phase 9.0 Implementation Reality Audit**, which compares actual
implementation and enforcement with the research protocol. This state record does not authorize
Phase 9 implementation or any D2 scientific execution.

## Extension policy

Adapters for OpenTelemetry, MCP inventory, or provider trace formats should normalize external
data into the existing manifest and trace contracts. They must remain outside the critical core and
must not silently weaken validation. A hosted service, dashboard, distributed scheduler, and LLM
judge are explicitly outside the release-candidate architecture.
