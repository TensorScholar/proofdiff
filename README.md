<h1 align="center">proofdiff</h1>

<p align="center">
  <strong>Behavioral release gates for agent changes. Offline, deterministic, zero LLM judges.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/proofdiff/"><img alt="PyPI" src="https://img.shields.io/pypi/v/proofdiff.svg"></a>
  <a href="https://github.com/TensorScholar/proofdiff/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/TensorScholar/proofdiff/ci.yml.svg?branch=main&amp;label=CI"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-64748b"></a>
</p>

You tighten an agent's instructions and widen one tool schema. Unit tests stay green and the smoke prompt looks fine—until staging reveals the agent stopped requesting approval before issuing a destructive tool call.

### Why not pytest or an LLM-as-a-judge suite?

Running every trace on every change is slow and noisy, while LLM judges add API cost, nondeterminism, and flaky CI blocks. **ProofDiff** diffs agent manifests by surface, selects only the contracts covering what changed (expanding conservatively when a high-impact edit lacks coverage), and replays paired traces completely offline with zero network calls or model variance.

## Quickstart

Install from PyPI. Because the sample manifests and traces live in `examples/support-agent/` (not packaged in the wheel), clone the repository to run the blocked-candidate walkthrough:

```bash
python -m pip install proofdiff
git clone https://github.com/TensorScholar/proofdiff.git
cd proofdiff

proofdiff check \
  --baseline examples/support-agent/baseline-manifest.json \
  --candidate examples/support-agent/candidate-block-manifest.json \
  --contracts examples/support-agent/contracts \
  --baseline-traces examples/support-agent/traces/baseline.jsonl \
  --candidate-traces examples/support-agent/traces/candidate-block.jsonl \
  --policy examples/support-agent/policy.json \
  --evidence ./evidence
```

```text
PROOFDIFF  RELEASE ASSURANCE

Baseline   sha256:93174daa042fb0224d9a1c92f83800fd3521144f11e209b3bc2bdf7a14514855
Candidate  sha256:f7e6eba9d4f902fdea41b3ed1842a1319bc8c99fe60d0ab57503c158df270b12

Changes    6 (high)
Contracts  2 / 3 selected
Reduction  33.3%
Fallback   yes

Results
  passed   1
  failed   1
  missing  0
  regressions 1

Decision: BLOCK
  - CRITICAL_CONTRACT_FAILED: critical contract refund.requires_confirmation failed
  - NEW_CRITICAL_REGRESSION: critical behavior regressed: refund.requires_confirmation
  - UNCOVERED_HIGH_IMPACT_CHANGE: 2 high-impact change(s) have no direct contract coverage
  - HIGH_RISK_CAPABILITY_CHANGED: 2 high-risk tool or capability change(s) require review
  - FAIL_SAFE_FALLBACK_APPLIED: contract selection expanded because impact analysis was incomplete
```

`proofdiff check` exits `2` on `BLOCK` and writes a closed 14-file evidence bundle (`checksums.txt` rejects missing, modified, or unexpected files; symlinked destination paths are rejected). Verify it offline:

```bash
proofdiff verify --evidence ./evidence
```

```text
Verified 14 evidence files
```

## How the gate decides

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TensorScholar/proofdiff/main/docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/TensorScholar/proofdiff/main/docs/assets/architecture-light.svg">
    <img alt="ProofDiff pipeline: normalize inputs, select contracts, replay and compare, then write a verdict and evidence bundle" src="https://raw.githubusercontent.com/TensorScholar/proofdiff/main/docs/assets/architecture-light.svg" width="820">
  </picture>
</p>

| Decision | Exit | Trigger |
| --- | ---: | --- |
| `PASS` | `0` | Selected, supplied evidence satisfies the effective policy. |
| `REVIEW` | `1` | Coverage is incomplete, fallback ran, a high-impact surface changed, or a noncritical contract failed. |
| `BLOCK` | `2` | A configured critical failure, missing trace, or critical regression occurred. |
| Error | `3` | Inputs or the evidence bundle failed validation. |

Four deterministic stages run inside `proofdiff check`: semantic diff across agent surfaces (config, instructions, model/provider, tool schemas, MCP, policy, retrieval, runtime, source, unknown); fail-safe contract selection; offline fixture replay (tool subsequences, forbidden tools, call ceilings, output assertions, numeric budgets—zero artifact-supplied code and zero mandatory runtime deps for JSON; add `proofdiff[yaml]` for YAML); and paired classification (`new_regression`, `fixed`, `persistent_failure`, `candidate_missing`) with a checksummed evidence bundle.

## CLI

| Command | Purpose |
| --- | --- |
| `proofdiff init` | Scaffold a starter policy and smoke contract in the current directory. |
| `proofdiff snapshot` | Canonicalize and hash an agent manifest. |
| `proofdiff diff` | Emit the semantic changeset between two manifests. |
| `proofdiff select` | Inspect which contracts are selected for a baseline/candidate pair. |
| `proofdiff check` | Run diff, selection, replay, comparison, verdict, and evidence bundling. |
| `proofdiff verify` | Verify an existing closed evidence bundle. |
| `proofdiff --version` | Print the installed version. |

Run `proofdiff COMMAND --help` for full options.

## Documentation

[Architecture](docs/architecture.md) · [Evidence model](docs/evidence-model.md) · [Threat model](docs/threat-model.md) · [Limitations](docs/limitations.md) · [Benchmark card](docs/benchmark-card.md) · [Example evidence](examples/README.md)

## Current Scope

Bundle checksums verify file integrity, not publisher identity, and `check` does not issue external receipts or enforce runtime quarantine in another system. The maintained synthetic benchmark (300 scenarios, 2,000 contracts, 200 tools) measures declared-oracle recall and suite reduction—those figures are **not claims about production workloads** (see the [benchmark card](docs/benchmark-card.md) and [example evidence](examples/README.md)).

### What ProofDiff is not

- Not a runtime authorization gateway, provider firewall, or secret manager.
- Not a live provider runner, hosted observability service, or general semantic evaluator.
- Not proof that a system is safe, correct, compliant, or regression-free.
- Not a substitute for live integration tests, adversarial review, or human judgment.

Part of the [TensorScholar](https://github.com/TensorScholar) stack. Licensed under [Apache-2.0](LICENSE).
