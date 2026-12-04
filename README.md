<h1 align="center">proofdiff</h1>

<p align="center">
  <strong>Behavioral release gates over manifest diffs and paired fixture traces.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/proofdiff/"><img alt="PyPI" src="https://img.shields.io/pypi/v/proofdiff.svg"></a>
  <a href="https://github.com/TensorScholar/proofdiff/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/TensorScholar/proofdiff/ci.yml.svg?branch=main&amp;label=CI"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-64748b"></a>
</p>

A candidate can remove a required refund approval and expand a destructive tool schema while a smoke test still passes. ProofDiff finds the changed surface, selects the contracts that cover it, replays the supplied baseline and candidate traces, and compares the results. A critical new regression returns `BLOCK`; incomplete coverage triggers conservative fallback instead of an optimistic pass.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TensorScholar/proofdiff/main/docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/TensorScholar/proofdiff/main/docs/assets/architecture-light.svg">
    <img alt="ProofDiff pipeline: normalize inputs, select contracts, replay and compare, then write a verdict and evidence bundle" src="https://raw.githubusercontent.com/TensorScholar/proofdiff/main/docs/assets/architecture-light.svg" width="820">
  </picture>
</p>

## Run the blocked-candidate example

Install the CLI from PyPI, then use the fixtures in a source checkout:

```bash
git clone https://github.com/TensorScholar/proofdiff.git
cd proofdiff
python -m pip install proofdiff

evidence_root="$(python -c 'from pathlib import Path; import tempfile; print(Path(tempfile.mkdtemp()).resolve())')"
NO_COLOR=1 TERM=dumb proofdiff check \
  --baseline examples/support-agent/baseline-manifest.json \
  --candidate examples/support-agent/candidate-block-manifest.json \
  --contracts examples/support-agent/contracts \
  --baseline-traces examples/support-agent/traces/baseline.jsonl \
  --candidate-traces examples/support-agent/traces/candidate-block.jsonl \
  --policy examples/support-agent/policy.json \
  --evidence "$evidence_root/evidence" |
  grep -E '^(Changes|Contracts|Fallback|Decision:)'
```

```text
Changes    6 (high)
Contracts  2 / 3 selected
Fallback   yes
Decision: BLOCK
```

The filter keeps the report short. The unfiltered `check` exits `2` for this `BLOCK` decision and records all five decision reasons, including the critical regression. Verify the closed evidence set:

```bash
proofdiff verify --evidence "$evidence_root/evidence"
```

```text
Verified 14 evidence files
```

Resolving the temporary path matters on macOS: ProofDiff rejects evidence destinations containing symlink components.

## What the gate evaluates

| Capability | Implemented scope |
| --- | --- |
| Semantic diff | Agent configuration, instructions, model/provider, tools and schemas, MCP, policy, retrieval, runtime, source, and unknown surfaces |
| Contract selection | Declared coverage, mandatory critical and `always_run` contracts, and fail-safe expansion for uncovered high-impact changes |
| Fixture replay | Required subsequences, required/forbidden tools, call ceilings, output assertions, minimum lengths, and numeric budgets |
| Paired comparison | `new_regression`, `fixed`, `persistent_failure`, `candidate_missing`, and related baseline/candidate classifications |
| Release decision | `PASS`, `REVIEW`, or `BLOCK` from the effective policy, with stable exit codes |
| Evidence bundle | Fourteen payload files plus `checksums.txt`; verification rejects missing, modified, and unexpected entries |

Replay executes no artifact-supplied code, makes no network calls, and uses no LLM judge. Optional YAML input is available through `proofdiff[yaml]`; the JSON-only core has no mandatory runtime dependency.

## Decision semantics

| Decision | Exit | Meaning |
| --- | ---: | --- |
| `PASS` | 0 | The selected, supplied evidence satisfies the effective policy. |
| `REVIEW` | 1 | Evidence is incomplete, fallback ran, a high-impact capability changed, or a noncritical contract did not pass. |
| `BLOCK` | 2 | A configured critical failure, missing trace, or critical regression occurred. |
| Input/integrity error | 3 | Inputs or the evidence bundle failed validation. |

## CLI

| Command | Purpose |
| --- | --- |
| `proofdiff init` | Create a policy, smoke contract, and workspace README. |
| `proofdiff snapshot` | Canonicalize and protect a manifest; write a snapshot and digest. |
| `proofdiff diff` | Emit the semantic changeset between two manifests. |
| `proofdiff select` | Show the contracts selected for a baseline/candidate pair. |
| `proofdiff check` | Run diff, selection, replay, comparison, decision, and evidence generation. |
| `proofdiff verify` | Verify an existing closed evidence set. |
| `proofdiff --version` | Print the installed version. |

Run `proofdiff COMMAND --help` for the exact input and output options.

## Evidence boundary

Checksums establish bundle integrity, not publisher identity. The packaged Assurance Contract v1 models are auxiliary; `check` does not issue an external receipt or enforce quarantine in another system.

The maintained synthetic benchmark covers 300 scenarios, 2,000 declared contracts, and 200 tools. Its declared-oracle recall and suite-reduction measurements are **not claims about production workloads**. The external Batch 1 record is a null differentiation result, and the CrewAI and AgentGuard examples retain their own frozen scopes. See [the benchmark card](docs/benchmark-card.md) and [example evidence](examples/README.md).

## What ProofDiff is not

- Not a runtime authorization gateway, provider firewall, or secret manager.
- Not a live provider runner, hosted observability service, or general semantic evaluator.
- Not proof that a system is safe, correct, compliant, or regression-free.
- Not a substitute for live integration tests, adversarial review, or human judgment.

## Documentation

[Architecture](docs/architecture.md) · [Evidence model](docs/evidence-model.md) · [Threat model](docs/threat-model.md) · [Limitations](docs/limitations.md) · [Benchmark card](docs/benchmark-card.md)

Part of the [TensorScholar](https://github.com/TensorScholar) deterministic governance stack. Licensed under [Apache-2.0](LICENSE).
