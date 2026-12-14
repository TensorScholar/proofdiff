# proofdiff

Change-conditioned behavioral release gate that diffs agent manifests across models, prompts, tools,
MCP, policy, retrieval, and runtime surfaces, selects implicated protected contracts (expanding
conservatively on unknown impact), and replays paired traces offline with zero LLM judges. Emits a
scoped `PASS` (exit `0`), `REVIEW` (exit `1`), or `BLOCK` (exit `2`) verdict with a closed evidence
bundle verifiable offline.

Case study: https://muhammad-atashi.pages.dev/work/proofdiff · Release: `v0.1.1` (Apache-2.0 · Python 3.11–3.14 · zero mandatory JSON deps)

## Verify

```bash
python -m pip install -e '.[dev]'
pytest
make schemas && make release-check
```

## Measured & Boundaries

- **Validation suite:** `pytest` passes `250 passed` across unit, integration, property, and
  release-metadata suites (branch coverage gate `>= 90%`; `make schemas` and `make release-check`
  verify JSON schemas and distribution checks).
- **Support-agent demo (`examples/support-agent/`):** Deterministic manifest diff selects `2/3`
  contracts (`33.3%` reduction, fallback active), exits `2` (`BLOCK` on `refund.requires_confirmation`
  regression), and writes a closed 14-file checksummed bundle (`proofdiff verify`).
- **Maintained synthetic benchmark (`make benchmark`):** Seeded benchmark (`300` scenarios, `2,000`
  contracts, `200` tools) records `96.52%` mean suite reduction and `1.0` declared-coverage recall
  (by construction on the declared oracle).
- **Not claimed:** Benchmark figures are not claims about production workloads; broader external
  validity and independent third-party validation are not claimed (no independent party is named).
- **Scope limit (What ProofDiff is not):** Bundle checksums verify file integrity, not publisher
  identity; not a runtime authorization gateway, permission-policy differ, live provider runner,
  observability platform, or proof of system safety or compliance.

## Layout

```text
src/proofdiff/domain/     # Canonical manifest/contract/trace models, hashing, InputError taxonomy
src/proofdiff/engine/     # Surface diffing, fail-safe contract selection, offline replay, paired verdict
src/proofdiff/assurance/  # Closed evidence-bundle writer, checksum verification, JSON schemas
src/proofdiff/cli/        # CLI (init, snapshot, diff, select, check, verify) and reporting/
tests/ · benchmarks/      # 250 pytest tests, examples/support-agent/, 300-scenario synthetic benchmark
```

License: [Apache-2.0](LICENSE) · Docs: [architecture](docs/architecture.md) · [evidence model](docs/evidence-model.md) · [limitations](docs/limitations.md)
