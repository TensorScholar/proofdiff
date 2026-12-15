# proofdiff

ProofDiff diffs agent manifests across models, prompts, tools, MCP, policy, retrieval, and runtime surfaces, then selects the protected contracts affected by that change (expanding conservatively when impact is unknown) and replays paired traces offline without LLM judges. It exits `0` (`PASS`), `1` (`REVIEW`), or `2` (`BLOCK`) and writes a checksummed evidence bundle you can verify offline.

Case study: https://muhammad-atashi.pages.dev/work/proofdiff | Release: `v0.1.1` (Apache-2.0, Python 3.11–3.14, zero mandatory JSON deps)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/release-gate-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/release-gate-light.svg">
  <img alt="ProofDiff release gate: manifest diffing, conservative contract selection, offline trace replay, and checksummed PASS/REVIEW/BLOCK bundle" src="assets/release-gate-light.svg" width="880">
</picture>

## Verify

```bash
python -m pip install -e '.[dev]'
pytest
make schemas && make release-check
```

## Checks & What ProofDiff Is Not

- **Test suite:** `pytest` passes `250 passed` across unit, integration, property, and release-metadata suites (branch coverage gate `>= 90%`; `make schemas` and `make release-check` validate schemas and distributions).
- **Support-agent demo (`examples/support-agent/`):** Deterministic manifest diff selects `2/3` contracts (`33.3%` reduction, fallback active), exits `2` (`BLOCK` on `refund.requires_confirmation` regression), and writes a 14-file checksummed bundle (`proofdiff verify`).
- **Synthetic benchmark (`make benchmark`):** Seeded benchmark (`300` scenarios, `2,000` contracts, `200` tools) records `96.52%` mean suite reduction and `1.0` declared-coverage recall (by construction on the declared oracle).

What ProofDiff is not: benchmark figures are not claims about production workloads, and no external or third-party validation is claimed. Bundle checksums verify file integrity rather than publisher identity. ProofDiff is not a runtime authorization gateway, permission-policy differ, live provider runner, observability platform, or proof of safety or compliance.

## Layout

```text
src/proofdiff/domain/     # Canonical manifest/contract/trace models, hashing, InputError taxonomy
src/proofdiff/engine/     # Surface diffing, fail-safe contract selection, offline replay, paired verdict
src/proofdiff/assurance/  # Closed evidence-bundle writer, checksum verification, JSON schemas
src/proofdiff/cli/        # CLI (init, snapshot, diff, select, check, verify) and reporting/
tests/ · benchmarks/      # 250 pytest tests, examples/support-agent/, 300-scenario synthetic benchmark
```

License: [Apache-2.0](LICENSE) | Docs: [architecture](docs/architecture.md) · [evidence model](docs/evidence-model.md) · [limitations](docs/limitations.md)
