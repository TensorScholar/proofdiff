# Evidence model

A ProofDiff result is a scoped release assertion, not a universal safety claim.

```text
normalized manifests
  → semantic change set
  → selected contract definitions and selection reasons
  → baseline/candidate trace digests and replay results
  → paired classifications
  → effective policy
  → PASS / REVIEW / BLOCK
  → claims, provenance, report, and checksums
```

## Consistency requirements

Before generation, ProofDiff treats manifests, traces, contracts, policy, and the final report as
the authoritative inputs. It independently recomputes and compares every derived layer:

- semantic changeset from the protected manifests;
- impacted selection from the changeset and contract definitions;
- baseline and candidate results from selected contracts and traces;
- paired comparisons from those results;
- effective policy defaults and the final decision.

Generation fails if any supplied derived value disagrees with the recomputation. Manifests must also
be normalized and contain no unprotected secret-like configuration values. This prevents the Python
API from packaging a forged PASS decision or a selection/result set inconsistent with its inputs.

## Closed-set bundle

The set of evidence files is fixed for the schema version. `checksums.txt` covers every other file
and cannot cover itself. Verification rejects missing, unexpected, duplicate, nested, symlinked, or
modified entries.

`trace-digests.json` records canonical digests, not raw trace bodies. This limits evidence exposure
while preserving identity linkage. Selected contract definitions and the effective policy are
included so a reviewer can inspect what was actually evaluated.

## Authenticity boundary

SHA-256 checksums detect mutation relative to the supplied checksum file. They do not identify the
producer. GitHub artifact attestations, Sigstore, or another protected signing process should bind
release evidence to a publisher identity.


## Evidence & Assurance Contract v1

The Phase 9 assurance contract classifies evidence independently from product outcome:

- `ESSENTIAL`: absence makes the relevant assurance claim `UNVERIFIABLE`; tampering is `INVALID`.
- `OPTIONAL`: absence has no automatic assurance effect; supplied optional evidence must still be
  internally valid.
- `DERIVED`: absence is `UNVERIFIABLE` only when a claim requires that derivation; contradiction
  or tampering is `INVALID`.
- `EXTERNAL_RECEIPT`: reserved for independently anchored receipts/attestations. P9-01 defines the
  class but does not implement a receipt mechanism.

The verifier-result model contains assurance status, execution state, optional product outcome,
subject identities, evidence completeness, verified bindings, violations, unverifiable reasons,
environment-equivalence results, verifier identity, input-bundle identity, and quarantine
semantics. It intentionally contains no numerical trust score.

### Integrity versus uncertainty

`INVALID` means available authoritative evidence contradicts itself, declared identity does not
match actual evidence, or supplied evidence is tampered.

`UNVERIFIABLE` means the available evidence is insufficient to establish the requested claim
without inventing certainty. Missing essential evidence and unsupported provenance belong here
unless a narrower contract explicitly defines the absence itself as a violation.

This distinction allows a benchmark result such as `BLOCK` to remain a valid, correctly observed
result rather than being mislabeled an integrity failure.


## Independent assurance verification

P9-02 adds a separate, read-only assurance-verification surface. It consumes a versioned
`proofdiff.assurance.input.v1` manifest plus a closed set of evidence files. The verifier recomputes
content digests, bundle identity, subject bindings, execution-attempt consistency, lifecycle
transitions, and environment equivalence without invoking `engine/pipeline.py`, the producer
evidence writer, or the producer's final decision function.

The legacy `proofdiff verify` command keeps its existing checksum/closed-set semantics.
Independent assurance is opt-in through `proofdiff verify-assurance`.

A supplied `PASS`, `REVIEW`, or `BLOCK` outcome is not automatically treated as independently
verified. The current product evidence bundle stores trace digests rather than the raw traces
required to reconstruct replay and decision semantics. When an assurance input asks the verifier
to attest such an outcome without sufficient raw material, the verifier reports
`UNVERIFIABLE` rather than importing producer decision logic or inventing certainty.

The verifier distinguishes contradiction from absence:

- mismatched bytes, digests, identities, bindings, lifecycle transitions, or required-equal
  environment fields produce `INVALID`;
- missing essential or claim-required evidence produces `UNVERIFIABLE`;
- absent optional evidence has no automatic assurance effect.

P9-02 does not implement external receipts, signing, protected observation state, release
quarantine enforcement, or any D2 execution.


### Identity-binding rule

P9-02 distinguishes a syntactically valid identity declaration from a verified binding. Declaring a
repository, source revision/tree, candidate, workflow, evaluator, scorer, or execution-attempt
identity is insufficient by itself. At least one digest-valid evidence object must carry the same
binding before that identity can contribute to a `VALID` assurance result. Conflicting bindings in
digest-valid evidence are `INVALID`; a declared identity with no supporting digest-valid binding is
`UNVERIFIABLE`.

The independently recomputed evidence-bundle identity is defined over the assurance input manifest
plus the actual evidence inventory/digests. A producer-supplied `evidence_bundle` declaration is
excluded from that digest calculation to avoid self-reference, then compared against the recomputed
identity when present.
