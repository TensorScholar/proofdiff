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


## Independent assurance verification v1

P9-02 adds a separate read-only verifier for the existing product evidence bundle.

It does not trust `decision.json` as the source of truth. The verifier independently recomputes the
bundle identity, checks the closed-set inventory and checksum manifest, validates cross-object
content bindings, reconstructs comparison classifications, and reconstructs the final
PASS/REVIEW/BLOCK status and summary from the included evidence.

The verifier deliberately does not call the producer pipeline, producer decision function, or
evidence writer to validate its own result. Shared code is limited to low-level JSON/JSONL parsing,
canonical hashing, Assurance Contract v1 semantics, and immutable domain enums.

The result remains scoped:

- `VALID` means the supplied bundle is internally integrity-valid and its release decision is
  independently supported by the evidence persisted in that bundle.
- `INVALID` means supplied authoritative evidence contradicts observed bytes or other included
  evidence.
- `UNVERIFIABLE` means essential evidence is absent or unavailable.

Current product bundles intentionally persist trace digests rather than raw traces. Verifier v1 can
therefore validate the selected-ID trace-digest partition but does not claim to independently replay
raw trace evaluation. It also does not authenticate the producer or prove which source bytes a host
executed. External receipts/attestation and protected observation remain later Phase 9 work.

The legacy command remains checksum-only:

```text
proofdiff verify --evidence PATH
```

Independent assurance is opt-in:

```text
proofdiff verify --evidence PATH --assurance
```

An optional previously anchored bundle identity can be supplied to detect cross-run substitution:

```text
proofdiff verify --evidence PATH --assurance \
  --expected-bundle-identity sha256:...
```
