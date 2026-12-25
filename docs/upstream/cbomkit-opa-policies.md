# Proposal draft: BSI, BaFin and NIS CG policies for CBOMkit's OPA compliance interface

Status: **draft, not submitted**. Nothing in this document has been sent to or
discussed with the CBOMkit maintainers.

Target: [cbomkit/cbomkit](https://github.com/cbomkit/cbomkit), last stable
release 2.5.0 (`docs/OPA_COMPLIANCE.md`, `opa/`,
`com.ibm.infrastructure.compliance.service.opa`). Default branch `main`
still carries that interface as of 20.12.2026. Branch `3.x` does not.

## Motivation

CBOMkit 2.5.0 can delegate compliance checks to Open Policy Agent. The bundled
`quantum_safe` policy answers one question: is an asymmetric algorithm on a
list of quantum-safe algorithms? Operators in regulated sectors also need to
know which published requirement an asset touches, and by when it has to be
migrated. That information exists in public documents, but not as policies
CBOMkit can load.

## What is offered

Three Rego policies from pqtrail, a PQC migration audit tool, exported for the
CBOMkit interface:

| CBOMkit policy name | Source |
| --- | --- |
| `tr_02102_1` | BSI TR-02102-1, version 2026-01 |
| `bafin_am_11_2026` | BaFin Aufsichtsmitteilung 11/2026 (BA), 2026-12-07 |
| `nis_cg_roadmap` | NIS Cooperation Group PQC roadmap, 2025-06; secondary citation, as summarised in BaFin AM 11/2026 section 2 |

The policies are an independent reading of these documents. BSI, BaFin and the
NIS Cooperation Group have not reviewed or endorsed them. Points that could not
be verified in the source texts are listed with the policies, for example in
`policy/tr-02102-1/UNVERIFIED.md`.

Each finding names the rule, and its value carries severity, deadline,
evaluation date and the cited section:

```json
{
  "bom-ref": "crypto:x25519",
  "result": "quantum-vulnerable",
  "rule": "TR02102-1-CLASSIC-KA",
  "property": "severity",
  "value": "medium; deadline 2031-12-31; evaluated as of 2026-06-01; BSI TR-02102-1 2026-01 section 2.1, 2.3 (Table 2.2), p. 28, 30"
}
```

## Interface fit

No change to CBOMkit is needed. Each export is a directory with a `.manifest`:

| Path | Package | Purpose |
| --- | --- | --- |
| `policies/<name>.rego` | `policies.<name>` | `findings`, the only rule CBOMkit reads |
| `pqtrail_cbomkit/<name>.rego` | `pqtrail_cbomkit.<name>` | Translation, evaluation date, stated limitations |
| `pqtrail/<policy>/*.rego` | `pqtrail.<package>` | The original policy, byte for byte |

`package policies.<name>` with a rule `findings` produces the same document as
`package policies` with a rule `<name>.findings`, which the CBOMkit guide
describes. The longer package path gives each bundle its own root, so several
exports can be loaded into one OPA.

The severity is pqtrail's own judgement. None of the cited documents rates
individual algorithms.

`result` is derived from the asset, not from the rule, and is the same for all
findings of an asset:

| Asset | `result` |
| --- | --- |
| Algorithm could not be determined | `unknown` |
| Classical asymmetric, also if the name mentions a post-quantum scheme | `quantum-vulnerable` |
| Post-quantum or hybrid, no finding objects to it | `quantum-safe` |
| Post-quantum or hybrid, at least one finding objects (for example ML-KEM-512 under TR-02102-1) | `unknown` |
| Name and structured fields contradict each other, no classical reading | `unknown` |
| Symmetric, hash, MAC, KDF, random generator, only info findings | `na` |
| Symmetric, hash, MAC, KDF or random generator with a finding above info (MD5, SHA-1, ECB, 3DES, RC4, …) | `quantum-vulnerable` |
| Anything else, including keys and certificates the policy reports on | `unknown` |

### Loading

```sh
opa run --server ./tr_02102_1 ./bafin_am_11_2026     # plain directories
opa run --server --bundle ./tr_02102_1               # as a bundle
```

With plain directories, `quantum_safe.rego` can still be uploaded with
`PUT /v1/policies/quantum_safe`. With `--bundle`, OPA rejects that upload with
HTTP 400, because the bundle owns a path below `policies`. In CBOMkit the policy
is then selected with `policyIdentifier=tr_02102_1` or `VUE_APP_POLICY_NAME`.

### What has been checked

The interface tests still run without CBOMkit. A later local run against
CBOMkit 2.5.0 is recorded in `docs/upstream/cbomkit-2.5.0-local-run.md`.
The earlier interface check:

- build the request body as `OPAComplianceService.wrapInput` does and evaluate
  it in embedded OPA, with `opa eval`, and over HTTP against a local
  `opa run --server` at `/v1/data/policies/<name>`;
- decode the reply with Go structs that mirror `OPAResponse` and `OPAFinding`,
  rejecting unknown fields, missing required fields and unknown results;
- compare the findings with pqtrail's own evaluation of the same CBOMs.

The 19.12.2026 local run started the official 2.5.0 backend, frontend and
PostgreSQL, and posted one CBOM to the compliance API. Scanning and Git
resolution were not run.

### Observations on the 2.5.0 interface

From reading the Java sources next to `OPA_COMPLIANCE.md`:

1. `OPAResponse.result` is a `Map<String, List<OPAFinding>>`. Every rule under
   `policies.<name>` is decoded as a list of findings, not only `findings`. A
   helper constant such as `<name>.version := "1"` should therefore make
   decoding fail and the check report `error: true`. The guide does not say this.
2. `result` is compared without regard to case (`equalsIgnoreCase`). The guide
   lists `na`; the bundled policy emits `NA`. Both work.
3. `value` appears in the finding message only if `property` is also set, and
   `referenceList` and `referenceValue` never appear in it. The guide describes
   `property` and `value` as independently optional.
4. `rule`, `result` and `bom-ref` are marked `required = true` on fields that are
   populated through setters. To our knowledge Jackson enforces `required` only
   for creator parameters, so a missing field would arrive as `null`. Not tested.

## Limitations

- **Deadlines** have no field in `OPAFinding`. They are text in `value` and do
  not influence `globalComplianceStatus`.
- **Evaluation date**: CBOMkit sends only the CBOM, so the date is fixed at
  export. A deadline that passes later is not noticed until a new export.
- **Context**: criticality, data shelf life and protection need are unavailable.
  The policies use their defaults. `bafin_am_11_2026` and `nis_cg_roadmap` then
  report the 2035 deadline for every vulnerable asset, never the 2030 one.
- **Classical weaknesses**: CBOMkit has no fifth result for "not recommended
  for other reasons". MD5, SHA-1, ECB, 3DES, RC4 and short RSA are therefore
  `quantum-vulnerable`, which CBOMkit shows as Not Quantum Safe and treats as
  uncompliant. The label is CBOMkit's; MD5 is not a quantum break. The
  severity in `value` is pqtrail's own; the TR does not grade its
  recommendations and does not name MD5.
- **Detail**: messages and source locations are not transferred.
- **Assets without a finding** are shown as unknown but, according to the guide,
  do not affect the overall status.
- **Input from other scanners**: the policies were written for CBOMs from the
  pqtrail scanner. Assets they do not recognise get an explicit "not assessed"
  finding; the result is `unknown`, `quantum-vulnerable` if a symmetric
  primitive has a finding above info, or `na` if a recommended symmetric
  primitive has only info findings. CBOMs from CBOMkit's own scanners were
  not tested.
- **Classification by name**: `quantum-safe` rests on the names and fields in the
  CBOM alone. A post-quantum name counts only as a complete, known name that no
  other field contradicts.

## Licence

pqtrail is licensed under Apache-2.0, as is CBOMkit. The exported modules can be
contributed under that licence. They quote section numbers and short thresholds
from the source documents, not their text.

## Open questions for the maintainers

1. Are third-party policies welcome in `opa/`, or should they stay in a separate
   repository that the guide links to?
2. Is a directory with several packages acceptable, or is one file per policy
   required, as `upload_quantum_safe.sh` suggests?
3. Could the request carry an evaluation date, for example
   `{"input": <CBOM>, ...}` with a separate metadata object? Policies could then
   evaluate deadlines at check time without calling the clock.
4. Could `OPAFinding` get optional `severity`, `deadline` and `source` fields?
5. Is a fifth result planned for algorithms that are unsuitable for reasons other
   than quantum computers?
6. Should `OPAResponse` ignore rules other than `findings`?
7. Who would maintain the policies when BSI publishes a new TR version, usually
   every year?
