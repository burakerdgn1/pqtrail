# Pull request: BSI TR-02102-1 policy for CBOMkit OPA compliance

Status: **prepared locally, not submitted**. Nothing in this document has been
sent to the CBOMkit maintainers.

Target: [PQCA/cbomkit](https://github.com/PQCA/cbomkit) 2.5.0.
Patch: `docs/upstream/cbomkit-tr-02102-1.patch`.
Bundle: `docs/upstream/cbomkit/opa/tr_02102_1/`.

## Title

Add a BSI TR-02102-1 (2026-01) OPA compliance policy

## Body

CBOMkit 2.5.0 evaluates a CBOM with Open Policy Agent. The bundled
`quantum_safe` policy answers whether an asymmetric algorithm is on a
quantum-safe list. Operators who follow BSI TR-02102-1 also need the rule,
severity, deadline and cited section for each asset.

This change adds `opa/tr_02102_1/`, an OPA bundle generated from the
TR-02102-1 policy of [pqtrail](https://pqtrail.dev) (Apache-2.0). CBOMkit
does not need a code change. Select the policy with
`policyIdentifier=tr_02102_1` or `VUE_APP_POLICY_NAME=tr_02102_1`.

The bundle contains:

| Path | Role |
| --- | --- |
| `policies/tr_02102_1.rego` | `package policies.tr_02102_1`, the `findings` rule CBOMkit reads |
| `pqtrail_cbomkit/tr_02102_1.rego` | translation, evaluation date `2026-12-19`, stated limitations |
| `pqtrail/tr-02102-1/*.rego` | the original policy modules |

The evaluation date is fixed at export because CBOMkit sends only the CBOM.
Deadlines, severity and the cited section are text in `value`. CBOMkit has
four results and no separate "non-compliant" label. A classical weakness
such as MD5, a SHA-1 signature, AES-ECB, 3DES, RC4 or short RSA is
`quantum-vulnerable`, which CBOMkit shows as Not Quantum Safe and treats as
uncompliant. A recommended hash with only an info finding stays `na`.
Details and open questions: `docs/upstream/cbomkit-opa-policies.md`.

The policies are an independent reading of BSI TR-02102-1 version 2026-01.
BSI has not reviewed or endorsed them. Points that could not be verified in
the source text are listed in the pqtrail policy pack.

## How it was checked

- `internal/export/cbomkit` tests load the same bundle shape, wrap the CBOM
  as CBOMkit does, and decode the reply with structs that mirror
  `OPAResponse` / `OPAFinding`.
- `TestUpstreamTR021021BundleMatchesExport` checks that the committed bundle
  is the export of `tr-02102-1@2026-01` at `2026-12-19`.
- `TestUpstreamTR021021BundleEvaluates` evaluates `small.cbom.json` through
  that committed bundle.
- The same bundle was loaded into a local CBOMkit 2.5.0 (official
  `ghcr.io/cbomkit/cbomkit` image) with the patched `opa/` tree. One sample
  CBOM was checked with `policyIdentifier=tr_02102_1`. The log is
  `docs/upstream/cbomkit-2.5.0-local-run.md`. Scanning, Git resolution and
  the CBOMkit scanners were not run.

## Licence

Apache-2.0, same as CBOMkit. The modules quote section numbers and short
thresholds, not the TR text.
