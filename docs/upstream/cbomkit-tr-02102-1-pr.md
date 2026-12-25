# Pull request: BSI TR-02102-1 policy for CBOMkit OPA compliance

Status: **submitted**. Pull request: https://github.com/cbomkit/cbomkit/pull/467.
The pull request is open. Base: `2.x`. On 20.12.2026 the maintainer asked
to replay the policy commit onto `2.x`; that rebase and base change are done.

On 23.12.2026 the maintainer requested changes. The bundle and the patch in
this directory are now `tr-02102-1@2026-01.2` at `2026-12-25`; the pull request
still shows the bundle of `tr-02102-1@2026-01` at `2026-12-19` that the text
below describes. Reproductions: `docs/upstream/cbomkit-pr467-repro.md`. The
update is not pushed.

Target: [cbomkit/cbomkit](https://github.com/cbomkit/cbomkit).
Default branch: `main`. Last stable release: 2.5.0. The 2.5.0 maintenance
line is branch `2.x`. Tags `3.0.0-beta.1`, `3.0.0-beta.2` and
`3.0.0-beta.3` exist; `3.x` and those tags have no `opa/` tree.
Patch: `docs/upstream/cbomkit-tr-02102-1.patch`.
Bundle: `docs/upstream/cbomkit/opa/tr_02102_1/`.

`github.com/PQCA/cbomkit` redirects to `github.com/cbomkit/cbomkit`.

## Title

Add a BSI TR-02102-1 (2026-01) OPA compliance policy

## Body

CBOMkit 2.5.0 evaluates a CBOM with Open Policy Agent. The bundled
`quantum_safe` policy answers whether an asymmetric algorithm is on a
quantum-safe list. Operators who follow BSI TR-02102-1 also need the rule,
severity, deadline and cited section for each asset.

This change adds `opa/tr_02102_1/`, an OPA bundle generated from the
TR-02102-1 policy of pqtrail, an Apache-2.0 PQC migration audit tool.
CBOMkit does not need a code change. Select the policy with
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

This contribution targets the 2.x OPA compliance interface (`opa/`,
`docs/OPA_COMPLIANCE.md`, `/v1/data/policies/<policy_name>`). The pull
request base is `2.x` (`dcfc43b42d1d018c840eb8c60ab4829e1b4ce911`). After
#475, current `main` no longer carries `opa/`. The interface is absent
from `3.x` and from the 3.0.0-beta tags, which use a separate `policies/`
tree. The patch was not rewritten for 3.x.

## How it was checked

pqtrail-side checks, without a running CBOMkit:

- `internal/export/cbomkit` tests load the same bundle shape, wrap the CBOM
  as CBOMkit does, and decode the reply with structs that mirror
  `OPAResponse` / `OPAFinding`.
- `TestUpstreamTR021021BundleMatchesExport` checks that the committed bundle
  is the export of `tr-02102-1@2026-01` at `2026-12-19`.
- `TestUpstreamTR021021BundleEvaluates` evaluates `small.cbom.json` through
  that committed bundle.

### CBOMkit 2.5.0, local run on 19.12.2026

The same bundle was loaded into a local CBOMkit 2.5.0 (official
`ghcr.io/cbomkit/cbomkit` image) with the patched `opa/` tree. One sample
CBOM was checked with `policyIdentifier=tr_02102_1`. The log is
`docs/upstream/cbomkit-2.5.0-local-run.md`. Scanning, Git resolution and
the CBOMkit scanners were not run.

On 20.12.2026 the patch was applied again to a fresh clone of tag `2.5.0`
(`36b507227e15e95e2ec0573ca8140bd466535ebd`). `git apply` succeeded. The
five files matched `docs/upstream/cbomkit/opa/tr_02102_1/` byte for byte.
Local `opa eval` of `small.cbom.json` against that tree returned 9 findings.

### Current `main`, apply on 20.12.2026

`main` is not a descendant of tag `2.5.0`. The merge-base is
`f1b1f499e2614fbe37aecd4118243a9df90f2347`. After that point `main` carries
OPA policy fixes (`quantum_safe.rego`) and an OPA image bump in Compose
(`1.15.1` → `1.23.0`). The Java OPA classes
(`OPAComplianceService`, `OPAFinding`, `OPAResponse`, `OPAResult`,
`OPAService`) are byte-identical to 2.5.0. `docs/OPA_COMPLIANCE.md` is
unchanged. The `opa/` directory is still the load path.

The same patch applied cleanly to `main` at
`f35e45d6449814d71632ec8d109d7a7b2c396841`. The five files matched the
committed bundle. Local `opa eval` of `small.cbom.json` returned the same
9 findings as on 2.5.0. No CBOMkit server was started from `main`. No
3.x image was pulled.

The patch also applied cleanly to branch `2.x` at
`dcfc43b42d1d018c840eb8c60ab4829e1b4ce911`, whose `opa/` tree matches
`main`. That apply is a local check, not a running 2.x deployment.

On 20.12.2026 the maintainer asked for base `2.x`. The policy commit was
replayed onto `2.x` and the pull request base was changed to `2.x`. The
open pull request is https://github.com/cbomkit/cbomkit/pull/467.

## Licence

Apache-2.0, same as CBOMkit. The modules quote section numbers and short
thresholds, not the TR text.
