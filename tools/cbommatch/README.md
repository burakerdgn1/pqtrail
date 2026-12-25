# cbommatch

Scores CycloneDX 1.6/1.7 CBOMs of any tool against labels in the format of
`corpus/jsts/*/expected.cbom.json`, with the same rules for every tool. Also compares two label
sets of the same files. Python 3 standard library only.

It is the successor of `tools/extcorpus/match.py` ("v1"), which stays as it is. The matching is
v1's; the names are normalised first, on both sides, by [mapping-v2.json](mapping-v2.json).
The rules were written before any tool was run or measured with them. Changing a rule after a
result exists needs a new mapping version; every report carries the version and the SHA-256.

```
python3 tools/cbommatch/cbommatch.py score LABELS --results NAME=DIR [--results NAME=DIR ...] \
    --out report.json [--scope scope.json] [--strip-prefix PREFIX]... [--source-root DIR] \
    [--not-scored places.json] [--allow-missing] [--compat v1]
python3 tools/cbommatch/cbommatch.py agree LABELS_A LABELS_B --out report.json [--source-root DIR]
python3 -m unittest discover -s tools/cbommatch/tests
```

The text table goes to stdout, warnings and errors to stderr. Exit code 0, or 2 for any error
in the input; bad input never counts as an empty result.

## Input

**Labels.** `LABELS/<sample>/expected.cbom.json`. Every label needs a file and a line; only
`algorithm` and `protocol` assets are allowed. The first word of `additionalContext` is the API
id (else the only `pqtrail:api` property). Folders without the file are listed in the report.
An optional `meta.json` next to it may give `traps` (`file`, `line`, `why`), `half` (a group
name) and `sourceRoot`.

**Results.** `DIR/<sample>.cbom.json`, `DIR/<sample>.json` or `DIR/<sample>/expected.cbom.json`.
A sample without a file is an error unless `--allow-missing` is given. `NAME` is only a heading;
the tool name and version in the report come from `metadata.tools` (both CycloneDX forms).

**Sources** are needed for the same-statement rule: `--source-root DIR` (`DIR/<sample>/...`),
else `sourceRoot` of `meta.json`, else the sample folder. Labelled files without a source are
listed under `inputs.sourcesNotFound` and warned about on stderr; the rule is off there.

**Scope.** `{"samples": {"<sample>": ["src/a.js", ...]}}`, the measured files. It must list every
sample. Findings in other files are listed under `outsideScope` and not scored. A label outside
the scope is an error.

**Places that are not scored.** `--not-scored FILE` names real cryptography that the conventions
do not count, so that finding it is no error:
`{"<sample>": [{"file": "a.js", "line": 20, "api": "node:crypto.randomUUID",
"kind": "excluded", "why": "..."}]}`. `kind` is `operation`, `key`, `tls`, `excluded` or
`not-followed` (a real call that CONVENTIONS do not follow).
An unmatched finding in the same file at most 1 line away, whatever its name, is listed and
counted as `notScoredPlaces` for every tool. A finding that matches a label counts as usual.
All five members are required and unknown ones are errors. The file has to be fixed before the
first result, like the labels; its SHA-256 is in the report. Not available with `--compat v1`.

**Locations.** `\` becomes `/`; `./`, `//` and `x/..` are resolved; `a.js:12`, `a.js:12:5`,
`a.js#12` and `a.js#L12` give the line. `--strip-prefix` removes a leading folder; `{sample}`
in it stands for the sample name. Several may be given, the longest that fits is removed once,
and all of them apply to every tool. A finding without a usable place (no occurrence, no line,
absolute path that no prefix removes, path outside the sample, two different lines) is listed
under `unlocated` with the reason, counted, warned about, and not scored.

**Malformed input** is one error line: invalid JSON, duplicate keys, NaN or out-of-range numbers,
nesting deeper than 200, wrong types, other CycloneDX versions.

## Matching

As in v1: one-to-one, each tier a maximum matching with minimum total cost (line distance, then
CycloneDX primitive).

1. **Tier 1**: same file, at most 1 line apart, same normalised name.
2. **Tier 2**, with reasons:
   - `line`: more than 1 and at most 10 lines apart, both lines inside one call expression or
     method chain (bracket count);
   - `name`: `family-level` or `hash-not-in-conventions`, below.
3. Everything else is FN (label) or FP (finding).

`UNRESOLVED` matches only `UNRESOLVED`. The primitive never decides a match; differences are
listed under `primitive`.

**Precision and recall** count tiers 1 and 2; the **strict** figures count tier 1 only.

An unmatched finding is no FP, but listed and counted, if it is (checked in this order) a bare
`TLS` (`bareProtocols`), a repeat (`repeated`) or at a place of `--not-scored`
(`notScoredPlaces`). All three are explained in this file.

### Two headlines

`UNRESOLVED` is a word of the labels' conventions: "there is a call here whose algorithm the code
does not fix". A tool without such a marker cannot match these labels, and one that says more
(`cond ? 'SHA-256' : 'SHA-1'` reported as both) gets one FN and two FP for it. So every tool has
a second headline:

- **all labels** (`total`): shows whether a tool also points out what it could not resolve;
- **resolved only** (`resolvedOnly`): without the `UNRESOLVED` labels and without the findings
  at their positions (same file; at most 1 line apart or in the same statement). **Comparisons
  between tools use this one.**

Both are always shown, because each hides something. The first penalises a missing marker; the
second gives no credit for it, and leaves out every unmatched finding at such a position, a wrong
one too (`atUnresolvedLabel` in the `fp` list; `fpAtUnresolvedLabel` in the counts, printed as
`fpAtU` beside the second table). A finding
that matches a resolved label stays, and an `UNRESOLVED` finding anywhere else is an FP in both.

**Mean of the samples** (`sampleMean`): the plain mean of the figures of the samples that have
labels, for both headlines (for the second, the samples with resolved labels). One large package
can hold a large part of all labels and dominate the total; here every package weighs the same. A
sample without findings has recall 0 and no precision; it is left out of the mean precision, and
`samplesWithFindings` says how many remain.

**Unlocated findings** do not count in `precision`. Their number is a column of the main table
(`unloc`), and `precisionUnlocatedAsFP` (`precU`) is the precision with each of them as an FP.

**Findings at places of `--not-scored`** do not count in `precision`, and their name is not
checked: a tool that says `MD4` at each of them keeps its precision. `precisionNotScoredAsFP`
(`precN`), beside both headlines, is the precision with each of them as an FP. A true finding
there lowers it as well, so the truth lies between `precision` and `precN`. For the second
headline the findings at positions of `UNRESOLVED` labels stay left out.

`notScoredByKind` says, for each `kind`, how many places are `listed`, how many the tool `found`
and how many `findings` it has there (their sum is `notScoredPlaces`). Found means that an
unmatched finding, with any name, is at the place. One name on one line finds one place, and the
version and suites of a TLS call count as one name; a finding that matches a label or is only a
repeat finds none. So for two calls with the same name on one line this can be too low.

### Less detail is recorded

A name without a parameter (`AES-GCM`) matches the full one (`AES-256-GCM`) only where v1 allowed
it: same family list, same APIs (`familyLevel` in the mapping), decided by the API of the
**label**. Such a pair is tier 2, and the pair says `relation: family-level` and
`lessDetail: finding` or `label`. The totals are `familyLevelFinding` and `familyLevelLabel`.
Everywhere else a missing size, hash, curve or mode is an error.

`hash-not-in-conventions` is new: CONVENTIONS names of RSA-OAEP and ECDSA have no place for the
hash (v1's converter dropped it from the labels). `RSA-OAEP-256` against `RSA-OAEP` is therefore
tier 2 and counted in `hashNotInConventions`. Two different hashes stay an error.

## Normalisation

A name, an OID and the `algorithmProperties` are read into algorithm, size, mode, hash and curve,
and written in the spelling of `corpus/jsts/CONVENTIONS.md`. The code does not look at the tool,
or at whether it reads a label or a finding. Same normalised name means tier 1; pairs that were
written differently are listed under `normalised`.

| what | examples |
|---|---|
| spelling | case, `-`, `_`, `/`, `.`, space, `+`, brackets; `id-` prefix |
| hash, MAC, KDF | `SHA2-256`, `HmacSHA256`, `PBKDF2WithHmacSHA256` |
| parameters in properties | `RSA` + `parameterSetIdentifier` 2048; `AES` + 128 + mode `gcm`; `ECDSA` + `curve` or `ellipticCurve` |
| RSA scheme without a size | `RSA` + family RSAES-OAEP or padding `oaep` = `RSA-OAEP`; `pkcs1v15` by primitive |
| curves | `secp256r1` = `prime256v1` = `P-256`, with or without registry (`nist/P-256`) or as OID |
| signatures | `sha256WithRSAEncryption`, `SHA256withRSA`, `RSA-SHA256`, `RS256`; `ES256` = `ECDSA-P-256` |
| OID | as `oid` or as the name; used if the name is unknown, or to fill in a missing parameter |
| TLS versions | `TLSv1.2` = `TLS 1.2` = type `tls` + version `1.2`, as `protocol` or as `algorithm` |
| cipher suites | OpenSSL and IANA names; the table of `scanners/jsts/src/tls-suites.ts` |
| random generators | `randomBytes`, `getRandomValues`, `randomUUID`, `randomInt`, `SecureRandom`, `DRBG`, `PRNG` = `CSPRNG` |

### Random generators

The labels say `CSPRNG` for any call of the platform's generator. That is a word of the
conventions, so a tool may use its own: the usual function names, on any object
(`window.crypto.getRandomValues`), and the general terms above are `CSPRNG`. So is **any name that
no rule knows if its primitive is `drbg`**, except an empty name and the word for another kind of
algorithm (`KDF`, `hash`, `cipher`; `notGenerators` in the mapping). `Random` alone is unknown
without that primitive. Pairs that match only through the primitive are listed as `byPrimitive`,
counted as `matchedByPrimitive`, and their names are printed: check them.

A **named construction is not `CSPRNG`**: `CTR-DRBG` (also `DRBG` with mode `ctr`), `Hash-DRBG`,
`HMAC-DRBG`, with or without parameters, `Dual_EC_DRBG`, `Fortuna`, `Yarrow`, and the names of
`namedGenerators` in the mapping (any other `...DRBG`, X9.31, FIPS 186, `SHA1PRNG`, Mersenne
Twister, LCG, PCG, xorshift, xoshiro, ISAAC, `Math.random`, `java.util.Random`), also as the
object of a function (`Fortuna.randomBytes`). The call does not state a construction, some of
these are broken or no CSPRNG at all, and equating them would hide that. The consequence is
that a tool which names the construction that a platform really uses is counted as wrong at that
call; it shows in the category `random`. A known other algorithm with the primitive `drbg`
(`SHA-256`) keeps its name.

### One usage, several assets

CycloneDX lets a tool write the same facts as one asset or as several. The score must not depend
on that, so these rules apply to labels and findings alike:

- A protocol asset gives its version and one item per cipher suite. **With suites and without a
  version it gives only the suites.** The bare `TLS` item is not scored; it is listed and counted
  as `bareProtocols` (labels: `inputs.labelsNotScored`). It can still match a label that is only
  `TLS`. And where the label's own bare `TLS` is not scored, a finding that is only `TLS` is
  listed the same way, not an FP. This differs from
  `scanners/jsts/src/measure.ts`, which counts the bare item too. There both sides have
  pqtrail's shape (version and suites as separate assets); a tool that writes one asset with both
  would miss the bare item at every such call. An asset with neither version nor suites keeps its
  item, and so does an unresolved one (its suites, if any, are ignored).
- TLS versions, suites and unresolved protocols count once per line, however many assets repeat
  them (CONVENTIONS 11.1: once per call). A suite does not carry the version of its asset.
- Any other resolved name counts once per file, line and column.
- One asset with several occurrences, one asset per occurrence, and nested assets are the same.

**Repeats cost the same with and without columns.** After the matching, an unmatched finding with
the same file, line and normalised name (and no contradicting detail) as another finding that is
matched, already an FP or already in `notScoredPlaces` is `repeated`: listed and counted, in no figure. So a right statement
made three times is one hit, and a wrong one is one FP. Two labelled calls on one line still need
two findings for full recall, and what was merged at the same column is only one.

Asset types: `algorithm` and `protocol` are scored, and which of the two is used does not matter.
`related-crypto-material` and `certificate` are **not scored**, as in v1, because labels do not
contain them: neither credit nor FP. They are listed under `otherAssets`; a missed label with
such an asset at its position is marked `otherAssetsHere` and counted in `fnWithOtherAsset`.

If name and properties contradict each other, the name wins and the entry has `contradictions`
(for protocols the properties win). A detail that the name has no place for (key size of
`RSASSA-PKCS1-SHA-256`) is shown as `statedButNotInName`; if both sides state it and it differs,
they do not match. A name that no rule knows is compared by spelling only.

**Not the same, on purpose:** `EdDSA` without a curve and `Ed25519`; `ECDHE` and `ECDH`; `DESede`
(two or three keys) and `DES-EDE3`; 3DES with 112 bits and `DES-EDE3`; Kyber and ML-KEM; Dilithium
and ML-DSA; `A128CBC-HS256` and `AES-128-CBC`; `RSA-PKCS1` without a hash (signature or
encryption); `SHA` without a number.

**The same by convention:** an `EC` key with a curve is `ECDSA-<curve>` (CONVENTIONS section 5,
`generateKeyPair('ec')`). It does not match an `ECDH` label.

### Changes against v1 besides names

- Two different curves never match. v1 accepted `ECDH-P-256` for `ECDH-P-384` at `deriveKey` and
  `deriveBits`.
- API hints of findings are not used. v1 used them to break ties and to choose the library of an
  FP, but only pqtrail writes them. The library of an FP is that of the nearest label in the
  file, else `unknown`.
- Repeated statements are merged or left out as described above (v1: each one is an FP).
- Which of several equally good assignments is taken may differ, because equal items are assigned
  together.
- Nested components are read. A finding without a line is `unlocated` (v1: line 0).
- The `...ConventionAdjusted` figures exist only with `--compat v1`.

## Report

`matcher` (rules, mapping version, date, SHA-256; `codeSha256` over the tool's `.py` files, because
some rules are code), `inputs` (SHA-256 of every label and scope
file, prefixes), and per tool: `metadataTools`, `total`, and the same counts by `half`,
`category`, `library` and `sample` (each with `resolvedOnly`), `sampleMean`; the lists `fn`,
`fp`, `tier2`, `normalised`, `byPrimitive`, `primitive`,
`trapFP`, `unlocated`, `outsideScope`, `otherAssets`, `bareProtocols`, `repeated`,
`notScoredPlaces`; `results` with the SHA-256 of every result
file; `warnings`. `category` comes from the normalised name (label's for a pair or FN, finding's
for an FP), `library` from the label's API. There are no timestamps: same input, same bytes.

## `--compat v1`

Applies v1's name rules and input reading, quirks included, and reads the labels from `meta.json`
if it has them. `tests/test_golden_v1.py` runs the unmodified `convert.py` and `match.py` as
subprocesses on synthetic samples (one per rule, plus 400 random ones) and requires every figure
and list entry of v1 to be equal. Not reproduced: v1 stops with a traceback on malformed files,
and accepts duplicate JSON keys and any `specVersion`. The mapping is not used in this mode, and
none of the additions above (second headline, mean, lists, `precU`) is printed. Because it keeps
v1's choice among equally good assignments it is slow on crowded lines, so it stops earlier; see
the size limit below.

## `agree`

Same file and position rule, normalised names, but no tier-2 name rule: one labeller writing
`AES-GCM` and the other `AES-256-GCM` is a disagreement to resolve.

- `matched`; `disagreements`: unmatched labels at most 1 line apart, paired one-to-one, with
  `kind` `name`, `detail` or `resolved-or-unresolved`; `onlyInA`; `onlyInB`
- `agreement` = matched / (matched + onlyInA + onlyInB + disagreements)
- `f1` = 2 * matched / (labels in A + labels in B)

Both sets must have the same samples.

## Limits

- **Size.** Labels and findings that could match each other, directly or through others, form a
  group. If its possible pairs times its smaller side exceed 20 million (1 million with
  `--compat v1`) the run stops with an error that names the file. 200 equal labels and 5000 equal
  findings on one line are one pair for the v2 rules, and an error with `--compat v1`.
- **Shapes of other tools are assumptions.** `tests/fixtures/cdxgen` and `tests/fixtures/cbomkit`
  are hand-written, marked synthetic, and were not compared with real output. In particular it is
  not known here how cdxgen writes lines (`a.js#12` or a `line` field), which names CBOMkit uses
  for JavaScript, or whether RivicQ's scanner fills `evidence.occurrences`. Look at `unlocated`,
  `otherAssets`, the warnings and the unknown names (category `other`) of a first run. A rule
  that has to change then is a new mapping version, for all tools.
- The labels follow CONVENTIONS, so its choices are part of the measurement. A tool that also
  reports the digest inside a signature or HMAC gets an FP for it. A tool that says nothing about
  calls it cannot resolve misses the `UNRESOLVED` labels; use the resolved-only headline.
- OpenSSL suite names that the table does not know: PSK suites with `-CBC-` in the name
  (`PSK-AES128-CBC-SHA`), SRP suites and `ECDHE-ARIA...`. Their IANA names work. The table is that
  of `scanners/jsts/src/tls-suites.ts`, so both have the same gap.
- A repeat is recognised by line. Two different calls on one line, of which the labels have only
  one, therefore cost nothing if the names are equal, and two wrong ones cost one FP.
- Shapes that still make a difference: one asset whose `version` holds several versions (not
  split, one unknown name); two TLS
  calls on one line with the same settings (counted once, on both sides); an asset whose place is
  only given on its parent component (`unlocated`); a label asset with several `pqtrail:api` values
  and no `additionalContext` (no API id, so no family-level match).
- Label counts in v2 are lower than in `measure.ts` or `--compat v1` by the bare items.
- `RSA` with a size and OAEP padding is `RSA-2048` (CONVENTIONS, key generation). At an
  encryption call labelled `RSA-OAEP` it does not match.
- Family-level names need the label's API id; without it they are errors.
- Columns are not compared. The bracket count of the same-statement rule is v1's heuristic.
