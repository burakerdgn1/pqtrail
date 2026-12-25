# CBOMkit PR #467: teslim (25.12.2026)

Dışarıya hiçbir şey gönderilmedi: push yok, PR yorumu yok. Bu belge Burak'ın yapacağı adımları ve cevap taslağını taşır.

## 1. Fark

Fork klonu, dal `tr-02102-1-opa`, taban `origin/2.x` (`dcfc43b`; yerelde `2.x` adlı dal yok). Fork'un son bildiği taban budur, ağdan yenilenmedi.

```
5726b42 Address review: correct verdicts of the BSI TR-02102-1 policy, add tests and a README   (Signed-off-by: burakerdgn1)
d9db7df Add a BSI TR-02102-1 (2026-01) OPA compliance policy.                                   (Signed-off-by: burakerdgn1; ağacı fcb5ff5 ile aynı)
```

`git diff origin/2.x...tr-02102-1-opa --stat`:

```
 opa/tr_02102_1/.manifest                        |   14 +
 opa/tr_02102_1/README.md                        |   63 +
 opa/tr_02102_1/policies/tr_02102_1.rego         |   21 +
 opa/tr_02102_1/pqtrail/tr-02102-1/classify.rego | 1919 +++++++++++++++++++++++
 opa/tr_02102_1/pqtrail/tr-02102-1/rules.rego    | 1160 ++++++++++++++
 opa/tr_02102_1/pqtrail_cbomkit/tr_02102_1.rego  |  245 +++
 opa/tr_02102_1_test.rego                        |  265 ++++
 7 files changed, 3687 insertions(+)
```

`opa/tr_02102_1/` altındaki altı dosya `bin/pqtrail export cbomkit --policy tr-02102-1@2026-01.2 --date 2026-12-25` çıktısıyla bayt bayt aynıdır. Bu çıktı ayrıca pqtrail'deki `docs/upstream/cbomkit/opa/tr_02102_1` ile de aynıdır; iki dışa aktarım birbirinin aynısıdır. `docs/upstream/cbomkit-tr-02102-1.patch`, `origin/2.x` üzerine temiz uygulanır ve aynı dizini üretir. Elle yazılan tek dosya `opa/tr_02102_1_test.rego`'dur.

Tam fark: `~/Code/pr467-review-2026-12-25/diff.patch`. Aynı dizinde inceleme JSON'ları, yeniden üretim girdileri ve arka uç yanıtları da durur.

## 2. Test çıktıları

- **pqtrail `make check`:** yeşil, 566 s, iki commit'ten önce bir koşu (`scripts/commit-checked.sh`). Korpus eşikleri: precision 1.0000, recall 1.0000 (`--min-precision 0.95 --min-recall 0.90`).
- **`opa test opa/ -v`, fork:** `PASS: 49/49`. 19'u `policies_test` (upstream, `origin/2.x`'e göre değişmedi), 30'u `policies_tr_02102_1_test`. Düşen test yok.
- **pqtrail politika testleri:** `opa test policy/tr-02102-1@2026-01.2` 254/254, `@2026-01.1` 214/214.
- **Örnek CBOM'lar, bulgu sayısı** (ayrıntı: `docs/upstream/cbomkit-pr467-repro.md`):

  | Dosya | | quantum-vulnerable | unknown | na | quantum-safe | toplam | Genel durum |
  |---|---|---|---|---|---|---|---|
  | keycloak | önce | 27 | 39 | 5 | 0 | 71 | false |
  | keycloak | sonra | 24 | 40 | 5 | 0 | 69 | false |
  | kafka | önce ve sonra | 6 | 6 | 3 | 0 | 15 | false |
  | flick | önce ve sonra | 1 | 0 | 1 | 0 | 2 | false |

- **Madde 12, süre:** `opa bench`, Keycloak örneği, OPA 1.23.2, Apple silikon. Ortanca süre 228–232 ms'den 146–147 ms'ye indi (oran 0,63). Ham bench çıktıları saklanmadı. R2'nin yük altındaki (load average 17) koşusu 241→197 ve 267→172 ms verdi. Kazanç tekrarlandı, oran yüke göre değişiyor.

Koşulmayanlar: CBOMkit'in Java testleri (bağımlılıkları ağ ister) ve `2.x` dalından derlenmiş arka uç. Arka uç denemesi resmi 2.5.0 imajıyladır; OPA yerine OPA'nın Go kütüphanesini kullanan küçük bir sunucu koştu.

## 3. Senin adımların

**Önce pqtrail yayını.** Herkese açık pqtrail deposunda `tr-02102-1@2026-01.2` ve yeni dışa aktarıcı yok. Yayımdan önce push edilirse README'deki komut bakımcıda çalışmaz ve README commit satırı "not recorded at export" der.

1. pqtrail'i her zamanki yolla yayımla (`scripts/export-public.sh`, sonra kendi push'un).
2. Yayımlanan commit ile yeniden dışa aktar. Yalnız README değişir:

   ```sh
   cd ~/Code/pqtrail-public && npm ci --ignore-scripts --prefix scanners/jsts && make build
   C=$(git rev-parse HEAD)
   OUT=$(mktemp -d)/bundle
   bin/pqtrail export cbomkit --policy tr-02102-1@2026-01.2 --date 2026-12-25 --source-commit "$C" --out "$OUT"
   diff -r "$OUT" ~/Code/cbomkit-pr/opa/tr_02102_1      # yalnız README.md farklı olmalı
   cp "$OUT/README.md" ~/Code/cbomkit-pr/opa/tr_02102_1/README.md
   cd ~/Code/cbomkit-pr && opa test opa/ && git add opa/tr_02102_1/README.md && git commit --amend --no-edit
   ```

3. Push:

   ```sh
   git -C ~/Code/cbomkit-pr push --force-with-lease origin tr-02102-1-opa
   ```

   Force gerekir, çünkü DCO için `fcb5ff5` commit'i `Signed-off-by` satırıyla yeniden yazıldı ve hash'i değişti. İçeriği aynıdır.

4. Aşağıdaki cevapta köşeli parantezli yerleri doldur ya da sil, sonra gönder.

Bakman gereken iki şey:

- İmza satırı `git config`'teki adla yazıldı: `burakerdgn1`. DCO metni gerçek ad bekleyebilir; istersen adı değiştirip iki commit'i yeniden imzala.
- İkinci commit `Co-Authored-By: Claude Opus 5.6` satırı taşır. İstemezsen `git commit --amend` ile çıkar. Cevaptaki açıklık satırına vereceğin kararla tutarlı olsun.

## 4. PR cevap taslağı (İngilizce)

### General reply

> Thanks for the detailed review. I reproduced every point against `fcb5ff5` before changing anything, with `opa eval` and through the CBOMkit 2.5.0 backend image. All of them were correct. For the backend runs, a small server built on OPA's Go library stood in for the OPA server.
>
> The fixes are in pqtrail. The bundle is regenerated from policy version `tr-02102-1@2026-01.2` with evaluation date 2026-12-25; no generated file was edited by hand. `opa/tr_02102_1_test.rego` holds regression tests against `data.policies.tr_02102_1.findings`. `opa test opa/` now runs both policies: your 19 tests, unchanged, and 30 test results for this bundle.
>
> One rule changed on purpose apart from your points: the end date for DSA is now 2029-12-31 instead of 2028-12-31. TR-02102-1 says "only recommended until 2029" (Remark 5.5, footnotes to Tables 5.3 and 1.1), while its version history says "from 2029". The companion document TR-02102-2 defines such years as "until the end of the year stated" (Section 3.1.1). I follow that reading. BSI has not confirmed it.
>
> On the three example CBOMs, only two assets in `keycloak-cbom.json` changed results or rules: Ed25519 loses the two false findings, and ConcatenationKDF is now `unknown`. `kafka` and `flick` have the same rules and results as before.
>
> DCO: both commits are signed off. That rewrote `fcb5ff5`, so the branch was force-pushed; its content is the same.
>
> I did not run the Java test suite or a backend built from `2.x`.
>
> `[[BURAK: CEL/3.x takip PR'ı için cevabını buraya yaz]]`
>
> `[[İSTEĞE BAĞLI: "This contribution was developed with AI coding agents and reviewed by me before submission."]]`

### Inline replies

**1. `pqtrail_cbomkit/tr_02102_1.rego:47` (missing `bom-ref`)**

> Reproduced. An asset whose `bom-ref` is missing, empty or duplicated now gets its own key from its position in the CBOM, such as `pqtrail-location:/components/1`. In your example TLS stays `unknown`, ML-KEM-768 is `quantum-safe`, and the check fails. A finding that matches no asset is reported as `unknown`, not dropped. If the CBOM has no `bom-ref`, the finding carries the position key, so CBOMkit cannot attach it to a component, but it counts for the overall status. Assets that share a `bom-ref` are evaluated separately, but their findings are reported under that shared `bom-ref`. Tests: `test_components_without_bom_ref_do_not_share_a_result`, `test_tls_without_bom_ref_is_unknown`, `test_bom_ref_does_not_change_the_results`. They cover a missing `bom-ref`; the empty and duplicated cases go through the same code and have no separate test.

**2. `classify.rego:222` (contradictory primitive or OID)**

> Reproduced, all three. A post-quantum name now conflicts with a primitive of the other purpose (signature or key establishment) and with a known OID of another algorithm or parameter set. The result is `unknown`. An OID that is not in the policy's table is not treated as a conflict. Tests: `test_contradicting_primitive_is_a_conflict`, `test_contradicting_oid_is_a_conflict`.

**3. `classify.rego:453` (parameter parsing)**

> Reproduced. Name and parameter go through one parser that reads `_` and `-` alike and matches whole numbers. `ML_KEM_512` with `768` and `SLH-DSA-SHA2-128` with `192` are conflicts. `FrodoKEM-1976-AES` is reported as an unknown parameter set. Tests: `test_contradicting_parameter_set_is_a_conflict`, `test_parameter_is_matched_as_a_whole_token`.

**4. `pqtrail_cbomkit/tr_02102_1.rego:94` (SHA-256 without a primitive)**

> Reproduced. The adapter now asks the classifier whether the asset is a known hash function, so SHA-256 stays `na` with an omitted or `unknown` primitive. The same path makes MD5 without a primitive `quantum-vulnerable`, as with `hash`. Test: `test_hash_does_not_need_a_primitive`.

**5. `classify.rego:130` (Edwards curve names)**

> Reproduced. `Edwards25519` and `Edwards448` are in the alias table and give the same findings as `Ed25519` and `Ed448`. Tests: `test_scanner_spelling_of_the_edwards_curves`, `test_keycloak_shaped_cbom`.

**6. `classify.rego:170` (hybrid roles)**

> Reproduced. Both parts must now serve the same purpose. `ECDSA+ML-KEM-768` and `ECDH+ML-DSA-65` get a `CONFLICT` finding and no `HYBRID` finding. Their result is `quantum-vulnerable`, because the policy applies the weaker reading when the classical part is a known scheme. Bare RSA and bare NIST or Brainpool curves can still pair with either kind. Test: `test_hybrid_parts_need_compatible_roles`.

**7. `classify.rego:404` (RSA size in a hybrid)**

> Reproduced. The RSA size comes only from the RSA part, so `RSA-3072+ML-KEM-1024` gives the same result as the `768` variant. `RSA-2048+ML-KEM-1024` still gets `RSA-KEYLEN`. Test: `test_kem_parameter_is_not_an_rsa_key_length`.

**8. `classify.rego:844` (`HMAC-SHA2-256-96`)**

> Reproduced. The hash and the tag length now come from one parser, and both spellings give `MAC-TAGLEN` and `HMAC-TRUNCATION`. Tests: `test_truncated_hmac_is_found_in_both_spellings`, `test_untruncated_hmac_is_not_applicable`.

**9. `classify.rego:1022` (AES sizes)**

> Reproduced, both cases. The policy collects the sizes from the name, `parameterSetIdentifier` and `pqtrail:keySize`, checks that each is 128, 192 or 256, then that they agree. Otherwise the asset is a conflict and gets no recommendation. Test: `test_all_stated_aes_sizes_count`.

**10. `.manifest:11` (README)**

> Added as `opa/tr_02102_1/README.md`. The exporter writes it, so it stays in step with the bundle. It has the pqtrail URL, the pinned revision, the license, the export and check commands, the reason for the fixed evaluation date, and the notes on loading the whole directory and on CycloneDX 1.6.

**11. `pqtrail_cbomkit/tr_02102_1.rego:83` (lone `NOT-COVERED`)**

> Done. An asset whose only finding is `NOT-COVERED` is now `unknown`. Test: `test_keycloak_shaped_cbom`.

**12. `policies/tr_02102_1.rego:14` (one evaluation)**

> Done. The findings are evaluated once and used for both the output and the per-asset decision. On the Keycloak example the median `opa bench` time went from about 231 ms to 146 ms on my machine (OPA 1.23.2). On a busier machine the gain was smaller, 241 to 197 ms. The new classification checks take back part of the gain.
