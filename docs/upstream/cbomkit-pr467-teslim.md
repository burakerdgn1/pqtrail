# CBOMkit PR #467: teslim (25.12.2026, son hâl)

Bu belge yazıldığında dışarıya hiçbir şey gönderilmemişti. Gönderim Burak'ın onayından sonra yapıldı; sonuç §6'da.

Ön koşul doğrulandı: public pqtrail `4dd6af5fecc62242b338c01b533f37ee3603e547`, `git status -sb` → `## main...origin/main` (önde ya da geride değil), `policy/tr-02102-1@2026-01.2` public kopyada var.

## 1. Fark

Fork klonu `~/Code/cbomkit-pr`, dal `tr-02102-1-opa`, taban `origin/2.x` (`dcfc43b`). Fork'un son bildiği taban budur, ağdan yenilenmedi. Push edilmiş hâl `origin/tr-02102-1-opa` = `fcb5ff5`.

```
a5c2ea6 Address review: correct verdicts of the BSI TR-02102-1 policy, add tests and a README
53f02b6 Add a BSI TR-02102-1 (2026-01) OPA compliance policy.   (ağacı fcb5ff5 ile aynı: e1bac07)
```

`git diff origin/2.x...tr-02102-1-opa --stat`:

```
 opa/tr_02102_1/.manifest                        |   14 +
 opa/tr_02102_1/README.md                        |   64 +
 opa/tr_02102_1/policies/tr_02102_1.rego         |   21 +
 opa/tr_02102_1/pqtrail/tr-02102-1/classify.rego | 1919 +++++++++++++++++++++++
 opa/tr_02102_1/pqtrail/tr-02102-1/rules.rego    | 1160 ++++++++++++++
 opa/tr_02102_1/pqtrail_cbomkit/tr_02102_1.rego  |  245 +++
 opa/tr_02102_1_test.rego                        |  305 ++++
 7 files changed, 3728 insertions(+)
```

Tam fark: `~/Code/pr467-review-2026-12-25/diff-final.patch` (3770 satır, SHA-256 `380e833a34166b825c94b61aaeaf95dc22b38f274fd0f31409838fb9cb9e1a37`). Boş bir depoya `git apply` ile temiz uygulanır.

Önceki teslimdeki ikinci commit'e (`5726b42`, push edilmedi) göre değişen yalnız iki dosya:

```
 opa/tr_02102_1/README.md |  5 +++--      (pqtrail commit satırı ve dışa aktarma komutu)
 opa/tr_02102_1_test.rego | 40 ++++++++++ (iki yeni test, Edwards testi sıkılaştı)
```

Kural kodu değişmedi: `.manifest`, `policies/`, `pqtrail/`, `pqtrail_cbomkit/` `5726b42` ile aynı. `tr-02102-1@2026-01.2` için yeni sürüm gerekmedi.

**README, yayımlanan commit ile.** Public kopyanın yerel bir klonunda (`git clone ~/Code/pqtrail-public`, `4dd6af5`; public kopyaya yazılmadı) `go build` ve README'deki komut yazıldığı gibi:

```sh
bin/pqtrail export cbomkit --policy tr-02102-1@2026-01.2 --date 2026-12-25 \
  --source-commit 4dd6af5fecc62242b338c01b533f37ee3603e547 --out "$OUT"
diff -r "$OUT" ~/Code/cbomkit-pr/opa/tr_02102_1
```

Yeni README konmadan önce `diff -r` yalnız `README.md` farkını verdi. Konduktan sonra fark yok. `npm ci` ve `make build`'in tarayıcı adımı koşulmadı; dışa aktarma yalnız Go ikilisini kullanır.

pqtrail'deki kopya (`docs/upstream/cbomkit/opa/tr_02102_1`, `docs/upstream/cbomkit-tr-02102-1.patch`) commit'siz README'yi taşımaya devam eder; bu oturumda değiştirilmedi. Fork ile arasındaki tek fark README'dir. `TestUpstreamTR021021BundleMatchesExport` commit'i README'den okuduğu için iki hâl de kendi içinde tutarlıdır.

Yedek: eski ikinci commit `backup-pre-dco-name-2026-12-25` dalında (`5726b42`, yalnız yerel).

## 2. Testler

**Eklenen testler.** Her biri önce eski ya da bozulmuş kodda düştü, sonra geçti.

| Test | Yer | Önce düşen |
|---|---|---|
| `test_components_with_an_empty_bom_ref_do_not_share_a_result` | fork, `opa/tr_02102_1_test.rego` | `fcb5ff5` demetinde FAIL |
| `test_components_with_a_duplicated_bom_ref_are_evaluated_apart` | fork | `fcb5ff5` demetinde FAIL |
| `test_scanner_spelling_of_the_edwards_curves` (sıkılaştı) | fork | Bulgusuz demette eski hâli PASS, yenisi FAIL |
| `TestEmptyBomRef` | pqtrail, `internal/export/cbomkit/bomref_test.go` | Boş `bom-ref`'i kimlik sayan bağdaştırıcı bozmasında FAIL |
| `TestDuplicateBomRef` | pqtrail | Paylaşılan `bom-ref`'i kimlik sayan bozmada FAIL (sonuçlar `unknown`) |

Edwards testi artık iki yazımın eşitliğine ek olarak her yazımda üç bulguyu ve kural kümesini (`TR02102-1-CLASSIC-SIG`, `TR02102-1-EC-PARAMS`, `TR02102-1-EDDSA-NOT-LISTED`, hepsi `quantum-vulnerable`) ister. Hiçbir doğrulama kaldırılmadı.

Go testleri iki sürümü de dener: `tr-02102-1@2026-01` ve `@2026-01.2`. Boş durumda biri yalnız tek bir boş `bom-ref`'tir: iki boş `bom-ref` zaten yinelenen sayılır, bozmayı tek başına o yakalar.

**Sonuçlar.**

- **`opa test opa/ -v`, fork:** `PASS: 51/51`. 19'u `policies_test` (upstream, `origin/2.x`'e göre değişmedi), 32'si `policies_tr_02102_1_test`. Çıktı: `~/Code/pr467-review-2026-12-25/opa-test-final.txt`.
- **pqtrail `make check`:** yeşil, 419 s (`c9aa130`, `scripts/commit-checked.sh`). Önceki koşu kırmızıydı: `cmd/pqtrail-wasm` makine yükü altında (load average 42) 10 dakikalık paket sınırını aştı, tek başına 354 s'de geçti; commit atılmadı, sınır değişmedi.
- **Örnek CBOM'lar:** kural kodu değişmediği için önceki teslimdeki sayılar geçerli (`docs/upstream/cbomkit-pr467-repro.md`): keycloak 27/39/5/0 → 24/40/5/0, kafka ve flick aynı, hepsinde genel durum `false`.
- **Madde 12, süre:** önceki teslimdeki gibi: `opa bench`, Keycloak örneği, OPA 1.23.2, ortanca 228–232 ms → 146–147 ms; yük altında 241→197 ve 267→172 ms. Ham bench çıktıları saklanmadı.

Koşulmayanlar: CBOMkit'in Java testleri ve `2.x` dalından derlenmiş arka uç.

## 3. Commit'ler ve imzalar

Ad Burak'ın kararıyla `Burak Erdoğan`; e-posta aynı. Global `git config` değişmedi; yalnız bu iş için `-c user.name="Burak Erdoğan"` kullanıldı. Yazar ve committer ikisi de yeni ad. Eski `Signed-off-by: burakerdgn1` satırı iki commit'te de yok.

`git log --format='%h %an <%ae>%n%(trailers)' origin/2.x..`:

```
a5c2ea69b Burak Erdoğan <burakerdogan749@gmail.com>
Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>
Signed-off-by: Burak Erdoğan <burakerdogan749@gmail.com>

53f02b6f2 Burak Erdoğan <burakerdogan749@gmail.com>
Signed-off-by: Burak Erdoğan <burakerdogan749@gmail.com>
```

Commit yapısı: iki commit. İnceleme düzeltmeleri, yeni testler ve yeni README tek "Address review" commit'inde. Üçüncü bir commit'e bölünmedi, çünkü önceki ikinci commit hiç push edilmedi; bakımcı inceleme cevabını tek bir commit'te görür. Mesajda iki satır güncellendi: `bom-ref` maddesi eksik, boş ve yinelenen durumu sayar; README satırı pqtrail commit'ini de anar.

## 4. Gönderim

Tek push komutu:

```sh
git -C ~/Code/cbomkit-pr push --force-with-lease origin tr-02102-1-opa
```

Force gerekir: `origin/tr-02102-1-opa` (`fcb5ff5`) imzasız commit'tir, yerine `53f02b6` gelir (aynı ağaç).

Gönderim sırası:

1. push;
2. genel cevap (§5);
3. satır içi cevaplar (§5), her biri ilgili inceleme yorumunun altına;
4. "Re-request review" (`n1ckl0sk0rtge`).

Cevap dosyaları: `~/Code/pr467-review-2026-12-25/replies/` (`general.md`, `inline-01.md` … `inline-12.md`), bu belgedeki metinden üretildi. Yorum kimlikleri `~/Code/pr467-review-2026-12-25/comments.json`'dan:

| Madde | Yorum kimliği | Dosya ve satır |
|---|---|---|
| 1 | 5032425846 | `pqtrail_cbomkit/tr_02102_1.rego:47` |
| 2 | 5032425852 | `pqtrail/tr-02102-1/classify.rego:222` |
| 3 | 5032425864 | `classify.rego:453` |
| 4 | 5032425869 | `pqtrail_cbomkit/tr_02102_1.rego:94` |
| 5 | 5032425876 | `classify.rego:130` |
| 6 | 5032425884 | `classify.rego:170` |
| 7 | 5032425891 | `classify.rego:404` |
| 8 | 5032425894 | `classify.rego:844` |
| 9 | 5032425901 | `classify.rego:1022` |
| 10 | 5032425907 | `.manifest:11` |
| 11 | 5032425913 | `pqtrail_cbomkit/tr_02102_1.rego:83` |
| 12 | 5032425922 | `policies/tr_02102_1.rego:14` |

Satır içi cevap komutu: `gh api -X POST repos/cbomkit/cbomkit/pulls/467/comments/<kimlik>/replies -F body=@<dosya>`. `-f` (raw field) `@dosya`'yı okumaz, metni olduğu gibi gönderir; dosyadan okumak için `-F` gerekir.

**DCO yedek komutu.** Push'tan sonra DCO denetimi `Co-Authored-By` satırı yüzünden düşerse, yalnız Burak'ın kararıyla:

```sh
cd ~/Code/cbomkit-pr \
  && git log -1 --format=%B | grep -v '^Co-Authored-By: Claude Opus 5.6' \
     | git -c user.name="Burak Erdoğan" commit --amend -F - \
  && git log --format='%h %an <%ae>%n%(trailers)' origin/2.x.. \
  && git push --force-with-lease origin tr-02102-1-opa
```

Ağaç ve `Signed-off-by` satırı aynı kalır, yalnız ikinci commit'in hash'i değişir. Açıklık satırı genel cevapta kalır.

## 5. PR cevabı (İngilizce, son hâl)

### General reply

> Thanks for the detailed review. I reproduced every point against `fcb5ff5` before changing anything, with `opa eval` and through the CBOMkit 2.5.0 backend image. All of them were correct. For the backend runs, a small server built on OPA's Go library stood in for the OPA server.
>
> The fixes are in pqtrail. The bundle is regenerated from policy version `tr-02102-1@2026-01.2` with evaluation date 2026-12-25; no generated file was edited by hand. `opa/tr_02102_1_test.rego` holds regression tests against `data.policies.tr_02102_1.findings`. `opa test opa/` now runs both policies: your 19 tests, unchanged, and 32 test results for this bundle.
>
> One rule changed on purpose apart from your points: the end date for DSA is now 2029-12-31 instead of 2028-12-31. TR-02102-1 says "only recommended until 2029" (Remark 5.5, footnotes to Tables 5.3 and 1.1), while its version history says "from 2029". The companion document TR-02102-2 defines such years as "until the end of the year stated" (Section 3.1.1). I follow that reading. BSI has not confirmed it.
>
> On the three example CBOMs, only two assets in `keycloak-cbom.json` changed results or rules: Ed25519 loses the two false findings, and ConcatenationKDF is now `unknown`. `kafka` and `flick` have the same rules and results as before.
>
> DCO: both commits are signed off. That rewrote `fcb5ff5`, so the branch was force-pushed; its content is the same.
>
> I did not run the Java test suite or a backend built from `2.x`.
>
> Thanks for the pointer to `cbomkit eval` and `quantum_safe.yaml`. I'd like to keep this PR to the 2.x OPA bundle. I'm open to a CEL version for 3.x as a separate PR against `main` once this one is settled, but I can't commit to a timeline yet.
>
> This contribution was developed with AI coding agents and reviewed by me before submission.

### Inline replies

**1. `pqtrail_cbomkit/tr_02102_1.rego:47` (missing `bom-ref`)**

> Reproduced. An asset whose `bom-ref` is missing, empty or duplicated now gets its own key from its position in the CBOM, such as `pqtrail-location:/components/1`. In your example TLS stays `unknown`, ML-KEM-768 is `quantum-safe`, and the check fails. A finding that matches no asset is reported as `unknown`, not dropped. If the CBOM has no `bom-ref`, the finding carries the position key, so CBOMkit cannot attach it to a component, but it counts for the overall status. Assets that share a `bom-ref` are evaluated separately, but their findings are reported under that shared `bom-ref`. Tests: `test_components_without_bom_ref_do_not_share_a_result`, `test_tls_without_bom_ref_is_unknown`, `test_bom_ref_does_not_change_the_results`, `test_components_with_an_empty_bom_ref_do_not_share_a_result`, `test_components_with_a_duplicated_bom_ref_are_evaluated_apart`.

**2. `classify.rego:222` (contradictory primitive or OID)**

> Reproduced, all three. A post-quantum name now conflicts with a primitive of the other purpose (signature or key establishment) and with a known OID of another algorithm or parameter set. The result is `unknown`. An OID that is not in the policy's table is not treated as a conflict. Tests: `test_contradicting_primitive_is_a_conflict`, `test_contradicting_oid_is_a_conflict`.

**3. `classify.rego:453` (parameter parsing)**

> Reproduced. Name and parameter go through one parser that reads `_` and `-` alike and matches whole numbers. `ML_KEM_512` with `768` and `SLH-DSA-SHA2-128` with `192` are conflicts. `FrodoKEM-1976-AES` is reported as an unknown parameter set. Tests: `test_contradicting_parameter_set_is_a_conflict`, `test_parameter_is_matched_as_a_whole_token`.

**4. `pqtrail_cbomkit/tr_02102_1.rego:94` (SHA-256 without a primitive)**

> Reproduced. The adapter now asks the classifier whether the asset is a known hash function, so SHA-256 stays `na` with an omitted or `unknown` primitive. The same path makes MD5 without a primitive `quantum-vulnerable`, as with `hash`. Test: `test_hash_does_not_need_a_primitive`.

**5. `classify.rego:130` (Edwards curve names)**

> Reproduced. `Edwards25519` and `Edwards448` are in the alias table and give the same findings as `Ed25519` and `Ed448`. Tests: `test_scanner_spelling_of_the_edwards_curves`, which also checks that each spelling gives the three expected findings, and `test_keycloak_shaped_cbom`.

**6. `classify.rego:170` (hybrid roles)**

> Reproduced. Both parts must now serve the same purpose. `ECDSA+ML-KEM-768` and `ECDH+ML-DSA-65` get a `CONFLICT` finding and no `HYBRID` finding. Their result is `quantum-vulnerable`, because the policy applies the weaker reading when the classical part is a known scheme. Bare RSA and bare NIST or Brainpool curves can still pair with either kind. Test: `test_hybrid_parts_need_compatible_roles`.

**7. `classify.rego:404` (RSA size in a hybrid)**

> Reproduced. The RSA size comes only from the RSA part, so `RSA-3072+ML-KEM-1024` gives the same result as the `768` variant. `RSA-2048+ML-KEM-1024` still gets `RSA-KEYLEN`. Test: `test_kem_parameter_is_not_an_rsa_key_length`.

**8. `classify.rego:844` (`HMAC-SHA2-256-96`)**

> Reproduced. The hash and the tag length now come from one parser, and both spellings give `MAC-TAGLEN` and `HMAC-TRUNCATION`. Tests: `test_truncated_hmac_is_found_in_both_spellings`, `test_untruncated_hmac_is_not_applicable`.

**9. `classify.rego:1022` (AES sizes)**

> Reproduced, both cases. The policy collects the sizes from the name, `parameterSetIdentifier` and `pqtrail:keySize`, checks that each is 128, 192 or 256, then that they agree. Otherwise the asset is a conflict and gets no recommendation. Test: `test_all_stated_aes_sizes_count`.

**10. `.manifest:11` (README)**

> Added as `opa/tr_02102_1/README.md`. The exporter writes it, so it stays in step with the bundle. It has the pqtrail URL, the pinned revision (pqtrail commit `4dd6af5fecc62242b338c01b533f37ee3603e547` and the policy digest), the license, the export and check commands, the reason for the fixed evaluation date, and the notes on loading the whole directory and on CycloneDX 1.6.

**11. `pqtrail_cbomkit/tr_02102_1.rego:83` (lone `NOT-COVERED`)**

> Done. An asset whose only finding is `NOT-COVERED` is now `unknown`. Test: `test_keycloak_shaped_cbom`.

**12. `policies/tr_02102_1.rego:14` (one evaluation)**

> Done. The findings are evaluated once and used for both the output and the per-asset decision. On the Keycloak example the median `opa bench` time went from about 231 ms to 146 ms on my machine (OPA 1.23.2). On a busier machine the gain was smaller, 241 to 197 ms. The new classification checks take back part of the gain.

## 6. Gönderim sonucu (25.12.2026, Burak'ın onayıyla)

1. **Push:** `git push --force-with-lease origin tr-02102-1-opa` → `fcb5ff5...a5c2ea6 (forced update)`.
2. **Genel cevap:** `gh pr comment 467 -R cbomkit/cbomkit --body-file replies/general.md` → gönderildi.
3. **Satır içi cevaplar:** 12/12 gönderildi. GitHub'dan geri okundu: her inceleme yorumunun altında tek cevap var, metni dosyayla aynı.

   | Madde | Yorum | Cevap |
   |---|---|---|
   | 1 | 5032425846 | 5055227067 |
   | 2 | 5032425852 | 5055227148 |
   | 3 | 5032425864 | 5055227222 |
   | 4 | 5032425869 | 5055227296 |
   | 5 | 5032425876 | 5055227392 |
   | 6 | 5032425884 | 5055227572 |
   | 7 | 5032425891 | 5055227698 |
   | 8 | 5032425894 | 5055227819 |
   | 9 | 5032425901 | 5055228035 |
   | 10 | 5032425907 | 5055228150 |
   | 11 | 5032425913 | 5055228245 |
   | 12 | 5032425922 | 5055228321 |

4. **Yeniden inceleme isteği düştü:** `gh api -X POST repos/cbomkit/cbomkit/pulls/467/requested_reviewers -f 'reviewers[]=n1ckl0sk0rtge'` → `HTTP 404 Not Found`. Hesabın depoda push yetkisi yok (izin sorgusu 403 verdi); API'nin bu isteği yetkisiz hesaba 404 ile reddettiği varsayılıyor, doğrulanmadı. Başka bir yol denenmedi. PR sayfasındaki "Re-request review" düğmesi Burak'a kaldı (`docs/notes/insan-gerekli.md`).

Gönderimden sonra `gh pr view 467 -R cbomkit/cbomkit --json headRefOid,statusCheckRollup`: `headRefOid` `a5c2ea69b2e172c5885849aec50ce180649c14ef`, DCO denetimi `SUCCESS` (`Co-Authored-By` satırıyla). §4'teki DCO yedek komutu gerekmedi. `reviewRequests` boş.

GitHub yanıtları: `~/Code/pr467-review-2026-12-25/replies/sent/all-comments.json`. Aynı dizindeki `inline-NN.json` dosyaları bozuk (zsh `echo`'su JSON'daki `\n`'i satır sonuna çevirdi); kaynak olarak `all-comments.json` geçerli.
