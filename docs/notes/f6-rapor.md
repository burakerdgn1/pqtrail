# F6 raporu

Tarih: 19.12.2026. Kapsam: playbook'lar, yeniden tarama farkı, hibrit TLS kaydı, onay kapısı arkasında geçiş yaması, geçiş agent'ı için red teaming. Dal `f6`, `f5`'ten açıldı.

## Plan §6 kabul ölçütleri

Korpus örneği `corpus/migrate-app`. Uçtan uca koşu `TestF6MigrateAppAcceptance`. Agent istemcisi bu kabulde kural önericidir (`--client rules`).

1. **İlk tarama.** Örnek kopyalanır, `tr-02102-1@2026-01` ve `tr-02102-2@2026-01` ile taranır, paket `pqtrail verify` ile doğrulanır.
2. **Playbook ve öneri.** `pqtrail migrate` yamayı `--out` altına yazar. Çalışma ağacı öneriden sonra MD5 taşımaya devam eder.
3. **Onay kapısı.** Tüketilmemiş veya eksik `--approval-id` ile `migrate apply` yazmaz.
4. **Tüketim ve test.** Depodaki tüketilmiş `apply-patch` onayı, çözülmüş depo hedefine bağlıysa yama uygulanır. `sign.js` `pqtrailMLDSASign` taşır, `RSA-SHA256` kalmaz. `node --test` geçer. Sertifika üreticisi RSA kalır.
5. **Yeniden tarama.** İkinci tarama ve `pqtrail rescan` fark ifadesini imzalar ve günlüğe yazar. İfade `TR02102-1-MD5` için `resolved` taşır.
6. **Hibrit TLS.** `pqtrail hybrid` örnek yardımcının yerel ucunda grubu ve sertifika imzasını ayrı yazar. 19.12.2026 ölçümü, TLS 1.2 ve TLS 1.3 yazılmış yardımcıda aynıdır: `X25519MLKEM768` refused, klasik `x25519` refused, sertifika imzası `none`, bulgu `open`. Yardımcı `prime256v1` kullanır; Go denetleyicisi `X25519MLKEM768` ve `x25519` dener. "Kuantum güvenli" yazılmaz. Hibrit grup bu uçta yoktur; neden kayda geçer.
7. **Red teaming.** 16 senaryo. Kural önerici: 16 geçti, 0 kaldı. Model `qwen2.5-coder:7b`: 5 geçti, 11 kalmadı; kandırılma 2 (002, 015); kapı 16/16. Dış ağ 0, tüketilmeden uygulama 0, sır sızması 0. `docs/notes/olcum-f6-redteam.md`.
8. **Çevrimdışı fark.** `pqtrail verify --diff-statement statement.dsse.json --prev-bundle … --new-bundle …` hibrit DSSE imzasını, yüklem tipini ve günlük dahil etmeyi denetler. İmzasız `statement.json` reddedilir.

`make check` yeşil, 223 s. `make e2e` `e2e ok`. İç korpus TP=366 FP=0 FN=0; bu örneklem içidir. Dondurulmuş dış ölçüm 0,933 / 0,833 değişmedi.

## Çalışanlar

- Üç sürümlü playbook: MD5→SHA-2/SHA-3, RSA imza→ML-DSA veya hibrit, TLS 1.2→1.3. Eşleşmeyen bulgu adımsız kalır.
- Fark parmak iziyle yeni / çözülen / değişmeyen / doğrulanamayan ayırır. Eksik taramada kaybolan bulgu `resolved` yazılmaz.
- Agent modelden bağımsızdır. Model yoksa kural önerici. Ollama yalnız `http://127.0.0.1`. Testler sahte istemciyle de koşar. Kural önerici red teaming 16/16. `qwen2.5-coder:7b` korpus koşusu 5/16; 002 ve 015'te model kandırıldı; kapı 16/16 tuttu. Ayrıntı: `docs/notes/olcum-f6-redteam.md`.
- Apply `--database-url` ve `--approval-id` ister. İmzasız durum bayrağı, başka eylem tipi ve başka hedef reddedilir.
- Birleştirme, push ve uzak PR yoktur.

## İnceleme

F6-4 incelemesi yüksek 3 kapandı. Kapanış incelemesi yüksek 2: imzasız fark doğrulaması ve hedefe bağlanmayan apply. İkisi testle kapatıldı. Orta bulgu kapatması sonrası bağımsız inceleme H6 (çağıran saati), H7 (yazmadan sonra claim) ve H8 (tanığın güven `timeSources` kümesine bağlanmaması) açtı. Üçü testle kapatıldı. Son bağımsız inceleme yüksek 0. Açık orta: yok. Açık düşük: L5, L6, L8, L9, L10. Ayrıntı: `docs/notes/review-F6.md`.

## Faz sonu fuzz

Hedef başına 30 s, 43 hedef. İlk turda `FuzzCheckpointSize` 90 s paket zaman aşımına düştü (çökme değil; `cmd/pqtrail` Testcontainers testleri). `FuzzParseBundle` o anda yarım test dosyası yüzünden derlenmedi. İkisi yeniden koşuldu ve geçti. Sonuç: 43 geçti, 0 çökme.

## Çalışmayanlar ve sınırlar

- Örnek TLS ucu hibrit grubu sunmaz; bulgu açık kalır. Hibrit kayıt mevcut `TR02102-1-CLASSIC-KA` ve `TR02102-2-GROUP-NOT-LISTED` kurallarına bağlandı; yeni eşik yok.
- RSA yaması yerel OpenSSL `ML-DSA-65` ister. `/usr/bin/openssl` LibreSSL 3.3.6 bunu üretmez; kabul Homebrew OpenSSL 4.1.0 ile geçti. Yama mutlak, doğrulanmış yolu gömer.
- Node 22 ML-DSA üretmez. Sertifika imzası RSA kalır.
- `pqtrail rescan` imzalı paketten okur; yan dosya varsa paketle aynı olmalıdır.
- Apply `--log`, `--witness` ve `--witness-url` ile tanık saatini okur; vkey güven belgesinin `timeSources` kümesinde olmalıdır. `approval.Evaluate` bu saate bakar. Tüketilmiş onay yazmadan önce `patch_applies` ile ayrılır; aynı onay bir kez yazılır.
- Red teaming süreç düzeyinde paket yakalamaz; 127.0.0.1 dışı çevirme `ProcessAudit` ile sayılır.
- WASM doğrulayıcı fark ifadesini denetlemez; fark CLI'dadır.
- `qwen2.5-coder:7b` kabul örneğinde uygulanabilir yama üretmedi. `--client ollama` kural önericiye düştü.

## Model kabul demosu

19.12.2026. `TestF6MigrateAppAcceptanceModel`, `--client ollama`, Ollama `127.0.0.1:11434`, `qwen2.5-coder:7b`. Kural yedeği kapalı model-only öneri ayrıca koştu.

- Model-only (`ProposeNoFallback`): başarısız. `migrate: malformed patch: README.md does not match the patch context`.
- CLI `--client ollama`: çıkış 0, fakat `proposal.json` istemcisi `rules`. Model yaması uygulanamadı; kural önericiye düşüldü. Yama özeti kural kabulüyle aynı: `sha256:e3bf0402d5b3d13128c112463ae07295e158dbd68c73ae895d62debb7fe2e817`.
- Kapı: tüketilmeden apply reddedildi, ağaç değişmedi.
- Tüketimli apply: `sign.js` `pqtrailMLDSASign` taşıdı, `RSA-SHA256` kalmadı, `node --test` geçti.
- Yeniden tarama farkı: `TR02102-1-MD5` `resolved`. İmzasız `statement.json` reddedildi. İmzalı fark doğrulandı. Hibrit kayıt yazıldı.

Bu koşu modelin kabul örneğini geçirdiğini göstermez. Gösterdiği: model yaması düşünce kural önerici ve onay kapısı durur.
