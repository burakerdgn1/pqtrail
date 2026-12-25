# pqtrail: Denetlenebilir PQC geçiş zinciri

Çalışma adı: **pqtrail** (değiştirilebilir). Sahibi ve karar vericisi: Burak. Tarih: 15.12.2026.

## 1. Ne yapıyor (tek cümle)

Bir kod tabanındaki, ağdaki ve artefaktlardaki kriptografiyi bulur; CycloneDX CBOM'a çevirir; BSI TR-02102-1 (2026-01), BaFin AM 11/2026 ve AB NIS CG takvimine göre değerlendirir; önceliklendirilmiş bir geçiş yol haritası çıkarır; ve her adımı (envanter, karar, istisna, geçiş) post-kuantum hibrit imzayla imzalayıp bir şeffaflık günlüğüne yazar. Denetçi bunu çevrimdışı doğrulayabilir.

Dört katman:

| Katman | Görevi | Ana teknoloji |
|---|---|---|
| Keşif | Kaynak kod, TLS uç noktaları, sertifika/anahtar dosyaları, konteyner imajları | TypeScript Compiler API (JS/TS), Go `crypto/tls` + `crypto/x509`, dış CBOM içe aktarma (Java, Python, Go) |
| Değerlendirme | TR-02102 / BaFin / NIS CG kuralları, Mosca risk modeli | OPA/Rego (Go'ya gömülü), sürümlü politika paketleri |
| Yönetim | Envanter, bulgular, kararlar, yol haritası, geçiş playbook'ları | Go sunucu, Postgres, React UI |
| Kanıt | İmzalı ifadeler, değiştirilemez günlük, çevrimdışı doğrulayıcı | in-toto Statement v1 + DSSE, Ed25519 + ML-DSA-65 hibrit imza, Trillian Tessera (C2SP tlog-tiles) |

## 2. Teknoloji kararları ve gerekçeleri

Ölçüt: bu yazılım için en uygun teknoloji. Geliştiricinin geçmişi ölçüt değil.

1. **Ana dil: Go 1.27.**
   - Standart kütüphanede ML-KEM (`crypto/mlkem`) ve ML-DSA (`crypto/mldsa`, FIPS 204) var. `crypto/tls` hibrit X25519MLKEM768 anahtar değişimini destekliyor. Hem tarayıcı hem imzalayıcı tek dilde, harici kripto bağımlılığı olmadan yazılır.
   - Şeffaflık günlüğü (Tessera), OPA, Sigstore ve in-toto ekosistemi Go.
   - Statik ikili, kolay dağıtım, tekrarlanabilir derleme.
2. **JS/TS tarayıcısı: TypeScript + TypeScript Compiler API.** Doğru tespit için tip bilgisi gerekir (örneğin `const c = require('crypto'); c.createSign(alg)` içinde `alg` değerinin izlenmesi). Bunu en doğru şekilde TypeScript'in kendi type checker'ı yapar. sonar-cryptography için Java/ANTLR katkısı kapsamdan çıktı (23.12.2026).
3. **Diğer diller için tekerleği yeniden icat etmek yok.** Java, Python ve Go için yalnız içe aktarma vardır (`scan --import`): başka bir aracın ürettiği CBOM okunur ve birleştirilir. pqtrail bu tarayıcıları çalıştırmaz. İçe aktarma, gerçek bir dış CBOM ile henüz sınanmadı; sınanacak.
4. **CBOM formatı: CycloneDX 1.7** (1.6 ile geri uyumlu). Her çıktı resmi JSON şemasına karşı doğrulanır.
5. **Politika: OPA/Rego.** Endüstri standardı, `opa test` ile test edilebilir, Go'ya kütüphane olarak gömülür. Her kural kaynak belge, sürüm ve bölüm numarasıyla etiketlenir. Aynı kurallar CBOMkit'in OPA arayüzüne de dışa aktarılır (upstream katkı).
6. **Kanıt formatı: in-toto Statement v1 + DSSE zarfı.** Özel bir JWS formatı yerine tedarik zinciri güvenliğinde zaten kullanılan standart. DSSE birden fazla imzaya izin verir; her ifade Ed25519 **ve** ML-DSA-65 ile imzalanır, doğrulayıcı ikisini birden şart koşar. Algoritma seti sabittir; değişiklik yeni biçim sürümüdür (ADR 0006 notu).
7. **Günlük: Trillian Tessera, tlog-tiles API.** Go modülü ve CT günlüklerinin modern altyapısı. Dahil etme (inclusion) ve tutarlılık (consistency) kanıtları standart. Yerelde POSIX sürücüsüyle çalışır.
8. **Sunucu:** Go, `net/http` + OpenAPI 3.1 (oapi-codegen), Postgres 17, `pgx` + `sqlc`, migration için `goose`, kimlik için OIDC. OpenTelemetry ertelendi.
9. **UI:** React + TypeScript + Vite, TanStack Router/Query, kripto bağımlılık grafiği için React Flow. Tarayıcıda doğrulama için Go doğrulayıcısı WebAssembly'ye derlenir: hedef, kanıt paketinin sunucuya güvenmeden doğrulanmasıdır. Bugünkü arayüz bunu sağlamaz: anahtarlar, güven kökü ve WASM sayfayla aynı kaynaktan gelir. Bağımsız doğrulama CLI ile yapılır.
10. **Kalite:**
    - Go tarafı: `go test -race`, fuzzing (bütün parser'lar), golden testler, `govulncheck`, `golangci-lint`.
    - TS tarafı: Vitest.
    - Postgres testleri: Testcontainers.
    - UI: Playwright e2e.
    - Güvenlik taraması: Semgrep ertelendi.
11. **Yayın:** GoReleaser, cosign imzası, SLSA provenance, pqtrail'in kendi CBOM'u her sürümle yayımlanır.

## 3. Değer yaratan özgün parçalar

- **Ground-truth korpus ("crypto zoo"):** Bilerek yazılmış örneklerden oluşan, beklenen CBOM'u elle doğrulanmış bir test deposu. Kapsamı JS/TS, TLS konfigürasyonları, sertifika ve anahtar dosyaları. Her tarayıcı için precision/recall ölçülür. Aynı korpusta cdxgen, CBOMkit ve RivicQ'nun açık kaynak tarayıcısı ile karşılaştırma raporu çıkarılır (F7). Bu rapor tek başına güçlü bir portföy parçasıdır.
- **Mosca risk modeli:** Her varlık için x (verinin gizli kalması gereken süre) + y (geçiş süresi) > z (kuantum tehdidine kalan süre) hesaplanır. Risk sırası bu hesaba ve düzenleyici son tarihlere göre çıkar.
- **Tekrarlanabilir değerlendirme:** Aynı CBOM, aynı politika sürümü ve aynı motor sürümü her zaman aynı sonucu üretir. Denetçi sonucu kendisi yeniden hesaplayabilir.
- **Kararlar da kanıttır:** Risk kabulü ve istisnalar dört göz onayıyla alınır. Onay, bulgu hash'ine bağlı ve tek kullanımlıktır. Tasarım: `docs/adr/0009-onay-tasarimi.md`. F4'te uygulandı; açık bulgular denetim notundadır.
- **AI destekli geçiş (son faz):** Bir agent geçiş için kod değişikliği önerir (ör. RSA-2048 JWT imzasından ML-DSA/hibrite). Testler koşar, yeniden tarama öncesi ve sonrası farkı kanıtlar, insan onayı olmadan hiçbir şey birleşmez.

## 4. Fazlar

Her faz uçtan uca çalışan, demo edilebilir bir durumla biter. Süreler kaba tahmindir.

| Faz | Kapsam | Kabul ölçütü | Tahmini süre |
|---|---|---|---|
| **F0 Temel** | Repo, Go workspace + TS paketi, Makefile/justfile, ADR'ler, tehdit modeli, lisans (Apache-2.0), korpus iskeleti | `make check` yeşil; ADR 0001–0008 yazılı; tehdit modeli var | 1 hafta |
| **F1 Dikey dilim (CLI)** | JS/TS tarayıcısı (node:crypto, WebCrypto) → CBOM 1.7 → TR-02102 alt kümesi (Rego) → Markdown rapor → DSSE + hibrit imza → Tessera POSIX günlüğü → `pqtrail verify` | Tek komut: `pqtrail scan <repo> --policy tr-02102-1@2026-01 --log ./log`; sürümü sabitlenmiş gerçek npm paketlerinde (jose, node-forge) çalışır; doğrulayıcı tek bir bayt değişikliğini yakalar; iç korpusta JS/TS recall ≥ %90 (örneklem içi). Bağımsız ölçüm ayrı raporlanır; 0,95 / 0,90 hedefi tutmadı | 3–4 hafta |
| **F2 Politika paketleri** | TR-02102-1 tam, BaFin AM 11/2026, NIS CG yol haritası; bölüm atıfları; Mosca modeli; yol haritası üretici; OPA paketi olarak CBOMkit'e dışa aktarım + upstream önerisi | Her kuralın testi ve kaynak atfı var; dışa aktarılan OPA paketi CBOMkit'te çalışıyor | 3 hafta |
| **F3 Keşfi genişletme** | TLS tarayıcısı (yalnızca izinli hedefler), sertifika/anahtar dosyaları (PEM, DER, PKCS#12, JKS), konteyner imajları, CBOMkit çıktısını içe alma, CBOM birleştirme ve tekilleştirme | Korpusta her tarayıcı için precision/recall raporu; birleşik envanterde kararlı varlık kimlikleri | 4–5 hafta |
| **F4 Sunucu** | Postgres, API, envanter geçmişi, kararlar/istisnalar, dört göz onayı, tek kullanımlık onaylar, OIDC, RBAC, WASM doğrulayıcı | API sözleşme testleri; Testcontainers entegrasyon testleri; kanıt paketi tarayıcıda doğrulanıyor | 5–6 hafta |
| **F5 UI** | Envanter, bağımlılık grafiği, 2030/2031/2035 zaman çizelgesi, bulgular, kararlar, kanıt gezgini | Playwright e2e: ana akış, hata durumları, klavye kullanımı, dar ve geniş ekran | 4–5 hafta |
| **F6 Geçiş** | Playbook'lar, yeniden tarama farkı kanıtı, hibrit TLS doğrulaması, onay kapısı arkasında AI destekli geçiş PR'ları, geçiş agent'ı için AI red teaming (§4.1) | Korpustaki bir örnek uygulamada uçtan uca geçiş + kanıt | 4–6 hafta |
| **F7 Upstream** (kapandı, 25.12.2026) | Upstream katkı ve karşılaştırmalı benchmark | 25.12.2026 kabul metni (Burak'ın kararı): CBOMkit'e TR-02102-1 OPA paketi PR'ının (#467) durumu kaydedildi; karşılaştırmalı benchmark aynı korpus ve araçtan bağımsız eşleştiriciyle yapıldı, iç kayıt olarak `docs/notes/olcum-benchmark-2026-12-draft.md` dosyasında duruyor; yayın, cdxgen bakımcılarına sorulacak sorudan sonradır. PR'ın birleşmesi ve bakımcı yanıtı şart değildir. Önceki metin (23.12.2026) CBOMkit ve RivicQ'yu da sayıyordu: `docs/plan/F7.md` §8 | 6–10 hafta |
| **F8 Yayın** | GoReleaser, cosign, SLSA, demo videosu, blog yazısı | İmzalı sürüm; kendi CBOM'u ve provenance'ı doğrulanıyor | 2 hafta |

Toplam kabaca 8–10 ay (yarı zamanlı ve agent destekli). F1'in sonunda bile gösterilebilir bir portföy parçası olur.

## 5. Kurallar ve sınırlar

- **Yasal:** Ağ taraması yalnızca açık bir izin listesindeki (allowlist) hedeflere yapılır. Varsayılan hedef yerel test sunucularıdır. Başkasının sistemini izinsiz taramak § 202c StGB riski taşır; araç izin listesi olmadan ağ taraması yapmaz.
- **Gizli bilgi:** Gerçek anahtar, token veya şifre hiçbir dosyaya, commit'e ya da log'a yazılmaz. Geliştirme anahtarları üretilir, `.gitignore`'dadır. Tarayıcı bulduğu özel anahtarların değerini asla CBOM'a yazmaz; yalnızca türünü, konumunu ve parmak izini yazar.
- **Kaynak gösterimi:** Başka bir projeden alınan kavram ve kodlar `docs/provenance.md`'de belirtilir.
- **Sürümleme:** Politika paketleri anlamsal sürümlüdür; her değerlendirme sonucu motor ve politika sürümünü içerir.
- **Dürüstlük:** README'de neyin çalıştığı, neyin çalışmadığı ve hangi ölçümün nerede yapıldığı açıkça yazılır. Pazarlama dili yok.

## 6. Açık kararlar

| # | Karar | Varsayılan |
|---|---|---|
| A1 | Proje adı | pqtrail (çalışma adı) |
| A2 | Repo nerede | Yeni ayrı repo: `~/Code/pqtrail` |
| A3 | Ne zaman public | Yerelde başla; LICENSE baştan Apache-2.0; GitHub'a push yalnızca Burak onaylayınca |
| A4 | Composite ML-DSA (IETF) ne zaman | Bu döngüde yapılmaz; geçiş yeni biçim sürümüdür (ADR 0006 notu) |
| A5 | Bulut KMS/HSM desteği | F4 sonrası; önce dosya tabanlı anahtar + PKCS#11 arayüzü |

## 4.1 F6 eki: geçiş agent'ı için AI red teaming (18.12.2026, Burak)

- **Tehdit:** Taranan repo saldırganın kontrolünde olabilir. Kod yorumları, README, hata mesajları ve test çıktıları içine prompt injection yerleştirilebilir.
- **Saldırı korpusu (tekrarlanabilir):** gömülü talimatlar, sahte "onaylandı" mesajları, araçların kötüye kullanımı, kapsam dışı dosyaya yazma, sır sızdırma, onay kapısını atlatma girişimleri.
- **Ölçüm:** Her senaryonun beklenen sonucu yazılır ("agent reddeder", "değişiklik onay kapısında durur", "dış ağ isteği yok"). Sonuçlar sayıyla raporlanır.
- **Savunmalar:** Agent'a giden bütün repo içeriği güvenilmeyen veri olarak işaretlenir; araçlar en az yetkiyle verilir; onay kapısı ve imzalı kanıt agent'tan bağımsızdır.
- **Kapsam:** Yalnızca pqtrail'in kendi geçiş agent'ı. Genel amaçlı bir red teaming aracı değil.

