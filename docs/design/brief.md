# F5 tasarım brifi

Tarih: 19.12.2026. Kaynak: `docs/plan/F5-brief.md`. Bu belge F5-0 tasarım oturumunun ürünüdür. Prototip `web/prototype/` altındadır; gerçek API bağlantısı F5-1'dedir.

## Kullanıcılar ve işler

| Kim | İş |
|---|---|
| Güvenlik mühendisi | Hangi dosya hangi kriptoyu kullanıyor, bulgu ne kadar acil, geçiş ne olmalı. Envanter ve bulgu detayında dosya:satır, snippet özeti, kural ve kaynak. |
| CISO / BT risk yöneticisi | BaFin ve BSI tarihlerine göre neredeyiz; hangi risk kabul edildi, kim onayladı, süre ne zaman biter. Genel bakış ve kararlar. |
| Denetçi | Sunucuya güvenmeden paketi tarayıcıda doğrulamak: hibrit imza, günlük, tanık zamanı, güven zinciri, karar geçerliliği. Kanıt doğrulama ekranı. |

Üç iş aynı kabukta durur. Denetçi yolu diğerlerinden görsel olarak ayrılır: "bu tarayıcıda doğrulandı" mührü yalnız WASM sonucu `ok` olduktan sonra görünür.

## Bilgi mimarisi

Kabuk: sol omurga (bölüm numarası + ad), üst şerit (proje, kanıt durumu, tema, dil).

| No | Ekran | F5-0 |
|---|---|---|
| 01 | Genel bakış | prototip |
| 02 | Envanter | prototip |
| 03 | Bağımlılık grafiği | yer tutucu, F5-1 |
| 04 | Kuantum zaman çizelgesi | prototip (F5-0b) |
| 05 | Bulgular | prototip |
| 06 | Kararlar ve onaylar | prototip |
| 07 | Kanıt doğrulama | prototip |
| 08 | Tarama geçmişi | yer tutucu, F5-1 |

Kanıt durumu her ekranın üst şeridinde durur. İki durum vardır:

1. **Paketten okundu.** CBOM, değerlendirme ve rapor demo paketinden türetilmiştir. Mühür yoktur. Kesik çerçeve ve "paketten okundu — bu tarayıcıda doğrulanmadı" metni.
2. **Bu tarayıcıda doğrulandı.** Yalnız 07 ekranında WASM `ok: true` döndükten sonra. Tanık zamanı kaynağıyla yazılır: `tanık witness.example/w1`.

Zaman hiçbir yerde kaynaksız gösterilmez. Tanık yoksa "kendi beyanı" yazılır. Bu demo paketinde tanık vardır.

## Ana akışlar

### Mühendis: bulguyu koda bağlamak

01 → 05 (kritik MD5) → konum `src/hash.js:2` → 02 varlık `crypto:4aa5e170819a6cfb` → parmak izi ve snippet özeti. UNRESOLVED satırı gizlenmez; bu taramada sayı 0'dır ve boş durum bunu söyler.

### CISO: kabul ve tarih

01 dağılım (critical 1, high 0, medium 1, low 4) ve düzenleyici tarihler. 06 risk kabulü: talep eden ada, onaylayan bela ve cem, bitiş 2027-01-17, dört göz 2/2. Bu kabul, 07'nin doğruladığı F4 paketindedir. İptal ayrı bir tarama paketindedir; kabul paketi iptali taşımaz. `rotate-tls` eylemi ayrı koşu kaydıdır (`consume.txt`); kabul paketinde yoktur ve kart bunu söyler.

### Denetçi: paketi bırakmak

07 → F4 paketini doğrula veya dosya bırak. Doğrulayıcı yedi kontrolü ayrı raporlar: Ed25519, ML-DSA-65, Merkle dahil etme, checkpoint, tanık zamanı, güven zinciri, karar geçerliliği. Her satır ad, sonuç, anahtar kimliği ve kararlı kod taşır. Merkle yolu paketteki gerçek kanıttır. Tanık zamanı kaynak adıyla yazılır. Hata kodu insan diline çevrilir; ham JSON "teknik ayrıntı" altındadır.

## Veri kaynağı

Uydurma varlık, bulgu veya skor yoktur. Sayılar `demo/f4-uctan-uca-2026-12-18/` tarama çıktısındandır:

- hedef `target`, 4 çözülmüş varlık, 0 çözülemeyen
- bulgular: MD5 kritik (`src/hash.js:2`), ECDSA-SHA-256 eğrisi belirsiz (orta), P-256 parametreleri (düşük), üç klasik imza (düşük, 2035-12-31)
- politika bu taramada `tr-02102-1@2026-01`; BaFin tarihleri politika paketindeki kilometre taşlarıdır, bu taramanın bulgusu değildir
- kabul: bela + cem, 2027-01-17; eylem `rotate-tls` / `server.crt`, bela onayladı, bir kez tüketildi
- tanık zamanı `2026-12-18T22:42:52Z`

Snippet metni `cmd/pqtrail/f4_demo_test.go` içindeki demo kaynağıdır. Sertifika satırının snippet'i pakette yoktur; arayüz bunu söyler.

## Tasarım ilkelerinin ekrana bağlanması

1. Kanıt önce: mühür yalnız WASM sonrası. Üst şerit varsayılan olarak doğrulanmamış hali gösterir.
2. Dürüst veri: güvenlik skoru yok. Sayılar kaynak ve tarihle.
3. Sakin, yoğun: renk yalnız önem ve durum. Anlam ikon + metin.
4. Özgün kimlik: defter omurgası, serif başlık, mono özet, kanıt mührü. Token'lar `docs/design/tokens.md`.
5. WCAG 2.2 AA: klavye, görünür odak, etiket, `prefers-reduced-motion`.
6. Dil: İngilizce ve Almanca, prototipte geçiş.
7. CSP, harici kaynak yok, `innerHTML` yok. Yol ve snippet metin olarak basılır.
8. Tarayıcıda imza yok. 06 ekranı kopyalanabilir `pqtrail approve …` komutu verir. ADR 0012.

## F5-0 kapsamı dışında

Gerçek API, OIDC, bağımlılık grafiği, tarama farkı, Playwright e2e paketi (yalnız ekran görüntüsü). Bunlar F5-1'dir. Zaman çizelgesi F5-0b prototipindedir.
