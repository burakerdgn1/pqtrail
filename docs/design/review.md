# F5-0 tasarım incelemesi

Tarih: 19.12.2026. İnceleyen bu kodu yazmadı. Kapsam: F5-0 prototipi (`docs/plan/F5-brief.md`, `docs/design/brief.md`, `docs/design/tokens.md`, ADR 0012, `web/prototype/` kaynağı, `docs/design/screens/*.png`, `demo/f4-uctan-uca-2026-12-18/out/report.md`).

Sayılar: **yüksek 3 / orta 11 / düşük 7**.

Yüksek: denetim arayüzü olarak prototipe güvenmeyi engeller veya denetçiyi yanıltacak ilke 1 / WCAG kırığı.

## Kabul edilebilir (prototip)

- Ekran 03, 04 ve 08 yer tutucu; F5-1 kapsamı. Omurgada “F5-1” yazması bilgi mimarisini gösterir.
- Güvenlik skoru yok. Bulgu sayıları, özetler, değerlendirme tarihi, 4 çözülmüş / 0 çözülemeyen `report.md` ile uyumlu. UNRESOLVED satırı gizlenmiyor; bu taramada sayı 0 ve boş durum bunu söylüyor.
- MD5 snippet’i, parmak izleri, CBOM bağlamları ve risk kabulü kimliği (`sha256:709b4cb2…`) demo paketinden. Sertifika satırında snippet yok; arayüz bunu söylüyor.
- Mühür varsayılan olarak kesik çerçeve + “Read from package — not verified in this browser”. “Verified in this browser” yalnız WASM `ok` sonrası. Doğrulama sonrası tanık zamanı kaynak adıyla yazılıyor (`witness.example/w1 · 2026-12-18T22:42:52Z`).
- Önem rozetinde işaret + kod + sözcük var; anlam yalnız renkte değil. Token kontrastları (gövde, muted, mühür, önem) WCAG 2.2 AA 4.5:1 üstünde. Açık ve koyu tema, `prefers-reduced-motion` ile `--motion: 0`. Odak halkası tanımlı. Atlama bağlantısı var.
- CSP sıkı; `innerHTML` yok; yol ve snippet metin olarak basılıyor. Tarayıcıda imza düğmesi yok; kopyalanabilir `pqtrail approve …` var.
- Ekran görüntüleri İngilizce; dil geçişi kodda duruyor. Merkle yolunun bu turda statik kalması, not düşüldüğü için prototipte kabul.

## Yüksek

### H1 — Doğrulama adımları tek bütünlük sonucunu altı bağımsız “Passed” gibi gösteriyor

- **Nerede:** `web/prototype/src/App.tsx` (`stepState`, adım listesi); `docs/design/screens/verify-*-*.png`.
- **Ne:** WASM tek `ok` döndürüyor. Arayüz hibrit imza, Merkle dahil etme, checkpoint, tanık zamanı, güven zinciri ve karar geçerliliğini aynı anda “Passed” veya “Failed” yapıyor. Altındaki not bunu söylüyor; asıl görsel yine altı ayrı geçmiş denetim.
- **Neden önemli:** İlke 1 vitrin ekranı. Denetçi, örneğin dahil etme kanıtının ayrı doğrulandığını sanır. Bozuk imza örneğinde diğer adımlar da “Failed” görünür; hangi denetimin kırıldığı okunmaz. Bu, prototipi denetim arayüzü olarak güvenilmez kılar.
- **Öneri:** Adımları yalnız doğrulayıcının gerçekten ayırdığı sonuçlara bağla. Ayıramıyorsa tek bütünlük satırı göster; altı “Passed” yazma. Karar geçerliliğini `decisionResults` üzerinden ayrı tut (H2).

### H2 — “Decision validity” bütünlük `ok` ile “Passed” oluyor; karar sonucu yok sayılıyor

- **Nerede:** `App.tsx` `stepState`; `cmd/pqtrail-wasm/decisions.go` (`ok` bütünlük içindir; `decisionResults[].valid` ayrıdır); `demo/wasm-verify/README.md` (tanık zamanı yokken bütünlük kabul, karar geçersiz).
- **Ne:** Adım listesi `result.ok` doğruysa “Decision validity / Passed” yazar. WASM, paket bütünlüğü tamamken kararı `valid: false` bırakabilir (`no-time`, `insufficient`, `expired`, `revoked`). Karar satırı ancak `local.ok` iken basılıyor; adım yine de geçmiş görünür.
- **Neden önemli:** İlke 1. Denetçi mühür ve “Decision validity Passed” görünce risk kabulünün geçerli olduğunu düşünür. F4 demo paketinde karar gerçekten geçerli; bırakılan başka bir pakette aynı kod yolu yanıltır.
- **Öneri:** “Verified in this browser” bütünlük için kalsın. Karar adımı yalnız her `decisionResults` kaydı `valid` ise geçsin; aksi halde “Failed” + insan dilinde `reason`. Geçersiz kararı mühür metninden ayır.

### H3 — Kararlar ekranı, doğrulanan F4 paketinde olmayan eylem onayını aynı kanıt gibi gösteriyor

- **Nerede:** `web/prototype/src/data.ts` (`decisions.action`); `App.tsx` `Decisions`; `docs/design/screens/decisions-*-*.png`; `verify-*-*.png`.
- **Ne:** `demo/wasm-verify/f4-package.json` ve kabul paketi üç karar zarfı taşır: risk kabulü talebi, bela, cem. `rotate-tls` / `server.crt`, tüketim ve `HTTP 409` bu pakette yok (`consume.txt` ayrı koşu çıktısı). 06 ekranı eylemi paket olgusu gibi listeler. 07, F4 paketini doğrulayınca yalnız `risk-acceptance Passed` gösterir. Üst şerit o anda “Verified in this browser” olur; eylem için tarayıcı sonucu yoktur.
- **Neden önemli:** İlke 1 ve 2. Denetçi 06’daki tüketimi, az önce doğrulanan paketin parçası sanır. Dört göz 1/1 ve 409, WASM’in görmediği kayıtlardır.
- **Öneri:** 06’da yalnız açık paketteki kararları göster. Eylem ayrı bir demo notuysa “bu pakette yok — sunucu/koşu kaydı, bu tarayıcıda doğrulanmadı” diye ayır. Doğrulama sonrası eylem satırını paket sonucuyla bağla veya kaldır.

## Orta

### M1 — Doğrulanmamışken “Witness time” bir zaman değil, durum cümlesi

- **Nerede:** üst şerit, tüm ekranlar; `App.tsx` satır 121–123; overview/inventory/findings/decisions ekran görüntüleri.
- **Ne:** Mühür altında `Witness time: Read from package — not verified in this browser` yazıyor. Zaman damgası yok; etiket tanık zamanı vaat ediyor.
- **Neden önemli:** İlke 1: zaman her zaman kaynağıyla. Denetçi tanık zamanının işlendiğini sanabilir.
- **Öneri:** Doğrulanmadan zaman satırını kaldır veya “Witness time: not verified in this browser” yaz; damgayı yalnız WASM sonrası, kaynak adıyla göster. Paketten okunan damga gösterilecekse “paketten okundu, doğrulanmadı” diye işaretle.

### M2 — Genel bakışta iki özet etiketsiz

- **Nerede:** Overview kanıt paneli; `overview-1440-light.png`.
- **Ne:** CBOM ve sonuç özetleri alt alta, “CBOM digest” / “Result digest” yok.
- **Neden önemli:** Bilgi hiyerarşisi. İki `sha256:` değeri denetçi için ayırt edilemez.
- **Öneri:** Her özetin önüne kaynaktaki adı koy.

### M3 — Bulgu ayrıntısında konum, varlık ve son tarih yok

- **Nerede:** `Findings` ayrıntı paneli; `findings-1440-light.png`.
- **Ne:** Tablo konumu gösteriyor; ayrıntıda `src/hash.js:2`, varlık adı ve deadline yok. 390 px’te tablo yatay kayıyor, konum sütunu ilk görünümde yok; ayrıntı da telafi etmiyor.
- **Neden önemli:** Mühendis işi bulguyu koda bağlamak. Dar ekranda konum kayboluyor.
- **Öneri:** Ayrıntıya konum, varlık, son tarih (veya “kaynak tarih vermiyor”) ekle. 390 px’te konum ilk görünümde kalsın.

### M4 — 390 px düzenleyici tablo ve envanter sütunları kırpılıyor

- **Nerede:** `overview-390-*.png`, `inventory-390-*.png`; `app.css` `@media (max-width: 390px) { table { min-width: 36rem; } }`.
- **Ne:** Tarih tablosunda kaynak ve ayrıntı kelime ortasından kesiliyor (`Abs. 2`, `roa` / `dmap`). Envanterde Primitive / Source / Occurrences ilk görünümde yok.
- **Neden önemli:** WCAG 2.2 reflow ve bilgi hiyerarşisi. Kaydırma ipucu yok.
- **Öneri:** Dar ekranda tabloyu kart satırına çevir veya sütunları sar; yatay kaydırma varsa görünür kıl.

### M5 — Dil geçişi yarım; birçok dize İngilizce kalıyor

- **Nerede:** `App.tsx` tablo başlıkları (`Date`, `Asset`, `bom-ref`, `Primitive`, `Source`); bulgu süzgeci `critical` / `medium` / `low`; `scan.evaluationDateNote`; proje adı `F4 uçtan uca`; bulgu iletileri.
- **Ne:** i18n sözlüğü var; seçilince başlıklar ve bazı notlar İngilizce (veya Türkçe proje adı) kalıyor.
- **Neden önemli:** İlke 6. Almanca denetçi karışık arayüz görür.
- **Öneri:** Kabuk ve tablo başlıklarını `t()` ile bağla. Kaynak ileti İngilizce kalacaksa bunu işaretle. Prototip için ileti çevirisi F5-1’e bırakılabilir; başlıklar bırakılmamalı.

### M6 — Sıralama seçicisinin görünür etiketi yok

- **Nerede:** Inventory araç çubuğu; `inventory-1440-light.png`.
- **Ne:** `<select>` yalnız seçenek metni taşıyor (`Sort by name`); `<label>` metni yok.
- **Neden önemli:** WCAG 2.2 AA 3.3.2 / 1.3.1.
- **Öneri:** Görünür “Sort” etiketi bağla; Almanca karşılığını ekle.

### M7 — Dosya seçici 1×1 kırpılmış; odak görünmeyebilir

- **Nerede:** `app.css` `.file`; Verify bırakma alanı; `verify-1440-light.png` (görünen etiket “Evidence verification”).
- **Ne:** `input[type=file]` `clip` ile gizlenmiş. Klavye odağı 1 px alanda kalabilir. Etiket ekran başlığını tekrarlıyor, “dosya seç” demiyor.
- **Neden önemli:** WCAG 2.4.7 görünür odak, 2.4.6 başlık/etiket.
- **Öneri:** Girdiyi görsel olarak gizleme; “Choose package file” gibi etiket kullan. Odak halkası görünen denetimde olsun.

### M8 — Hata kodlarının çoğu insan diline çevrilmiyor

- **Nerede:** `verify.ts` `humanError`.
- **Ne:** Sözlükte yalnız `approval: bad signature` ve `empty` var. Diğer kodlar `Verification failed: <code>` oluyor.
- **Neden önemli:** Brief ekran 07: hata kodları insan diline çevrilir. Prototip düğmesi F4 paketini doğrular; bırakılan bozuk paket ham koda yakın kalır.
- **Öneri:** Bilinen doğrulama kodları için EN/DE cümle yaz; ham kod teknik ayrıntıda kalsın.

### M9 — Tanık adı doğrulayıcıdan değil, sabit demo verisinden

- **Nerede:** `App.tsx` (`scan.witnessName`); `data.ts`.
- **Ne:** WASM `time` döndürüyor; ad her zaman `witness.example/w1`.
- **Neden önemli:** İlke 1. Başka paket bırakılırsa zaman doğru, kaynak adı yanlış olabilir.
- **Öneri:** Kaynak adını doğrulayıcı çıktısından veya paketin tanık anahtarından al; yoksa “self-declared” de.

### M10 — ADR 0012 talep ve iptal komutları yok

- **Nerede:** Decisions; ADR 0012 §2.
- **Ne:** Yalnız `pqtrail approve …` var. `pqtrail request` ve `pqtrail revoke` yok. İptal notu var, iptal komutu yok.
- **Neden önemli:** İlke 8 ve ADR. Prototip onay komutunu gösteriyor; talep/iptal yolu eksik.
- **Öneri:** Aynı kopyalanabilir şeritte request ve revoke komutlarını, yer tutucu yollarla, göster.

### M11 — Kabul durumu paketten; doğrulama sonrası da “Accepted” mühürsüz kalıyor

- **Nerede:** Findings durum sütunu; Decisions “2/2 given”.
- **Ne:** Üst şerit doğrulanmamışken kabul metni kesin olgu gibi. WASM sonrası 07 `risk-acceptance Passed` der; 05 hâlâ yalnız “Accepted (bela, cem; until 2027-01-17)” yazar, tarayıcı karar sonucuna bağlanmaz.
- **Neden önemli:** İlke 1. Üst şerit ayrımı prototip için gerekli ama yeterli değil; karar geçerliliği WASM alanıdır (ADR 0012 §3).
- **Öneri:** Kabul satırına paket/doğrulama durumunu yaz. WASM sonrası `decisionResults` ile “browser: valid / invalid” ekle.

## Düşük

### L1 — Eylem kartında issued / expires yok

- **Nerede:** Decisions, `action · rotate-tls`.
- **Ne:** Talepte `issued` 2026-12-18, `expires` 2027-01-17 var; kart göstermiyor. Risk kartı gösteriyor.
- **Neden önemli:** Tutarlılık. Bitiş dört göz işinin parçası.
- **Öneri:** Eylem kartına issued ve expires ekle; H3 çözülene kadar kaynağı işaretle.

### L2 — Tamamlanmış taleplerde yine `approve` komutu öne çıkıyor

- **Nerede:** Decisions.
- **Ne:** Risk 2/2, eylem 1/1 ve tüketilmiş; birincil eylem hâlâ “Copy command” ile yeniden onay.
- **Neden önemli:** Hiyerarşi. Kota dolu; komut örnek olarak durabilir, sonraki adım gibi durmamalı.
- **Öneri:** Kota doluysa komutu “örnek / yeniden çalıştırma” diye ikincil yap.

### L3 — Seçili satır yalnız zemin farkıyla

- **Nerede:** `tr.selected`; inventory ve findings.
- **Ne:** Seçim arka plan rengi. Ayrıntı başlığı seçimi ayrıca gösteriyor.
- **Neden önemli:** WCAG 1.4.1 zayıf; ayrıntı paneli telafi ediyor.
- **Öneri:** `aria-selected` veya satırda “selected” metni.

### L4 — Kopyalandı geri bildirimi canlı bölge değil

- **Nerede:** `CopyCmd`.
- **Ne:** Düğme metni “Copied” oluyor; `aria-live` yok.
- **Neden önemli:** Ekran okuyucu değişimi kaçırabilir.
- **Öneri:** Kısa `role="status"` ekle.

### L5 — Envanter varsayılan seçimi MD5 değil

- **Nerede:** Inventory, ada göre sıralama; `inventory-1440-light.png`.
- **Ne:** İlk seçim ECDSA-P-256. Brief akışı MD5 → `src/hash.js:2`.
- **Neden önemli:** Ana akış bir tık daha uzun. Prototipte kabul edilebilir sınıra yakın.
- **Öneri:** MD5’i veya ilk kritik bulgunun varlığını seçili aç.

### L6 — Merkle şeridi gerçek yol değil

- **Nerede:** Verify; `leaf h1 h2 root`.
- **Ne:** Düğümler etiket; özet veya kanıt yolu yok. Not, sonucun tek olduğunu söylüyor.
- **Neden önemli:** Vitrin süs gibi duruyor. H1 çözülmeden yol animasyonu eklenmemeli.
- **Öneri:** Gerçek yol yoksa şeridi kaldır veya “illustrative, not the proof path” yaz.

### L7 — 390 px genel bakış tarihleri sıkışık ama okunuyor

- **Nerede:** `overview-390-light.png` üst şerit.
- **Ne:** Mühür ve tanık satırı üç satıra kırılıyor; içerik kaybolmuyor.
- **Neden önemli:** Yoğunluk. M1 düzelince kısalır.
- **Öneri:** M1 ile birlikte üst şeridi dar ekranda sadeleştir.

## İlke özeti

| İlke | Durum |
|---|---|
| 1 Kanıt önce | Mühür ayrımı doğru yönde. H1–H3 vitrin ve karar yolunu yanıltıyor. |
| 2 Dürüst veri | Tarama sayıları rapora uyuyor. H3 paket dışı eylem kaydı. |
| 3 Sakin, yoğun | Kimlik özgün; 390 px tablolar hiyerarşiyi bozuyor. |
| 4 Token, açık/koyu | Token’lar ve iki tema yerinde; kontrast AA. |
| 5 WCAG 2.2 AA | Odak ve kontrast iyi. M6, M7, M4 açık. |
| 6 EN/DE | Geçiş var; M5. |
| 7 CSP, untrusted text | Prototip için yeterli. |
| 8 İmza yok | Onay komutu var; M10. |

## Düzeltmeler (yüksek)

İlk bağımsız inceleme yüksek 2 bulmuştu: adımların tek bitten `Passed` basması ve tanık zamanı yokken zamanın tanığa bağlanması. Bu dosyadaki ikinci inceleme o iki yolu H1/H2 olarak yineledi ve H3'ü ekledi. Yüksek bulgular kapatıldı; orta ve düşük açık bırakıldı.

- **H1:** Adım listesi artık tek bütünlük satırı, tanık zamanı ve karar geçerliliğidir. Hibrit imza, dahil etme, checkpoint ve güven zinciri ayrı `Passed` almaz.
- **H2:** Karar adımı `decisionResults[].valid` değerlerinden gelir. Tanık zamanı yalnız WASM `time` doluysa geçer; boşsa kendi beyanı yazılır. Doğrulanmamış şerit tanık zamanı diye etiketlenmez.
- **H3:** 06 eylem kartı, kaydın kabul paketinde olmadığını ve bu tarayıcıda doğrulanmadığını yazar. Risk kabulü pakette olduğunu söyler.

Yeniden bakılan kareler: `verify-1440-light.png`, `verify-1440-dark.png`, `decisions-1440-light.png`, `decisions-390-light.png`, `overview-1440-light.png`.
