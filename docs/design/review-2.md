# F5-0b tasarım incelemesi

Tarih: 19.12.2026. İnceleyen bu kodu yazmadı. Kapsam: F5-0b prototipi (`docs/plan/F5-brief.md`, `docs/design/brief.md`, `docs/design/tokens.md`, `docs/design/review.md`, ADR 0012, `web/prototype/src`, `docs/design/screens/*.png`, `demo/f4-uctan-uca-2026-12-18/out/report.md`). İlk tur karşılaştırması: `194957f` kaynağı ve o turun `review.md` metni. Önizleme `http://127.0.0.1:5174/` üzerinde doğrulama, bozuk imza, Merkle girdi değişimi, klavye odağı ve `prefers-reduced-motion` ayrıca denendi.

Sayılar: **yüksek 0 / orta 12 / düşük 8**.

Yüksek: denetim arayüzü olarak prototipe güvenmeyi engeller veya ilke 1 / WCAG 2.2 AA / yazılı F5-0b şartını kırar.

Tasarım ilk turun üstündedir. Brifin hedefinin altındadır: vitrin ve mühür artık denetçi işini taşır; zaman çizelgesi, i18n, karar bağları ve birkaç WCAG ayrıntısı hâlâ eksiktir.

## Kabul edilebilir (prototip)

- Ekran 03 ve 08 yer tutucu; F5-1 kapsamı. 04 bu turda prototiptedir.
- Güvenlik skoru yok. Genel bakış sayıları `report.md` ile uyumlu: critical 1, high 0, medium 1, low 4; 4 çözülmüş / 0 çözülemeyen; yol haritası Act now 2, 2035’e 2, Mosca at risk 2. UNRESOLVED gizlenmiyor.
- Mühür varsayılan olarak kesik çerçeve + “Read from package — not verified in this browser”. “Verified in this browser” yalnız WASM `ok` sonrası. Tanık zamanı kaynak adıyla yazılıyor: `witness.example/w1 · 2026-12-18T22:42:52Z`. Doğrulanmadan zaman damgası yok; “Evidence time: not yet verified in this browser”.
- Yedi kontrol ayrı satır: ad, sonuç, anahtar kimliği, kod. Bozuk imza örneğinde Ed25519 Failed, ML-DSA-65 Passed, Merkle Passed; kırılan adım vurgulu ve insan dilinde. İlk turun H1/H2 yolu kapanmış.
- Merkle yolu paketten: cbom yaprak indeksi 6, ağaç boyutu 9, kardeş özetler, hesaplanan kök = checkpoint kökü `a8087f0e…`. Girdi değişince yol değişiyor. “Illustrative” yok. `prefers-reduced-motion` iken yol hemen 4/4 ve statik.
- Bırakma alanı kesik çerçeveli dropzone; düğme görünümünde değil. Sürükle-bırak ve klavye ile dosya seçimi var. Odak, alanın `:focus-within` halkasında.
- Kanıt mührü her ekranda aynı dil: hibrit imza durumu, tanık zamanı, doğrulama kaynağı. Geçti / kaldı / kontrol edilmedi ayrı işaret + metin. Büyük tabular sayılar genel bakışta.
- Token kontrastları gövde, muted, mühür ve önem için WCAG 2.2 AA 4.5:1 üstünde. Açık ve koyu tema, görünür odak, atlama bağlantısı. CSP sıkı; `innerHTML` yok. Tarayıcıda imza düğmesi yok.
- İlk turun H3 notu duruyor: eylem kartı kabul paketinde olmadığını ve bu tarayıcıda doğrulanmadığını yazıyor. CBOM / sonuç özetleri etiketli. Sıralama seçicisinin görünür etiketi var. 390 px tablolar artık kelime ortasından kesilmiyor; sütunlar sarıyor.

## İlk tura göre kimlik

İlk tur (`194957f`) mühür olarak kısa bir durum cümlesi, doğrulamada üç bütünlük satırı ve `leaf h1 h2 root` süs yolu kullanıyordu. Bırakma alanı düğme gibi duruyordu. 04 yer tutucuydu. Genel bakış tarama künyesi ve önem sayılarına dayanıyordu.

F5-0b aynı defter dilini koruyor: serif başlık, mono özet, küçük yarıçap, çizgiyle ayrım. Üstüne ürün imzası gelmiş: mühür, yedi adımlı vitrin, gerçek Merkle yolu, 2026–2035 bandı, son tarih panosu. Kimlik artık şablon admin paneli değil. Hiyerarşi güçlenmiş; boşluk sayıyla doldurulmuş.

## Yüksek

Yok.

## Orta

### M1 — Zaman çizelgesi BaFin paketindeki 2029 ve 2035 tarihlerini göstermiyor

- **Nerede:** `web/prototype/src/data.ts` `milestones`; `Timeline`; `timeline-*-*.png`; `policy/bafin-am-11-2026/rules.rego`; `docs/sources/BaFin-AM-11-2026.txt` (2029 risk değerlendirmesi ve göç planı, 2035 kalan sistemler).
- **Ne:** Bant 2026–2035. Listede 2027-06-30, 2027-12-31, 2028-12-31, 2030-12-31, BSI 2031 ve BSI 2035 var. BaFin 2029 sonu (risk değerlendirmesi, göç planı), 2028 üçüncü taraf planı ve BaFin 2035 tam göç yok. 2035 satırı yalnız BSI klasik imza.
- **Neden önemli:** F5-0b şart 3 ve brif ekran 4: BaFin ve BSI tarihleri. CISO 2029’u ve BaFin 2035 ufkunu bantta göremez. 2035 tek kaynak gibi okunur.
- **Öneri:** Politika paketindeki kilometre taşlarını, kaynak bölümüyle, banda ve efsaneye koy. Aynı yıldaki birden fazla tarihi ayır.

### M2 — Mosca metin; bantta tehdit yılı ve x+y / z karşılaştırması yok

- **Nerede:** `Timeline` varlık şeritleri; `timeline-1440-light.png`; brif ekran 4 (“Mosca hesabı … görsel olarak”).
- **Ne:** Her varlıkta `5 + 3 > 4` veya “Mosca does not apply” yazıyor. Konum son tarih yılı (veya “Act now” için 2026). Tehdit yılı 2030 bantta işaretli değil. ECDSA-P-256 noktası 2035’te; Mosca riski yalnız alt satırda. Formül iki kez yazılıyor: `5 + 3 > 4 · at risk: 5 + 3 > 4 (…)`.
- **Neden önemli:** F5-0b şart 3: varlık başına Mosca ve son tarihe göre konum. Konum var; Mosca görsel değil. 2035 noktası, risk varken “daha vakit var” izlenimi bırakabilir.
- **Öneri:** 2030’u bantta işaretle. Her şeritte x+y ile z’yi kısa bir çubuk veya iki işaretle göster. Formülü bir kez yaz.

### M3 — Bant işaretleri adsız; 2027’deki iki tarih tek çentikte

- **Nerede:** `yearPos` yalnız yılı kullanıyor; `timeline-1440-*.png`, `timeline-390-*.png`.
- **Ne:** Çentikler yıl hizasında, etiketsiz. 2027-06-30 ile 2027-12-31 aynı x’te. 390 px’te yıl yazıları sıkışık. `role="img"` bant içeriğini yardımcı teknolojiden düşürüyor; efsane telafi ediyor.
- **Neden önemli:** Bilgi hiyerarşisi. CISO çentiği tarihe bağlamak için efsaneye inmek zorunda. İki 2027 olayı tek işaret.
- **Öneri:** Çentiğe kısa tarih koy veya aynı yıldakileri kaydır. 390 px’te yılı iki satıra böl veya yalnız işaretli yılları yaz. Bandı `img` yapmak yerine efsaneyle aynı listeyi kullan.

### M4 — Bulgu ayrıntısında konum, varlık ve son tarih yok

- **Nerede:** `Findings` ayrıntı paneli; `findings-1440-light.png`, `findings-390-light.png`.
- **Ne:** Tablo konumu gösteriyor. Ayrıntıda `src/hash.js:2`, varlık adı ve deadline yok. İlk inceleme M3 açık.
- **Neden önemli:** Mühendis işi bulguyu koda bağlamak. Ayrıntı paneli bu bağı taşımıyor.
- **Öneri:** Ayrıntıya konum, varlık, son tarih (veya “kaynak tarih vermiyor”) ekle.

### M5 — Dil geçişi yarım

- **Nerede:** Envanter başlıkları `Asset`, `bom-ref`, `Primitive`, `Source`; bulgu süzgeci `critical` / `medium` / `low`; proje adı `F4 uçtan uca`; bulgu iletileri İngilizce; kabul metni `until 2027-01-17`. Canlı denemede Almanca seçilince bu dizeler kaldı.
- **Ne:** Kabuk ve birçok etiket çevriliyor. Tablo başlıkları, süzgeç değerleri ve kaynak iletiler karışık.
- **Neden önemli:** İlke 6. Almanca denetçi yarım arayüz görür. İlk inceleme M5 büyük ölçüde açık.
- **Öneri:** Kabuk, tablo başlığı ve süzgeç değerlerini `t()` ile bağla. Kaynak ileti İngilizce kalacaksa bunu işaretle.

### M6 — Kabul durumu WASM karar sonucuna bağlanmıyor

- **Nerede:** Findings “Accepted (bela, cem; until 2027-01-17)”; Decisions “2/2 given”; `App.tsx` bu ekranlarda `verified` okumuyor.
- **Ne:** Üst şerit doğrulanmamışken kabul kesin olgu gibi. WASM sonrası 07 `risk-acceptance Passed` der; 05 ve 06 hâlâ yalnız paket metnini yazar. İlk inceleme M11 açık.
- **Neden önemli:** İlke 1 ve ADR 0012 §3. Karar geçerliliği doğrulayıcı alanıdır. Şerit ayrımı gerekli, yeterli değil.
- **Öneri:** Kabul satırına paket / tarayıcı durumunu yaz. WASM sonrası `decisionResults` ile “browser: valid / invalid” ekle.

### M7 — ADR 0012 talep ve iptal komutları yok

- **Nerede:** Decisions; ADR 0012 §2.
- **Ne:** Yalnız `pqtrail approve …` var. `pqtrail request` ve `pqtrail revoke` yok. İlk inceleme M10 açık.
- **Neden önemli:** İlke 8. Prototip onay komutunu gösteriyor; talep ve iptal yolu eksik.
- **Öneri:** Aynı kopyalanabilir şeritte request ve revoke komutlarını, yer tutucu yollarla, göster.

### M8 — Hata cümleleri eksik; Ed25519 kırığı “hibrit imza” diye anlatılıyor

- **Nerede:** `verify.ts` `humanError`; bozuk imza denemesi.
- **Ne:** Bilinen birkaç kod çevriliyor. Diğerleri `Verification failed: <code>`. Ed25519 Failed iken cümle “A hybrid signature does not match the trusted log key.” Mühür “Ed25519 or ML-DSA-65 failed” diyor; ML-DSA-65 satırı Passed.
- **Neden önemli:** Brif ekran 7: hata kodları insan diline çevrilir. Hibrit cümle, geçmiş ML-DSA satırıyla çelişir. İlk inceleme M8 kısmen açık.
- **Öneri:** Ed25519 ve ML-DSA-65 için ayrı cümle yaz. Kalan doğrulama kodlarına EN/DE metin ekle; ham kod teknik ayrıntıda kalsın.

### M9 — Karar geçerliliği anahtar kimliği `approval.Evaluate`

- **Nerede:** 07 adım listesi; `cmd/pqtrail-wasm/decisions.go` `fillAnnotatedChecks`.
- **Ne:** Diğer satırlar anahtar veya tanık adı taşıyor. Karar satırı `Key: approval.Evaluate`.
- **Neden önemli:** F5-0b şart 1: her kontrol ad, sonuç, anahtar kimliği, kararlı kod. İşlev adı anahtar kimliği değil.
- **Öneri:** Güven dosyasındaki onaylayan anahtar kimliğini veya talep özetini yaz. Anahtar yoksa “—” ve nedenini göster.

### M10 — Dosya girdisi hâlâ 1×1 kırpılmış

- **Nerede:** `app.css` `.file-input`; Verify dropzone. Canlı ölçüm: girdi 1×1 px, `clip: rect(0,0,0,0)`.
- **Ne:** Girdi görünmüyor. Odak dropzone `:focus-within` halkasına düşüyor; klavye seçimi çalışıyor. İlk inceleme M7’nin görünür girdi önerisi uygulanmamış.
- **Neden önemli:** WCAG 2.4.6 / 2.4.7 zayıf kalıyor: odaklanan denetim kendisi görünmüyor. F5-0b dropzone şartı görsel olarak karşılanmış; girdi hâlâ gizli.
- **Öneri:** “Choose package file” denetimini görünür bırak; odak halkası o denetimde olsun.

### M11 — Bozuk imza örneği tanıksız doğrulanıyor; “Not checked” gerekçesiz

- **Nerede:** `verify.ts` `verifyPackage` (`keys === "sample"` iken `witnesses: []`); bozuk imza denemesi.
- **Ne:** Örnek F4 tanık anahtarını göndermiyor. Tanık zamanı ve karar geçerliliği “Not checked”, anahtar “—”. Arayüz bunun örnek anahtar setinden geldiğini söylemiyor.
- **Neden önemli:** Vitrin. Denetçi tanık denetiminin imza kırığı yüzünden atlandığını sanabilir. Checkpoint Passed, tanık Not checked.
- **Öneri:** Örnek için de tanık anahtarı ver, veya “bu örnek tanık anahtarı olmadan doğrulandı” yaz.

### M12 — Bırakılan dosya her zaman F4 anahtarlarıyla doğrulanıyor

- **Nerede:** `VerifyScreen` `run(await file.text())` varsayılan `keys: "f4"`.
- **Ne:** “Verify corrupted signature sample” örnek anahtar kullanıyor. Aynı dosya dropzone’dan bırakılırsa F4 anahtarları gider.
- **Neden önemli:** Vitrin tutarlılığı. Aynı paket iki yoldan farklı anahtar kimliği ve farklı kırık adım üretebilir.
- **Öneri:** Bırakılan paket için anahtar setini seçtir veya paketin beklediği kökü göster. Yanlış kökü sessizce kullanma.

## Düşük

### L1 — Envanter varsayılan seçimi MD5 değil

- **Nerede:** Inventory, ada göre sıralama; `inventory-1440-light.png`.
- **Ne:** İlk seçim ECDSA-P-256. Brif akışı MD5 → `src/hash.js:2`.
- **Neden önemli:** Ana akış bir tık daha uzun.
- **Öneri:** MD5’i veya ilk kritik bulgunun varlığını seçili aç.

### L2 — Seçili satır yalnız zemin farkıyla

- **Nerede:** `tr.selected`; inventory ve findings.
- **Ne:** Seçim arka plan rengi. Ayrıntı başlığı seçimi ayrıca gösteriyor.
- **Neden önemli:** WCAG 1.4.1 zayıf; ayrıntı paneli telafi ediyor.
- **Öneri:** `aria-selected` veya satırda “selected” metni.

### L3 — Kopyalandı geri bildirimi canlı bölge değil

- **Nerede:** `CopyCmd`.
- **Ne:** Düğme metni “Copied” oluyor; `aria-live` yok.
- **Neden önemli:** Ekran okuyucu değişimi kaçırabilir.
- **Öneri:** Kısa `role="status"` ekle.

### L4 — Tamamlanmış taleplerde yine `approve` komutu öne çıkıyor

- **Nerede:** Decisions.
- **Ne:** Risk 2/2, eylem 1/1 ve tüketilmiş; birincil eylem hâlâ “Copy command”.
- **Neden önemli:** Hiyerarşi. Kota dolu; komut örnek olarak durabilir.
- **Öneri:** Kota doluysa komutu ikincil yap.

### L5 — Eylem kartında issued / expires yok

- **Nerede:** Decisions, `action · rotate-tls`.
- **Ne:** Risk kartı issued ve expires gösteriyor; eylem kartı göstermiyor.
- **Neden önemli:** Tutarlılık. Kayıt paket dışı diye işaretli; bitiş yine dört göz işinin parçası.
- **Öneri:** Eylem kartına issued ve expires ekle.

### L6 — İki mühür de `role="status"`

- **Nerede:** Üst şerit ve Overview / Verify içindeki `EvidenceSeal`.
- **Ne:** Aynı durum iki canlı bölgede. Verify’de başlık + içerik çifti.
- **Neden önemli:** Ekran okuyucu aynı cümleyi iki kez duyabilir.
- **Öneri:** Canlı bölgeyi üst şeritte tut; sayfa içi mühür görsel tekrar olsun.

### L7 — Doğrulama kareleri yalnız başarı sonrası; Merkle adımı 0/4

- **Nerede:** `web/prototype/scripts/screenshots.mjs`; `verify-*-*.png`.
- **Ne:** Kareler “Verify F4 package” sonrası alınıyor. Varsayılan “Not checked” hali yok. Yol adımı karelerde 0/4; canlıda animasyon 4/4’e gidiyor.
- **Neden önemli:** İnceleme seti vitrinin boş ve kırık hallerini göstermiyor.
- **Öneri:** Doğrulama öncesi, başarı ve bozuk imza karelerini ayrı al. Animasyon bitsin veya reduced-motion ile çek.

### L8 — Genel bakış panosunda 2029 kovası yok

- **Nerede:** `deadlineBoard`; `report.md` yol haritası “By 2029 (0)”.
- **Ne:** Pano Act now, 2027, 2028, 2030, 2031, 2035. Rapordaki 2029 satırı yok; bu taramada sayı 0.
- **Neden önemli:** Dürüst veri. Sıfır kova da raporla aynı iskeleti göstermeli. M1 ile bağlı.
- **Öneri:** 2029 kovasını, sayı 0 olsa da, ekle.

## İlke özeti

| İlke | Durum |
|---|---|
| 1 Kanıt önce | Mühür yalnız WASM `ok` sonrası. Zaman kaynaklı. H1/H2 kapanmış. M6 kabul satırını tarayıcı sonucuna bağlamıyor. |
| 2 Dürüst veri | Tarama sayıları rapora uyuyor. Skor yok. M1/M2 zaman çizelgesi tarih ve Mosca’yı eksik taşıyor. |
| 3 Sakin, yoğun | Kimlik ilk turdan güçlü. 390 px sarıyor; bant 390’da sıkışık. |
| 4 Token, açık/koyu | Token’lar ve iki tema yerinde; kontrast AA. |
| 5 WCAG 2.2 AA | Odak ve kontrast iyi. M10, M5, L2 açık. Yüksek kırık yok. |
| 6 EN/DE | Geçiş var; M5. |
| 7 CSP, untrusted text | Prototip için yeterli. |
| 8 İmza yok | Onay komutu var; M7. |

## F5-0b şartları

| Şart | Durum |
|---|---|
| 1 Vitrin: yedi kontrol, gerçek Merkle, dropzone | Karşılandı. M8, M9, M11, M12 vitrini zayıflatıyor. |
| 2 Görsel kimlik: mühür, tabular sayı, ikon + metin | Karşılandı. İlk turun üstünde. |
| 3 Zaman çizelgesi 2026–2035, Mosca, son tarih | Kısmen. Bant ve konum var; M1–M3. |
| 4 Genel bakış: skor yok, tarihlere göre durum | Karşılandı. L8. |
| 5 İlke 1: mühür WASM sonrası, zaman kaynaklı | Karşılandı. M6 artık bağ. |

## Brif hedefine göre

Hedef: denetçinin ilk bakışta güvendiği, kanıtı görünür kılan arayüz. F5-0b vitrini bu hedefe yaklaştırdı. Prototip hâlâ hedefin altında: zaman çizelgesi politika takvimini tam göstermiyor, Mosca görsel değil, i18n yarım, karar ekranları tarayıcı sonucuna bağlı değil, F5-1 ekranları yok. Yüksek güven kırığı bu turda yok; orta bulgular kapanmadan F5-1’e geçmek brif hedefini erken ilan eder.
