# F5.2 görsel inceleme

Tarih: 20.12.2026. İnceleyen bu kodu yazmadı. Kapsam: F5.2 görsel cila; `/verify` ve `/timeline`. Kaynak: `docs/plan/F5-brief.md` (ilke 1), `docs/design/brief.md`, `docs/design/tokens.md`, `docs/design/f5-2-notes.md`, `web/app/src/App.tsx` (kabuk), `VerifyScreen.tsx`, `Timeline.tsx`, `Seal.tsx`, `app.css`, `tokens.css`, `i18n.ts` yeni anahtarlar, `docs/design/screens/` altında verify ve timeline kareleri (1440, 1024, 390; açık ve koyu). Kareler tam sayfa yakalamadır; 1440×900, 1024×900 ve 390×844 ilk bakış ayrıca kesilerek bakıldı. `f5-2-notes.md` ciladan önceki ürün durumunu anlatır; bu tur güncel kod ve güncel karelere bakar.

Sayılar: **yüksek 2 / orta 7 / düşük 3**.

Yüksek: denetçi güvenini bozar, ilke 1’i kırar, WCAG 2.2 AA’yı kırar veya yazılı F5.2 şartını karşılamaz (bırakma alanı + mühür + yedi denetim tek bakışta; yedi denetim sıkışık dikey liste değil; Merkle yolu reduced-motion’da statik; ham özet varsayılan görünümde bağırmaz; bant 2026–2035, BaFin/BSI ve Mosca `x + y > z` tek bakışta; tarih listesi banda bağlı; doğrulanmamış paket zaman çizelgesinde doğrulanmış görünmez).

## Kabul edilebilir

- Token kimliği duruyor: kâğıt zemin, serif başlık, mono özet, küçük yarıçap, çizgiyle ayrım. `tokens.css` yeni palet icat etmiyor. Açık ve koyu aynı yapı.
- F4 karelerinde “Verified in this browser” mühür ikonu + metin; tanık satırı `witness.example/w1 · 2026-12-18T22:42:52Z`. Doğrulanmadan kabuk mührü kesik çerçeve dilini kullanır.
- Yedi denetim 1440’ta yatay şerit: numara, işaret, `Passed` / `Not checked` / `Failed`, ad. 1024’te 4+3, 390’da 2 sütun. Sıkışık dikey kontrol listesi değil. Anahtar kimliği varsayılan satırda yok; “Key identifier is in technical detail.”
- Bırakma alanı kesik çerçeveli dropzone. Dosya girdisi görünür. 1440×900’de bırakma alanı, mühür ve yedi denetim aynı bakışta.
- Merkle varsayılan görünüm yaprak → kardeş → kök. Ham özet teknik ayrıntıda. `prefers-reduced-motion` iken adım hemen sona alınır, yol `static`, geçiş yok.
- Zaman çizelgesi 1440’ta bant 2026–2035, numaralı çentik, bağlı tarih listesi, tehdit yılı 2030, Mosca `5 + 3 = 8 > 4 · at risk` ve çubuklar. Kaynak satırı ikon + “Timeline source: …”. Doğrulanmış bant dolu çerçeve; kod doğrulanmamışta kesik çerçeve ve “Read from package — not verified in this browser” yazar.
- Durum yalnız renkte değil: mühür, denetim, Mosca karşılaştırması metin taşır. Odak halkası 2 px. Atlama bağlantısı var. Token kontrastları gövde, muted, mühür için 4.5:1 üstünde.
- 390 mühür metni kesilmiyor; hibrit satır ve tanık zamanı sarıyor.

## Yüksek

### H1 — 390 px bant 2026–2035’i ve BaFin/BSI işaretlerini tek bakışta vermiyor

- **Nerede:** `Timeline.tsx` bant; `app.css` `.band-track { min-width: 36rem }`, `.band-scroll`, 390 kuralları; `timeline-390-light.png`, `timeline-390-dark.png`.
- **Ne:** 390×844 ilk bakışta bant görünür, fakat iz 36 rem genişliğinde kalır ve yatay kayar. Karede sağ kenar kesilir: `Threat year 203C`, çentik `08` yarım, 2031–2035 ve çentik 09–10 görünmez. 05 ile 06 üst üste biner; tehdit yılı yazısı çentikle çarpışır. Kaydırma ipucu yok. Tarih listesi bandın altında, numarayla bağlıdır; bant kendisi 390’da okunmaz.
- **Neden önemli:** Yazılı F5.2 şartı: bant 2026–2035, BaFin/BSI tek bakışta. Mobil 390 inceleme ölçütü. CISO dar ekranda 2035 ufkunu ve geç tarihleri banttan göremez; kesik “203C” yanlış yıl gibi durur.
- **Öneri:** 390’da izi kaba sığdır veya yılları iki satıra böl. Çakışan çentikleri ayır. Tehdit yılı etiketini kesme. Kaydırma kalacaksa görünür ipucu ve 2035’in listede durduğunu bantta da göster. Çentik hedeflerini 24×24 CSS px yap.

### H2 — “Verified in this browser” yedi denetimin geçmesine bağlı değil

- **Nerede:** `Seal.tsx` `sealState`; `VerifyScreen.tsx` mühür; `verify.ts` örnek anahtarlarda boş tanık listesi; `internal/verify/checks.go` `fillWitnessCheck`; `internal/verify/checks_test.go` `TestVerifyJSONWitnessTimeUncheckedWithoutWitness`.
- **Ne:** Mühür `ok === true` ve yedi sabit adı sırayla görünce `verified` döner. Her satırın `passed` olmasına bakmaz. WASM, tanık anahtarı yokken `ok: true` ve `witness-time: unchecked` bırakabilir. Örnek güven kökü tanık göndermez. Bu durumda şerit 05 `Not checked` derken mühür “Verified in this browser” yakabilir. Tanık yokken `verified.time` boş kalır; zaman satırı tarihsiz “Self-declared time” yazar.
- **Neden önemli:** İlke 1 ve F5.2 notu: “Verified in this browser” yalnız WASM `ok` ve yedi denetim sonrası. Denetçi mühre bakıp tanık zamanının da doğrulandığını sanır. F4 kareleri yedi `Passed` gösterir; kod yolu yine de açık.
- **Öneri:** Mühür yalnız yedi denetimin her biri `passed` ise doğrulansın. `unchecked` veya `failed` varken doğrulanmış mühür yakılmasın. Tanık yoksa zaman kaynağı “kendi beyanı” olsun ve varsa beyan tarihi yazılsın; tanık zamanı denmesin.

## Orta

### M1 — 1440 ve 1024 bantta 2029–2031 çentikleri ve tehdit yılı çakışıyor

- **Nerede:** `timeline-1440-*.png`, `timeline-1024-*.png`; `tickOffset`; `.band-threat`.
- **Ne:** Bant ve numaralı liste duruyor. 05 ile 06 birbirine giriyor; `Threat year 2030` 06’nın üstüne biniyor. 09, 2035 çizgisinin solunda; 10 sağda. Yıllar okunuyor, çentik numaraları seçiliyor, çakışma ilk bakışı bozuyor.
- **Neden önemli:** CISO bandı listeye inmeden okumak ister. Çakışan işaret, hangi tarihin 2030’a değdiğini belirsizleştirir.
- **Öneri:** Aynı yıla düşen çentikleri daha geniş kaydır. Tehdit yılı etiketini çentik katmanının dışına al. 2035’teki iki işareti ayır.

### M2 — `/verify` mührü iki kez

- **Nerede:** `App.tsx` kabuk `EvidenceSeal compact`; `VerifyScreen.tsx` ikinci `EvidenceSeal`; `verify-*-*.png`.
- **Ne:** Üst şeritte ve “Evidence verification” başlığının altında aynı mühür, aynı tanık satırı.
- **Neden önemli:** Bilgi hiyerarşisi. 390’da iki mühür bırakma alanını ve yedi denetimi aşağı iter. İlke 1 bozulmaz; aynı cümle iki kez yer kaplar.
- **Öneri:** 07’de tek mühür bırak. Kabuk mührü kalsın, sayfa içi tekrar kalksın; veya tersi.

### M3 — 1024 ve 390’da bırakma alanı, mühür ve yedi denetim aynı bakışta değil

- **Nerede:** `verify-1024-*.png`, `verify-390-*.png`; 1024×900 ve 390×844 kesitleri.
- **Ne:** 1440×900 üçünü birlikte gösterir. 1024’te ilk bakış mühür, dropzone ve düğmelerde biter; şerit altta kalır. 390’da ilk bakış iki mühür ve dropzone başıdır; yedi denetim kaydırınca gelir.
- **Neden önemli:** Yazılı şart tek bakış. 1440 karşılar; dar ve orta genişlikte vitrin ilk ekranda tamamlanmaz.
- **Öneri:** 07’de tekrar mührü kaldır. 1024’te dropzone yüksekliğini kıs. 390’da kabuk navını sıkılaştır ki şerit ilk kaydırmada görünsün.

### M4 — 390 kabuk dört satır nav; zaman damgası ortadan kırılıyor

- **Nerede:** `App.tsx` kabuk; `app.css` 1024/390; `verify-390-*.png`, `timeline-390-*.png`.
- **Ne:** Nav dört satıra yayılır. Tema ve dil mührün altına düşer. Tanık satırı `2026-12-` / `18T22:42:52Z` diye kırılır. Metin kaybolmaz; ilk bakış kabukta tükenir.
- **Neden önemli:** Mobil 390. Denetçi asıl işe geçmeden önce kabuğu tarar.
- **Öneri:** 390’da navı tek kaydırılır şerit veya daha sıkı ızgara yap. ISO zamanı `nowrap` veya tek parça kır. Tema/dil mühürle aynı hizada kalsın.

### M5 — Bant çentik hedefleri küçük; 390’da üst üste

- **Nerede:** `app.css` `.band-tick` (`padding: 0`, `font-size: 0.68rem` / 390’da `0.62rem`); `timeline-390-*.png`, `timeline-1440-*.png`.
- **Ne:** Çentik düğmesi sap + iki haneli numara. 1440’ta aralık geniş; 390’da 05/06 çakışır. WCAG 2.2 AA 2.5.8 hedef 24×24; sıkışık ve küçük hedefler aralık istisnasına da girmez.
- **Neden önemli:** Tam klavye ve dokunma. Küçük çentik, listedeki satıra bağlı olsa da bant kendisi zor kullanılır.
- **Öneri:** Görünür işareti koru; tıklama alanını en az 24×24 yap. 390’da çakışmayı gider.

### M6 — Tanıksız doğrulamada zaman kaynağı tarihsiz

- **Nerede:** `Seal.tsx` `witnessLine`; `i18n.ts` `selfDeclared`.
- **Ne:** Tanık yoksa satır yalnız “Self-declared time” / “Selbst angegebene Zeit”. Beyan tarihi yazılmaz. F4 karelerinde tanık vardır; örnek kökte bu satır çıkar.
- **Neden önemli:** İlke 1: zaman her zaman kaynağıyla. Kaynak adı var, zaman değeri yok.
- **Öneri:** Kendi beyanıysa rapordaki veya paketteki beyan zamanını yaz. Zaman yoksa “zaman yok — kendi beyanı da yok” de.

### M7 — Doğrulanmamış zaman çizelgesi karelerde yok; ayrım yalnız kodda

- **Nerede:** `Timeline.tsx` `timeline-source-*` ve `.timeline-unverified .band`; mevcut `timeline-*-*.png` hepsi doğrulanmış F4 hali.
- **Ne:** Kod kesik çerçeve, boş daire ve “not verified in this browser” yazar. Bu turun kareleri yalnız doğrulanmış durumu gösterir. Doğrulanmamış paketin sakin pano gibi durup durmadığı görsel olarak bu sette kanıtlanamaz.
- **Neden önemli:** Yazılı şart: doğrulanmamış paket zaman çizelgesinde doğrulanmış görünmemeli. Kod ayrımı var; görsel kabul karesi yok.
- **Öneri:** Doğrulama öncesi timeline karesini 1440 ve 390, açık ve koyu ekle. Kesik bant ve kaynak satırı mühürle aynı dilde kalsın.

## Düşük

### L1 — Dosya seçici işletim sistemi dilinde

- **Nerede:** `verify-*-*.png` görünür `input.file-input`; arayüz English iken “Dosya Seç | Dosya seçilmedi”.
- **Ne:** Uygulama EN/DE; yerel dosya düğmesi tarayıcı/OS dilinde.
- **Neden önemli:** İlke 6. e2e görünür girdi ister; yerel denetim çevrilemez. Yanındaki “Choose package file” telafi eder.
- **Öneri:** Görünür girdiyi koru. Uygulama etiketini girdinin erişilebilir adı yap.

### L2 — `prefers-reduced-motion` yalnız ilk çizimde okunuyor

- **Nerede:** `VerifyScreen.tsx` `MerklePath` `matchMedia(...).matches`.
- **Ne:** Reduced-motion açıkken yol statik. Tercih oturum sırasında değişirse dinleyici yok.
- **Neden önemli:** WCAG 2.2 AA hareket. İlk yüklemede şart karşılanır.
- **Öneri:** `matchMedia` değişimini dinle; `--motion` zaten CSS’te 0 olur.

### L3 — Şerit seçimi ve Merkle adımı görsel olarak zayıf bağlanıyor

- **Nerede:** `.step-rail li.step-open`; Merkle “Previous sibling” / “Next sibling”.
- **Ne:** Açık adım zemin farkıyla seçilir; ayrıntı paneli adı tekrarlar. Merkle yolu duruyor; önceki/sonraki düğmeleri yolu adım adım gezdirir. Reduced-motion’da yol tam ve statik.
- **Neden önemli:** Hiyerarşi. Yol okunur; adım denetimi ikincil kalabilir.
- **Öneri:** Açık adıma `aria-current` ekle. Reduced-motion’da önceki/sonraki kalsın; yol yine tam görünsün.

## Kapanış

Tarih: 20.12.2026. Uygulayıcı yüksek bulguları kapattığını bildirdi. Bu bölüm güncel kodu, `verify.test.ts` ve güncel kareleri yeniden okur. İlk inceleme metni durur.

### H2 — kapandı

`Seal.tsx` `sealState` yedi adı sırayla ister. Herhangi biri `failed` ise `failed` döner. Herhangi bir satır `passed` değilse (`unchecked` dahil) `unverified` döner. `verified` yalnız yedi satırın hepsi `passed` ise gelir. `verify.test.ts` içindeki “does not light the verified seal when a named check is unchecked” testi `ok: true` ve `witness-time: unchecked` ile mührün `verified` olmadığını ve `unverified` olduğunu bekler. Test geçti (1 passed).

### H1 — açık

`app.css` 390 kuralı izi `min-width: 0` yapar, ara yılları gizler, çentiği en az 24×24 tutar. Adı `timeline-390-light.png` ve `timeline-390-dark.png` olan kareler 952×2121. Karede 390 kuralları uygulanmış: nav tek satır, ara yıllar gizli. Bant yaklaşık 952 px genişliğe yayılmış; 01–10, tehdit yılı 2030 ve 2035 görünür. Aynı PNG’nin sol 390 px kesiti gerçek 390 bakıştır: nav `03 Dependency gr` diye kesilir, tanık zamanı `2026-12-18T22:42` diye kesilir, bant 2029 ve kesik yıl yazısında biter, 06–10 ile 2031–2035 görünmez. `verify-390-*.png` ve `timeline-unverified-390-*.png` de 952 px. `.nav { flex-wrap: nowrap }` ve ızgara `1fr` min-content belgesi 390 görünümde yaklaşık 952 px’e açar; tam sayfa yakalama bunu kaydeder. 390’da bant 2026–2035’i kesmeden sığdırmaz. 390 kuralı ayrıca 2026’yı ara yıl diye gizler.

### Doğrulanmamış kareler

`timeline-unverified-1440-light.png` ve `timeline-unverified-1440-dark.png` (1440×1582): kesik mühür, “Read from package — not verified in this browser”, kesik bant. Doğrulanmış pano gibi durmaz. 390 doğrulanmamış kareler aynı ayrımı 952 px genişlikte gösterir; sol 390 kesitte mühür metni de kesilir.

### axe ve çentik adı

`Timeline.tsx` çentik `aria-label` görünür numarayla başlar: `01` + tarih + kaynak. Görünür metin `01`. `label-content-name-mismatch` için kod düzeltmesi duruyor. Bu kapanışta axe yeniden koşulmadı.

Kalan yüksek: **1** (H1). H2 kapandı. Yeni yüksek yok.

## Kapanış 2

Tarih: 20.12.2026. H1 yeniden işlendi. Bu not yalnız kalan yüksek bulguyu yeniden okur. Önceki metin durur.

### Ölçülen kareler

`timeline-390-light.png` ve `timeline-390-dark.png` 390×2507. `timeline-unverified-390-light.png` ve `timeline-unverified-390-dark.png` 390×2513. `verify-390-light.png` ve `verify-390-dark.png` 390×2193. Önceki 952 px genişlik yok. Sayfa yatay taşması kapanmış: kabuk, mühür ve bant 390 içinde. Nav tek satır kayar; `03 Dependency` sağda kesilir, bu H1 değildir.

### H1 — açık

Bant 390 karede duruyor. Çentik 01–10 ve `Threat year 2030` görünür. 2035 sağda, kenardan kesilmeden duruyor. 2026 solda duruyor. 2026–2031 yıl yazıları ise aralıksız birbirine girer: açık karede `202620272028202920802031`, koyu karede aynı sıkışma. 2030 ayrı yıl olarak seçilmez. 2032–2034 ara yıl diye gizlidir; uçlar 2026 ve 2035’tir. Yazılı şart bant 2026–2035’i tek bakışta ister. Kenar kesilmesi kalkmış olsa da 390’da yıllar okunmaz. Doğrulanmamış 390 kareler aynı yıl sıkışmasını ve kesik “not verified” ayrımını gösterir.

`Seal.tsx` `sealState` hâlâ yedi `passed` ister. H2 kapalı kalır.

Bu turda `make e2e` koşuldu; çıktı `e2e ok`. Betik axe’i 1440 ve 390’da çalıştırır.

Kalan yüksek: **1** (H1). Yeni yüksek yok.

## Kapanış 3

Tarih: 20.12.2026. 390 yıl yazıları yeniden işlendi. Bu not `timeline-390-light.png`, `timeline-390-dark.png` ve doğrulanmamış 390 karelerin bant kesitine bakar. Önceki metin durur.

### H1 — açık

Kareler 390 px. Bant içinde yalnız üç yıl yazısı duruyor: solda `2026`, ortada tehdit yılı, sağda `2035`. 2027–2029 ve 2031–2034 gizli. `2026` ve `2035` tam, kenardan kesilmemiş. Çentik 01–10 ve `Threat year 2030` görünür.

Ortadaki yıl yazısı `2030` olarak okunmuyor. Kesik tehdit çizgisi `3` rakamının içinden geçiyor; açık, koyu ve doğrulanmamış 390 karelerde yazı `2080` gibi duruyor. İlk H1’deki kesik `203C` ile aynı sınıf: yıl yanlış okunur. Üstteki `Threat year 2030` cümlesi yılı söyler; bant üzerindeki yıl yazısı söylemez. Yazılı şart bant 2026–2035’i tek bakışta ister. 2035 ufku görünür; 2030 yazısı tek bakışta 2030 değildir.

1440 karede yıl dizisi 2026–2035 duruyor; 390 kuralı geniş ekranı değiştirmiyor. Doğrulanmamış 390 kareler kesik bant ve “not verified” ayrımını korur. H2 kapalı kalır.

Kalan yüksek: **1** (H1). Yeni yüksek yok.

## Kapanış 4

Tarih: 20.12.2026. 390 bant yeniden işlendi. Bu not `timeline-390-light.png`, `timeline-390-dark.png` ve `timeline-unverified-390-light.png` bant kesitine bakar. Önceki metin durur.

### H1 — kapandı

Kareler 390 px. Açık, koyu ve doğrulanmamış bantta taban çizgisinde yalnız uç yıllar duruyor: solda `2026`, sağda `2035`. İkisi de tam; kenardan kesilmemiş. 2030 yıl rakamı tabanda yok. Kesik tehdit çizgisi rakamın içinden geçmiyor. Çizginin yanında `Threat year 2030` tam okunuyor. Çentik 01–10 görünür. 05 ile 06 hâlâ birbirine girer; 06 `Threat year 2030` yazısının üstünde durur. Yazı yine de tamdır. Bu çakışma M1/M5 orta bulgusu olarak kalır.

Yazılı şart bant 2026–2035 ve BaFin/BSI işaretlerini tek bakışta ister. 390’da ufuk uç yıllarla, tehdit yılı etiketle, tarihler numaralı çentik ve alttaki listeyle duruyor. Kapanış 3’teki `2080` okuması yok. 1440 karede yıl dizisi 2026–2035 duruyor. Doğrulanmamış 390 kare kesik bant ve “Read from package — not verified in this browser” ayrımını korur. `Seal.tsx` `sealState` hâlâ yedi `passed` ister. H2 kapalı kalır.

Kalan yüksek: **0**. H1 kapandı. Yeni yüksek yok.

## Kapanış 5

Tarih: 20.12.2026. Aynı tarihli çentikler yeniden işlendi. İnceleyen bu kodu yazmadı. Bu not güncel `timeline-1440-*.png`, `timeline-1024-*.png`, `timeline-390-*.png` ve `timeline-unverified-*-*.png` karelerine bakar. 390 tam sayfa bant için kesilmesi zor olduğundan bant `/tmp` altında kesilerek de okundu. Önceki metin durur.

### Ölçülen kareler

`timeline-1440-light.png` ve `timeline-1440-dark.png` 1440×1643. `timeline-1024-light.png` ve `timeline-1024-dark.png` 1024×1849. `timeline-390-light.png` ve `timeline-390-dark.png` 390×2558. `timeline-unverified-1440-light.png` ve `timeline-unverified-1440-dark.png` 1440×1643. `timeline-unverified-390-light.png` ve `timeline-unverified-390-dark.png` 390×2564. 390 dosyalar 390 px genişliğinde.

### M1 — kapandı

1440 açık, koyu ve doğrulanmamış bantta 05 üst sırada, 06 alt sırada duruyor. İki numara ayrı okunuyor; 05 ile 06 üst üste binmiyor. `Threat year 2030` bandın üst şeridinde, çentiklerin üstünde duruyor; yazı bir çentiğin üstüne oturmuyor. 03 ile 04 ve 09 ile 10 da ayrı sıralarda. Yıl dizisi 2026–2035 duruyor.

1024 açık ve koyu bantta aynı ayrım duruyor: 05 üstte, 06 altta, ikisi ayrı okunuyor. `Threat year 2030` üst şeritte; çentik numarasına binmiyor.

Aynı tarihli çiftler kodda da ayrı: `tickRow` aynı tarihi iki sıraya koyar, `tickOffset` 05/06 için küçük yatay kaydırma bırakır. `milestones.test.ts` 8 test geçti.

### M5 — 05/06 kısmı kapandı

390 açık, koyu ve doğrulanmamış bantta çentik 01–10 duruyor. Solda `2026`, sağda `2035` tam. Çentikler birbirine girmiyor. 05 üst sırada, 06 alt sırada; ikisi ayrı okunuyor. `Threat year 2030` üstte, kesik çizginin yanında; 05 veya 06’nın üstüne oturmuyor. Kapanış 4’teki 05/06 çakışması bu karelerde yok.

M5’in 05/06 üst üste binme kısmı kapandı. Çentik düğmesi CSS’te en az 24×24 duruyor; bu kapanış hedef kutusunu piksel piksel ölçmedi.

### Kod anlamı, token, H1

`e0013d3` sonrası kilometre taşı tarihleri ve kaynak satırları değişmedi. Mosca varsayılanı `x = 5`, `y = 3`, `z = 4`, tehdit yılı 2030. Karelerde `5 + 3 = 8 > 4 · at risk` duruyor. `Seal.tsx` `sealState` hâlâ yedi `passed` ister. `tokens.css` paleti `e0013d3` ile aynı; yeni renk yok. Doğrulanmamış kareler kesik bant ve “Read from package — not verified in this browser” ayrımını korur.

390 kareler 390 px. 2026 ve 2035 duruyor. Kapanış 3’teki `2080` okuması yok. H1 yeniden açılmaz. H2 kapalı kalır.

M2, M3, M4, M6, M7 önceki kayıttaki gibi durur. Bu turun kareleri o maddeleri değiştirmez.

Kalan yüksek: **0**. Yeni yüksek yok. M1 kapandı. M5’in 05/06 kısmı kapandı.

## Kapanış 6

Tarih: 20.12.2026. İnceleyen bu kodu yazmadı. Kapsam: `8e237c2` sonrası kalan orta bulgular ve 390 vitrinin ilk bakışta okunması. Kaynak: güncel kod (`App.tsx`, `VerifyScreen.tsx`, `Seal.tsx`, `Timeline.tsx`, `app.css`, `tokens.css`, `i18n.ts`) ve güncel `docs/design/screens/` kareleri. Tam sayfa PNG’lerin üstünden 390×844, 1024×900 ve 1440×900 kesildi. Kesit, PNG satır 0’dan alındı; `sips --cropOffset 0 0` kullanılmadı. Önceki metin durur.

Kapalı kalanlar yeniden açılmadı: H1, H2, M1, M5’in 05/06 çakışması. Yeni karelerde 05 ile 06 ayrı sıralarda; 2026, 2035 ve `Threat year 2030` duruyor. `sealState` hâlâ yedi `passed` ister.

### Ölçülen kareler

`verify-390-light.png` ve `verify-390-dark.png` 390×1699. `verify-1024-*.png` 1024×1549. `verify-1440-*.png` 1440×1246. `timeline-390-*.png` 390×2198. `timeline-1024-*.png` 1024×1862. `timeline-1440-*.png` 1440×1657. `timeline-unverified-390-*.png` 390×2222. `timeline-unverified-1440-*.png` 1440×1657. 390 dosyalar 390 px genişliğinde. `timeline-unverified-1024` karesi yok; M7 1440 ve 390 ister.

`8e237c2` kareleriyle karşılaştırma: `verify-390-light.png` 390×2193 idi, şimdi 390×1699. `verify-1024-light.png` 1024×1760 idi, şimdi 1024×1549.

### M4 — kapandı

390 kabuk: nav tek satır, `flex-wrap: nowrap`, `overflow-x: auto`. İlk bakışta `01 Overview` ve `02 Inventory` tam; `03 Dependency` sağda kesilir, kaydırılır. Tanık satırı `Witness time: witness.example/w1 · 2026-12-18T22:42:52Z` tek parça; ortadan `2026-12-` / `18T…` kırılması yok. Açık ve koyu 390 karede aynı. CSS `.seal-compact .seal-time` 390’da `white-space: nowrap`. Tema düğmesi ve dil seçimi proje satırının sağında, mührün üstünde duruyor; mührün altına inip onunla yarışmıyor. Yerel Chrome, Playwright `channel: "chrome"`, 390×844: tanık satırı `getClientRects().length === 1`, `white-space: nowrap`; `.tools` altı 174.5, mühür üstü 182.5.

### M3 — kapandı

390×844 `/verify` ilk bakış: kabuk mührü, bırakma alanı ve yedi denetim aynı kesitte. 01–07 `Passed` okunuyor. Bırakma alanı önceki kareden kısa: eski 390 ilk bakışta yedi denetim yoktu; yeni karede şerit alt kenara kadar sığıyor. Yerel ölçüm: dropzone yüksekliği 138 CSS px, şerit `top` 673, `bottom` 844, 844 görünümünde tam.

1024×900 `/verify` ilk bakış: mühür, bırakma alanı ve yedi denetim aynı kesitte. Eski 1024 ilk bakışta şeridin yalnız 01–04 üstü görünüyordu. Bırakma alanı ile güven kökü yan yana; dropzone yüksekliği 207 CSS px. Şerit `bottom` 853, 900 görünümünde tam.

Yazılı şart mühür + bırakma alanı + yedi denetimi tek bakışta ister. 390 ve 1024 bu turda karşılar. 390 vitrin ilk bakışta okunur.

### 390 `/timeline`

Açık, koyu ve doğrulanmamış 390 karede bant ilk bakışta: solda `2026`, sağda `2035`, üstte `Threat year 2030`, çentik 01–10. 05 üst sırada, 06 alt sırada; üst üste binmez. Tarih listesi 01–10 kaydırınca tam okunur; satırlar numara, tarih, kaynak ve başlık taşır. Mosca satırları okunur: `x + y and z: 5 + 3 = 8 > 4 · at risk`, çubuklar 8 ve 4. 1024 bantta yıl dizisi 2026–2035 duruyor.

### M5 — kapandı

`docs/design/f5-2-m5-ticks.md` 1440/1024/390 için 24×24 yazar. CSS `.band-tick`: `box-sizing: border-box`, `width`/`height`/`min-width`/`min-height: 24px`. `milestones.test.ts` bu dört kuralı kilitler. Bu kapanış yerel Chrome ile ölçtü: `/timeline`, paket doğrulandıktan sonra, `getBoundingClientRect`. 1440, 1024 ve 390’da on çentiğin hepsi 24×24 CSS px. En küçük kutu 24×24. 05/06 ayrımı duruyor. M5’in hedef alanı kısmı kapandı.

### M2 — kapandı

`VerifyScreen.tsx` `EvidenceSeal` çizmez. `/verify` karelerinde tek mühür kabukta. Sayfa içi ikinci mühür yok. Yerel ölçüm 1440, 1024 ve 390 `/verify` için `.seal` sayısı 1. Genel bakış kendi mührünü korur; bu M2 değildir.

### M6 — kapandı

`Seal.tsx` `witnessLine`: tanık ve zaman varsa tanık adı ve zaman; zaman var tanık yoksa `Self-declared time` / `Selbst angegebene Zeit` ve tarih; zaman yoksa `Self-declared time: no time` / `Selbst angegebene Zeit: keine Zeit`. `verify.test.ts` üç yolu da bekler. `sealState` değişmedi: `verified` yalnız yedi satır `passed` ise. Karelerde F4 paketi tanık zamanı gösterir.

### M7 — kapandı

`timeline-unverified-1440-light/dark.png` ve `timeline-unverified-390-light/dark.png` var. Kabuk mührü kesik çerçeve, boş daire, `Read from package — not verified in this browser`. Kaynak satırı aynı cümle, kesik çerçeve. Bant kesik çerçeve. Doğrulanmış pano gibi durmaz. Açık ve koyu aynı ayrımı gösterir.

### 1440, token, bütçe

1440 `/verify` ilk bakış: sol nav, tek mühür, bırakma alanı, yedi denetim, adım 1 ve Merkle yolu. 1440 `/timeline`: yıl dizisi 2026–2035, 05/06 ayrı, `Threat year 2030` çentiklerin üstünde, tarih listesi bağlı. 1440 kırık değil.

`tokens.css` `8e237c2` ile aynı blob. Palet değişmedi. `web/app/scripts/budget.mjs` tavanı 700000; tavan yükseltilmedi.

Kalan yüksek: **0**. Kalan orta: **0**. M2, M3, M4, M5, M6, M7 kapandı. Yeni yüksek veya orta yok. Düşük L1–L3 bu kapanışın kapsamı dışında durur.
