# F5.2 görsel notlar

Tarih: 20.12.2026. Kaynak: ürün arayüzü `web/app`, canlı yakalama. 1440 ve 390, açık ve koyu. Doğrulama öncesi, API paketi WASM sonrası, bozuk imza örneği. `docs/design/screens/` altındaki eski PNG’ler F5-0 prototipidir; bu not ürün ekranına bakar.

## Kabuk

- Sol nav numaralı liste. Seçili satır yalnız kalın; omurga ile içerik aynı kâğıt gibi duruyor.
- Proje satırı `Project: F4 uçtan uca` kadar. Mühür hemen altında; tema ve dil sağda. 1440’ta üçü aynı şeritte yarışıyor.
- `/verify` mührü hem üst şeritte hem başlığın altında. Aynı cümle iki kez.
- 390’da nav üç satıra kırılıyor. Mühür metni “not verified in this / browser” diye bölünüyor. Tema düğmesi mührün altında kalıyor.

## `/verify`

- Bırakma alanı, mühür ve yedi denetim tek bakışta bitmiyor. Büyük kesik kutu, üç düğme, sonra yedi satır.
- Yedi denetim dikey kontrol listesi. Her satırda `Not checked` / `Passed` ve `Key: —`. Adımlar şerit değil.
- Doğrulama sonrası `Key:` satırları tam hex basıyor (Ed25519, ML-DSA-65, güven zinciri, karar). Ham özet varsayılan görünümde bağırıyor.
- Merkle paneli hash kutuları ve tam kardeş listesi. Yol, yaprak → kardeş → kök olarak okunmuyor. Önceki/sonraki düğmeleri var; görsel yol yok.
- Ekran görüntüsünde yol adımı 3/4 iken “Computed root does not match” yazısı göründü; WASM satırı Passed idi. Varsayılan panel hem hash hem kök karşılaştırmasını taşıyor.
- Dosya girdisi görünür (e2e şartı). İşletim sistemi “Dosya Seç” yazıyor; uygulama EN/DE.
- Bozuk imza örneği mühür yakmıyor: “Verification failed in this browser”. Denetim satırları `Not checked` kalıyor; şema cümlesi altta. e2e bu reddi bekliyor.

## `/timeline`

- Bant 2026–2035 duruyor. Çentik etiketleri üst üste: 2029–2031’de `12-31` yığılmış, tehdit yılı 2030 yazısı çentikle çarpışıyor, 2035 `12-31` sağ kenara kaçmış.
- Tarih listesi bandın altında ayrı tablo. Satır ile çentik arasında numara, çizgi veya seçim bağı yok.
- Mosca formülü iki kez: not cümlesi ve `Mosca defaults: x = 5, y = 3, z = 4`. Çubuklar `x + y` ile `z` gösteriyor; `8 > 4` ilk bakışta yok.
- Varlık şeridi ince. ECDSA-SHA-256 `Act now` iken nokta 2026’da; çubuk riski söylüyor, bant üzerindeki konum son tarihi söylüyor. İkisi bağlanmamış.
- Doğrulama öncesi ve sonrası gövde aynı. Yalnız üst mühür değişiyor. Zaman çizelgesi “doğrulandı” yazmıyor; paketten okunan tarihler de doğrulanmış pano gibi sakin duruyor. Kaynak satırı yok.
- 390’da bant eziliyor. Çentikler okunmuyor. Mosca çubukları ve sayılar sıkışık.

## Korunacak

- “Verified in this browser” yalnız WASM `ok` ve yedi denetim sonrası.
- Zaman kaynağı: tanık adı veya kendi beyanı; doğrulanmadan “not yet verified”.
- Durum ikon + metin. Token’lar `docs/design/tokens.md` / `web/app/src/tokens.css`.
- Bozuk imza örneği doğrulanmış mühür yakmaz.
- Dosya girdisi görünür kalır.
