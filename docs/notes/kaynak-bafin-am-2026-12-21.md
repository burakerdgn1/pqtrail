# BaFin AM 11/2026 birincil kaynak denetimi

Tarih: 21.12.2026. Dal `f7`. Kapsam: `policy/bafin-am-11-2026/UNVERIFIED.md` içinde `doğrulanamadı:` ile başlayan 2 satır. Yorum, kodlanmadı ve not satırları bu notta yok. Yeni eşik, yeni kural ve yeni derece yazılmadı. `policy/*.rego` değişmedi.

## Sağlama

`docs/sources/SHA256SUMS` ile karşılaştırıldı. PDF yok. Sayfa numarası yok. Birincil metin `BaFin-AM-11-2026.txt`.

| Dosya | SHA-256 | Sonuç |
|---|---|---|
| `BaFin-AM-11-2026.html` | `e65cd2d8e37905cff8cd2d9d09161e2261a2bfd0b495c0767fc7cc71db218f7e` | tuttu |
| `BaFin-AM-11-2026.txt` | `fce14a6fd2358e14ba02e33afce759a57d5898ff4513c9db2b486511527fa2cd` | tuttu |

Dipnot sırası HTML'deki `o2` maddesiyle aynı: ikinci dipnot AIF istisnasıdır. Denetim metin dosyasına dayanır.

## Satırlar

| Konu | Ziffer veya dipnot | Hüküm | Alıntı |
|---|---|---|---|
| `sector: finance` DORA kapsamını kanıtlamaz. 1.2 bildirimi, DORA kapsamındaki ve Art. 5–15'e tabi şirketlere yöneltiyor. Dipnot 2, Art. 2 Abs. 3 Buchst. a ile kapsam dışı bir AIF-KVG örneği veriyor. Art. 16 şirketleri beklentileri yalnız bağdaştığı ölçüde dikkate alıyor. Art. 4 orantılılığı aynı Ziffer'de duruyor. | 1.2; dipnot 2; Art. 16; Art. 4 | metin iddiayı destekliyor | "U.a. registrierungspflichtige AIF-Kapitalverwaltungsgesellschaften im Sinne von Art. 3 Abs. 2 der Richtlinie 2011/61/EU (vgl. § 44 KAGB) fallen nach Art. 2 Abs. 3 Buchst. a DORA nicht in den Anwendungsbereich von DORA und werden daher von dieser Aufsichtsmitteilung nicht erfasst." |
| 3.6, klasik ve kuantum-dirençli kriptografiyi birleştiren hibrit yaklaşımların incelenmesini yazıyor. 3.8 hibrit yöntemi üretim öncesi sınamaya alıyor. Adın tamamının bilinen bir birleşim olması, alan uyumu ve bu ad eşlemesi metinde tanımlı değil. Güvenli birleştirmenin statik analizle görülüp görülmeyeceği de yazılmıyor. | 3.6; 3.8 | iddia metinde yok | "die Prüfung hybrider Ansätze, die klassische und quantenresistente Kryptografie kombinieren, um gegen aktuelle und künftige Bedrohungen zu schützen." |

## Sonuç

Birinci satırda 1.2, dipnot 2, Art. 16 ve Art. 4 metni tutuyor. İkinci satırda hibrit cümlesi duruyor; ad eşlemesi metinde yok. Bu fark kurala çevrilmedi.
