# Ayrı tutulan korpusla ölçüm (`corpus/jsts-heldout`)

Korpusu tarayıcı kodunu ve çıktısını görmeyen bir ajan yazdı (58 örnek, 186 occurrence). Yazar, tarayıcının yazarıyla aynı model ailesindendir; ölçüm ayrı tutulmuştur ama tam bağımsız değildir.

| Tarih | Tarayıcı | Küme | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| 16.12.2026 | 5dc37d5 (ilk ölçüm) | tümü, 58 örnek | 143 | 18 | 43 | **0,888** | **0,769** |
| 16.12.2026 | 5dc37d5 (ilk ölçüm) | `Contract gap:` satırı olmayan 33 örnek | 84 | 8 | 8 | 0,913 | 0,913 |
| 16.12.2026 | 77ddb78 (F2-7 sonrası, **ikinci kullanım**) | tümü, 58 örnek | 186 | 0 | 0 | 1,000 | 1,000 |

- Hedef (recall ≥ 0,90, precision ≥ 0,95) tümünde **tutmadı**; sözleşmenin açıkça kapsadığı örneklerde recall tutuyor, precision tutmuyor. Örneklem içi korpustaki 1,0/1,0 değerleri genel başarı diye sunulmamalı.
- 18 FP'nin 17'si, çözülebilir bir kullanım için verilen `UNRESOLVED` (aynı satır ayrıca FN sayılır). Yanlış algoritma adı 1 kez: jose JWE `alg: 'dir'` algoritma diye raporlandı.
- Başlıca eksikler: desteklenmeyen paketler (`@noble/ciphers`, `@noble/post-quantum`, `@noble/ed25519`, `@noble/secp256k1`), jose JWE, forge pbkdf2/hmac/random, ve sabit yayılımında spread, `Object.freeze`, iç içe yapı bozma, yeniden dışa aktarılan ad alanları.

Kural: bu korpusa bakarak tarayıcı düzeltilmez. Tarayıcıyı düzelten ajan bu dosyayı ve korpusu görmez, yalnız toplam metrikleri (TP, FP, FN, precision, recall) alır; sonraki ölçümler "ikinci kullanım" olarak işaretlenir.

## İkinci ölçümün okunuşu

1,000 / 1,000 genel başarı **değildir**:
- Korpus ikinci kez kullanıldı ve korpusla tarayıcının yazarı aynı model ailesinden.
- F2-7 ajanına yalnız toplam metrikler verildi; korpusun olmadığı bir kopyada çalıştı. Dökümü denetlendi: 86 araç çağrısının hiçbirinde ayrı korpusa ya da ondan türeyen dosyalara erişim yok, hiçbir çıktıda örnek adı geçmiyor.
- Küçük bir sızıntı olası: ana ajanın görev metnindeki genel kapsam listesinde "re-exports" ve "destructuring" geçiyordu; bunlar ilk ölçümün eksik listesinde de vardı ve ana ajan o listeyi görmüştü.

Bu yüzden hiç kullanılmamış ikinci bir ayrı korpus (`corpus/jsts-heldout-2`) yazdırılıyor. Dışarıya söylenecek sayı, onun ilk ölçümüdür.

## İkinci ayrı korpus (`corpus/jsts-heldout-2`): ilk ölçüm

| Tarih | Tarayıcı | Küme | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|---|
| 16.12.2026 | 77ddb78 | 46 örnek, ilk kullanım (korpus commit'i af910f1) | 144 | 0 | 0 | 1,000 | 1,000 |

144 beklenen occurrence'ın 22'si UNRESOLVED; hepsi öyle raporlandı. Hedef tuttu.

Sınırlar:
- Korpusu yazan, tarayıcının yazarıyla aynı model ailesinden bir ajan; tarayıcı kodunu, ilk ayrı korpusu ve ölçüm notlarını okumadı.
- İzin listesi dışında `corpus/jsts/CONVENTIONS.md`'yi okudu. Bu dosya tarayıcı tarafında yazıldı ve 10. bölümü F2-7'de eklenen kütüphaneleri sayar. Korpus bu yüzden tarayıcının kapsadığı alana doğru yanlı olabilir.
- Kusursuz sonuç, gerçek depolarda hata olmadığını göstermez: incelemeler korpus dışında yanlış "resolved" örnekleri buldu (`review-F2-C.md`).

İnceleme düzeltmelerinden (G1-G11) sonra iki ayrı korpus da yeniden koşuldu (**tekrar kullanım**, gerileme denetimi): heldout 186/0/0, heldout-2 144/0/0.

## F2-8 sonrası gerileme denetimi (17.12.2026, tekrar kullanım)

| Küme | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|
| heldout | 185 | 1 | 1 | 0,995 | 0,995 |
| heldout-2 | 143 | 1 | 1 | 0,993 | 0,993 |

İki farkın ikisi de F2-8'in ad kuralından (`CONVENTIONS.md` 11.3): aynı konum, primitive ve çözüm durumu; beklenen `AES-CBC` / `AES-GCM`, bulunan `AES-256-CBC` / `AES-256-GCM`. Beklenen dosyalar eski kurala göre yazıldı ve değiştirilmedi. Yukarıdaki eski sayılar kendi tarihleri için geçerlidir.

Yalıtım: tarayıcı ajanı dış korpusun, `tools/extcorpus/`, `docs/notes/`, heldout klasörlerinin ve git geçmişinin olmadığı bir kopyada çalıştı. Kategori tanımları dış ölçüm görüldükten sonra verildi; dış korpusla sonraki ölçüm "ikinci kullanım"dır.
