# BaFin AM 11/2026 yorum denetimi

Tarih: 21.12.2026. Dal `f7`. Kapsam: `policy/bafin-am-11-2026/UNVERIFIED.md` içinde sekiz `yorum:` satırı. `doğrulanamadı:`, `kodlanmadı:` ve `not:` satırları bu notta yok. Yeni eşik, yeni kural ve yeni derece yazılmadı. `policy/*.rego` değişmedi.

## Sağlama

`docs/sources/SHA256SUMS` ile karşılaştırıldı. PDF yok. Sayfa numarası yok. Birincil metin `BaFin-AM-11-2026.txt`. HTML yalnız iki `3.4` başlığını doğrulamak için açıldı.

| Dosya | SHA-256 | Sonuç |
|---|---|---|
| `BaFin-AM-11-2026.html` | `e65cd2d8e37905cff8cd2d9d09161e2261a2bfd0b495c0767fc7cc71db218f7e` | tuttu |
| `BaFin-AM-11-2026.txt` | `fce14a6fd2358e14ba02e33afce759a57d5898ff4513c9db2b486511527fa2cd` | tuttu |

Metin dosyasında `Abs.` numarası basılmıyor. 3.2 ve 3.3'ün ikinci paragrafı beklenti paragrafıdır. HTML ve metin ilk `3.4` başlığını Priorisierung, ikinci `3.4` başlığını Migrationsplanung yazar. Yorumdaki 3.4, Priorisierung'dur. Alıntı bir cümleyi geçmez.

## Satırlar

| Konu | Ziffer | Hüküm | Kısa alıntı |
|---|---|---|---|
| "besonders kritische Systeme und Funktionen" ile "langfristig schützenswerte Daten" 3.4'te 2030 göç grubudur. Tanım ve eşik metinde yok. `critical` ve `high` kritikliğin bu gruba alınması pqtrail kararıdır. | 3.4 | adlar metinde duruyor; eşik yok | "Die Bafin erwartet, dass besonders kritische Systeme und Funktionen sowie langfristig schützenswerte Daten vorrangig bis Ende 2030 migriert werden und die Migration aller übrigen betroffenen Systeme bis spätestens Ende 2035 abgeschlossen ist." |
| Mosca adı ve formülü metinde yok. 3.2, koruma süresi, göç süresi ve tehdit senaryolarının birlikte değerlendirilmesini yazar. `mosca.atRisk` olan `normal` varlığı 2030 grubuna almak pqtrail kararıdır. İmzalarda x'in verinin değil imzanın geçerlilik süresi olması da pqtrail kararıdır. İmza sahteciliğini ayrı risk sayan madde metinde duruyor. | 3.2; 3.4 | formül metinde yok | "eine gemeinsame Bewertung von Schutzdauer, Migrationsvorlauf und plausiblen Bedrohungsszenarien" |
| Tehdit yılı kesin değildir. 1.1 "um ca. 2030" der. Q-Day "ungewiss"dir. 2030 kesinliği pqtrail kararıdır. 3.4'teki "bis Ende 2030" göç beklentisidir. Yeni eşik yok. | 1.1; 3.4 | kesinlik metinde yok | "aktuell erscheint eine Nutzung um ca. 2030 bereits möglich." |
| "bis Ende 20XX" gün yazmaz. 31 Aralık kodlaması pqtrail kararıdır. 1.3, AM'nin kendi geçerliliğini "31. Dezember 2028" diye yazar. | 1.1; 1.3; 3.1; 3.2; 3.3; 3.4 | gün metinde yok | "Diese Aufsichtsmitteilung gilt ab ihrer Veröffentlichung bis zum 31. Dezember 2028, sofern sie nicht vorher abgelöst wird." |
| Test veya örnek kod için istisna metinde yok. 3.8'deki test, göçün sınanmasıdır. `none` için `info` derecesi pqtrail kararıdır. | 3.8 | istisna metinde yok | "Kryptografische Änderungen sind risikoorientiert in die bestehenden Test- und Freigabeprozesse einzubeziehen, bevor eine produktive Umstellung erfolgt." |
| high, medium, info ve son tarih sonrası `critical` sözcükleri metinde yok. 3.4 kritikaliteye göre öncelik ister, derece vermez. Dereceler pqtrail kararıdır. | 3.4 | derece metinde yok | "eine Priorisierung anhand der Risikoexposition, des Schutzbedarfs und der Kritikalität der betroffenen Geschäftsprozesse, Daten und IKT-Systeme" |
| 3.3, kuantum-zayıf yöntemlerin ve açıklığa kavuşmamış hususların işaretlenmesini ve algoritma, parametre, protokol, kütüphane sürümü ve sertifika kaydını yazar. Her değerlendirilemeyen varlık sınıfına `BAFIN-AM-INVENTORY` yazmak pqtrail kararıdır. | 3.3 | dayanak cümleleri duruyor | "die Kennzeichnung quantenanfälliger Verfahren und ungeklärter Sachverhalte" |
| Uzun ömürlü güven çapası, sertifika altyapısı ve imzalı yazılım, imza sahteciliği riskinin örneğidir. Bir sertifikanın bu çapa olup olmadığını ayıran ölçüt metinde yok. `CERT-SIGNATURE-RISK` bunu belirlemez. | 3.2 | ölçüt metinde yok | "Risiken z.B. aus der Fälschung von Signaturen bei langlebigen Vertrauensankern, Zertifikatsinfrastrukturen und signierter Software" |

## Sonuç

Sekiz yorum satırı denetlendi. Mosca formülü, 2030 kesinliği ve derece metinde yok; üçü de pqtrail kararıdır. Yeni eşik, yeni kural ve yeni derece yok.
