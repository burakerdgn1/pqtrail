# Doğrulanamayan / yorum gerektiren noktalar (bafin-am-11-2026)

Kaynak: `docs/sources/BaFin-AM-11-2026.txt` (HTML'den metin). PDF sürümü elimizde yok, sayfa numarası bu yüzden verilmedi.

- yorum: AM "besonders kritische Systeme und Funktionen" ve "langfristig schützenswerte Daten" için tanım ya da eşik vermiyor. `critical` ve `high` kritikliğin 2030 grubuna alınması pqtrail kararıdır.
- yorum: `mosca.atRisk` olan `normal` varlıkların 2030 grubuna alınması pqtrail kararıdır. Dayanak, 3.2 Abs. 2'deki ortak değerlendirme beklentisi (koruma süresi, göç süresi, tehdit senaryoları) ve 3.4'tür. AM Mosca'yı adıyla anmaz ve formül vermez. İmzalarda x verinin değil imzanın geçerlilik süresidir; AM imza riskini ayrı sayar (3.2 Abs. 2, 1. madde).
- yorum: 2030 tehdit yılı AM'de kesin bir tarih değil: "aktuell erscheint eine Nutzung um ca. 2030 bereits möglich" (1.1); Q-Day "ungewiss".
- yorum: "bis Ende 20XX" ilgili yılın 31 Aralık günü olarak kodlandı.
- yorum: `none` (test/örnek kod) için AM'de istisna yok. `info` derecesi pqtrail kararıdır; varlık bulgu listesinden düşürülmez.
- yorum: Önem dereceleri (high/medium/info) ve son tarih sonrası `critical` pqtrail kararıdır.
- yorum: Değerlendirilemeyen her varlığın (tanınmayan algoritma, çelişkili alanlar, sertifika, protokol, anahtar malzemesi) BAFIN-AM-INVENTORY alması, 3.3 Abs. 2'deki "Kennzeichnung quantenanfälliger Verfahren und ungeklärter Sachverhalte" ve "Erfassung von Algorithmen, Parametern, Protokoll-/Bibliotheksversionen, Zertifikaten" ifadelerine dayanır.
- doğrulanamadı: Kurumun DORA kapsamında olup olmadığı. `sector: finance` bunu kanıtlamaz (ör. 1.2 dipnot 2'deki istisnalar; Art. 16 DORA'ya tabi kurumlar beklentileri yalnız bağdaştığı ölçüde dikkate alır). Orantılılık (Art. 4 DORA) da değerlendirilmez.
- doğrulanamadı: Hibrit tespiti ada dayanır (adın tamamı bilinen bir birleşim olmalı, alanlar buna uymalı); bileşenlerin gerçekten güvenli biçimde birleştirildiği statik analizle görülmez.
- kodlanmadı: Sabit yazılmış algoritmalardan kaçınma ve merkezi soyutlama katmanı (3.6 Abs. 2). CBOM bunu ölçmüyor.
- kodlanmadı: Anahtar yönetimi, sözleşmeler, testler, TLPT senaryosu (3.6–3.8). Organizasyonel beklentiler, CBOM'dan görülemez.
- kodlanmadı: G7 CEG'nin 2030–2032 aralığı (2, Abs. 2). BaFin bunu "mögliche Orientierung" diye aktarır; BaFin'in kendi beklentisi 2030 sonudur.
- not: AM 31.12.2028'e kadar geçerlidir (1.3) ve güncellenebilir. 2030 ve 2035 tarihleri bu geçerlilikten sonradır; paket sürümü yeni AM çıkınca gözden geçirilmeli.
- not: `docs/plan/F2.md`'deki beş kilometre taşı metinle uyuşuyor. 3.1 Abs. 2'deki "bis Ende 2027" yönetişim beklentisi planda yok.

## F3-5: protokol, sertifika, anahtar dosyası

- kodlanmadı: TLS sürümü / şifre takımı eşikleri, sertifika geçerlilik süresi ve anahtar dosyası saklama kuralları; AM bunlar için somut ölçüt vermez (yalnız "robustes Schlüsselmanagement", 3.6).
- yorum: CERT-SIGNATURE-RISK bir sertifikanın uzun ömürlü güven çapası olup olmadığını belirlemez.
