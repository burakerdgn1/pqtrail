# bsi-ecc-hinweis

BSI'nin TR-02102 konu sayfasındaki "Aktuelle Anwendungshinweise der TR-02102 aufgrund neuer KI-Fortschritte" bölümü için **tavsiye paketi**. Paket `pqtrail.bsi_ecc_hinweis`, çıktı `data.pqtrail.bsi_ecc_hinweis.findings`, ref `bsi-ecc-hinweis@2026-12-18`.

- Kaynak: `docs/sources/BSI-TR-02102-Anwendungshinweise-2026-12-18-de.html` (metni aynı adlı `.txt`). BSI bu metni yalnız web sayfasında yayımladı. Sürüm, sayfanın güncelleme tarihidir (18.12.2026). SHA-256 özeti `data.json` içindedir.
- Metnin niteliği: **ihtiyati tavsiye** ("rät", "sollten", "vorsorglich", "risikobasiert"). Yükümlülük ve son tarih yoktur ("zeitnah"). BSI bugünkü değerlendirmesine göre akut tehlike görmez (Abs. 2).
- Atıflar bölüm başlığı ve başlıktan sonraki paragraf sırasıdır ("Abs."); sayfa numarası yoktur. İngilizce sayfa Almancanın geçerli olduğunu söylediği için Almanca metne atıf yapılır.
- Önem dereceleri pqtrail kararıdır. BSI bu paketi incelemedi.
- Girdi ve bulgu biçimi `bafin-am-11-2026` ile aynıdır (docs/plan/F2.md).

## Kurallar

| Kural | Koşul | Derece | Son tarih | Kaynak |
|---|---|---|---|---|
| BSI-ECC-256 | klasik asimetrik varlık; eğrinin adı 256 bit der (P-256/secp256r1/prime256v1, secp256k1, brainpoolP256r1/t1 vb.) | low (`none`: info) | – | BSI, Abs. 5 |
| BSI-ECC-CURVE25519 | Curve25519 (X25519, Ed25519) | info | – | pqtrail paketi (BSI ifadesi değil) |
| BSI-ECC-CURVE-UNKNOWN | eliptik eğri varlığı; eğri ya da boyu belli değil (ör. yalnız `ECDSA-SHA-256` gösteren sertifika) | info | – | pqtrail paketi (BSI ifadesi değil) |

- Eğri, `ellipticCurve` / `curve` alanından ya da varlık adından okunur. Adlar sözcük sınırında eşleşir; `SHA-256` bir eğri sayılmaz. Alan ile ad çelişirse her ikisi de değerlendirilir.
- TLS grupları (`secp256r1` vb.) CBOM'da eğrisi belli algoritma varlıklarıdır, bu yüzden aynı kurala girer.
- Hiçbir bulgu yükselmez: son tarih yoktur, değerlendirme tarihinin etkisi olmaz. `high` ve `critical` kritiklik de dereceyi değiştirmez.
- Mosca, `organization.sector` ve `organization.protectionNeed` etkisizdir.

## Bulgu almayanlar

- Saf PQ ve hibrit algoritmalar (ör. `X25519MLKEM768`, `SecP256r1MLKEM768`). Not, hibrit düzenekteki klasik 256-bit bileşenden söz etmez.
- 384 bit ve üstü eğriler (P-384, P-521, brainpoolP384r1, Curve448 vb.).
- 256 bitten kısa ve 256 ile 384 bit arasındaki eğriler: not bunları anmaz. 250 bitten kısa eğrileri `tr-02102-1` raporlar.
- RSA, DH, DSA: not somut boy vermez.
- Algoritması belirlenemeyen (UNRESOLVED) varlıklar ve TLS protokol varlıkları (`UNVERIFIED.md`).

Bulgu çıkmaması "uygun" demek değildir; ayrıntı `UNVERIFIED.md` içindedir.

## Neden ayrı paket

`tr-02102-1` 256-bit brainpool eğrilerini öneriler arasında tutar (TR-02102-1 Tablo B.3). Not bunu kaldırmaz, ihtiyati bir öneri ekler. İkisi ayrı paketlerde kalır; bir bulgunun kılavuzdan mı, nottan mı geldiği kaynağından görülür. BSI bir sonraki düzenli güncellemeyi 2027 başı için planlıyor (Abs. 7); o zaman bu paket gözden geçirilmeli.

Test: `opa test policy/bsi-ecc-hinweis` ve `opa check --strict policy/bsi-ecc-hinweis`.
