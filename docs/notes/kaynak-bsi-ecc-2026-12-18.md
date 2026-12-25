# Kaynak notu: BSI, eliptik eğriler ve TR-02102 uygulama notları (18.12.2026)

- Kaynak: BSI TR-02102 konu sayfası, "Aktuelle Anwendungshinweise der TR-02102 aufgrund neuer KI-Fortschritte" bölümü. Sayfanın `og:updated_time` değeri 2026-12-18T12:11:45+0100; bölümün kendisi tarih taşımaz.
- Dosyalar: `docs/sources/BSI-TR-02102-Anwendungshinweise-2026-12-18-{de,en}.{html,txt}`. PDF yoktur: BSI bu metni yalnız web sayfasında yayımladı. Metin, HTML etiketleri silinerek çıkarıldı. Sayfa numarası olmadığı için atıf bölüm başlığı ve paragrafladır (P1 = başlıktan sonraki ilk paragraf).
- İngilizce sayfa Almancanın geçerli olduğunu söyler; atıflar Almancaya göredir.
- **Niteliği: tavsiye.** Metin "empfiehlt", "rät", "sollte" der. 256-bit eğriler için ifade "vorsorglich" (ihtiyaten) ve "risikobasiert"tir. Zorunluluk yoktur.

## Ne diyor

| Yer | İçerik |
|---|---|
| P1 | Yapay zekâ ile üretilmiş yayınlar ECC saldırılarında asimptotik hız artışı iddia ediyor. Doğrulanırsa 256 **ve** 384 bit eğrilerin güvenliği 120 bitin altına inebilir. Çalışmalar bilimsel olarak doğrulanmadı. |
| P2 | Bugünkü değerlendirmeye göre akut tehlike yok; saldırılar çok güçlü saldırganlar için bile muhtemelen uygulanamaz. |
| P3 | Kuantum güvenli kriptografiye hızlı geçiş önerilir. TR-02102-1'in PQC önerileri geçerliliğini korur. |
| P4 | Olabildiğince çabuk envanter, risk değerlendirmesi, önceliklendirme. |
| P5 | Doğrudan PQC geçişi yakında mümkün değilse klasik asimetrik anahtar boyları artırılmalı; TR-02102-1 içindeki uygulanabilir en büyük boy seçilmeli. "Insbesondere sollten elliptische Kurven mit einer Schlüssellänge von 256 Bit vorsorglich durch Kurven mit einer Schlüssellänge von mindestens 384 Bit zeitnah abgelöst werden." Risk temelli. PQC geçişinin yerini tutmaz ve onu geciktirmemeli. |
| P6 | Bazı senaryolarda önceden dağıtılmış simetrik anahtarlar ek güvenlik verebilir. |
| P7 | Sonraki düzenli güncelleme 2027 başında planlanıyor. |

## Eşikler ve tarihler

- Eşik: 256 bit eğri → en az 384 bit eğri (P5).
- **Son tarih yok.** "zeitnah" bir tarih değildir; kurala tarih konmaz (R9).

## Metinde olmayanlar (kurala girmez, `UNVERIFIED.md`'ye yazılır)

- Eğri adları. "256 bit eğri" için P-256, secp256k1 ve brainpoolP256r1/t1 eşlemesi adın taşıdığı boya dayanır. Curve25519 (X25519, Ed25519) 255 bitlik bir alan kullanır ve metinde anılmaz.
- 256 bitten kısa ya da 256 ile 384 bit arasındaki eğriler (ör. brainpoolP320r1).
- RSA ve DH için somut yeni bir boy: metin yalnız "die jeweils größte praktikable Schlüssellänge" der.
- Hibrit düzeneklerdeki klasik 256-bit bileşen.

## Mevcut paketlerle çakışan noktalar

- `tr-02102-1@2026-01`: TR 256-bit brainpool eğrilerini 120 bit düzeyi için yeterli sayar (Tablo B.3). Not bunu kaldırmaz, ihtiyati bir öneri ekler. Bu yüzden kural ayrı bir tavsiye paketindedir.
- `tr-02102-2@2026-01`: Aynı sayfanın TR-02102-2 bölümündeki TLS 1.3 notu, RFC 10024'teki SecP256r1MLKEM768 ve SecP384r1MLKEM1024'ün hemen TR'ye uygun kullanılabileceğini, X25519MLKEM768'in de kullanılabileceğini söyler. Bu paket sürümü X25519MLKEM768 için `low` "listede değil" bulgusu verir. Bu not ECC notunun parçası değildir; `tr-02102-2@2026-01.1` onu izler.
