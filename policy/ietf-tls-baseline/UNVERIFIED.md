# Kapsam ve yorum (ietf-tls-baseline)

- yorum: "açıkça yasak" = RFC metninde MUST NOT. SHOULD NOT (3DES, statik RSA/DH, DHE) ve REQUIRED/MUST biçimindeki alt sınırlar (ör. DH ≥ 2048, RFC 9325 §4.5) kodlanmadı.
- yorum: RFC 9325 her kullanım için yazılmadı (§5, fırsatçı güvenlik istisnaları); istisnalar koddan anlaşılamaz.
- sınır: çözümlenemeyen TLS ayarları için bulgu üretilmez (yasak bir şey görülmedi); tr-02102-2 bunları ayrıca raporlar.
- sınır: yalnız IANA takım adları tanınır; OpenSSL grup sözcükleri (`HIGH`, `ALL`, `RC4`) açılmaz.
- sınır: kod tarayıcısı `secureProtocol` seçeneğini okumaz; SSL 2.0/3.0 yalnız yoklama ya da içe aktarılan CBOM'dan gelebilir.
- kapsam dışı: DTLS 1.0, Truncated HMAC, sertifika imzasında SHA-1/MD5 (§4.5), sıkıştırma, yeniden müzakere.
