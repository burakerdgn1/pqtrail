# IETF TLS baseline sınır denetimi

Tarih: 21.12.2026. Dal `f7`. Kapsam: `policy/ietf-tls-baseline/UNVERIFIED.md` içinde üç `sınır:` satırı ve bir `kapsam dışı` satırı. `yorum:` satırları bu notta yok. Kod ve `policy/*.rego` değişmedi. SHOULD NOT cümlesi kural yapılmadı. Yeni eşik, yeni kural ve yeni derece yok.

## Sağlama

`docs/sources/SHA256SUMS` ile karşılaştırıldı.

| Dosya | SHA-256 | Sonuç |
|---|---|---|
| `RFC-9325.txt` | `e3475381d056bde1eed65252954cce68250168454387f6799b38660806f215bc` | tuttu |

Politika kaynağı `policy/ietf-tls-baseline/*.rego`. Alıntı bir cümleyi geçmez.

## Satırlar

| Konu | Yer | Hüküm | Kısa alıntı |
|---|---|---|---|
| Çözümlenemeyen TLS ayarı bu pakette bulgu üretmez. `rules.rego` çözümlenmemiş varlığı atlar. Takım kuralı adın `TLS_` ile başlamasını ister. `tr-02102-2` aynı varlık için `TR02102-2-UNRESOLVED` üretir. RFC bu iş bölümünü yazmaz. | `rules.rego`; `policy/tr-02102-2/rules.rego` | sınır politika kaynağını tutuyor | metinde bu iş bölümü yok |
| Yalnız `TLS_` ile başlayan IANA takım adları tanınır. `HIGH`, `ALL` ve yalın `RC4` açılmaz. `TLS_RSA_WITH_RC4_128_SHA` gibi IANA adı RC4 kuralına girer. OpenSSL grup sözcükleri RFC 9325'te yok. | `rules.rego` | sınır politika kaynağını tutuyor | metinde OpenSSL grup sözcüğü yok |
| `scanners/jsts` içinde `secureProtocol` geçmiyor. Politika bu seçeneği okumaz. SSL 2.0 ve SSL 3.0 kuralları, sürüm varlığı gelirse ateşlenir. Yoklama veya içe aktarılan CBOM bu varlığı getirebilir. Tarayıcı kodu değişmedi. RFC §3.1.1 her iki sürümü de MUST NOT diye yasaklar. | `rules.rego`; `scanners/jsts`; §3.1.1 | sınır kaynağı tutuyor | "Implementations MUST NOT negotiate SSL version 2." |
| DTLS 1.0 §3.1.2'de MUST NOT. Truncated HMAC §4.6'da MUST NOT. Sertifika kimlik doğrulamasında SHA-1 ve MD5 §4.5'te MUST NOT. Sıkıştırma §3.3'te SHOULD NOT. TLS 1.2 yeniden müzakere §3.5'te `renegotiation_info` MUST. Paket bunları kodlamıyor. SHOULD NOT cümlesi kural yapılmadı. | §3.1.2; §3.3; §3.5; §4.5; §4.6 | konular RFC'de duruyor | "In order to help prevent compression-related attacks (summarized in Section 2.6 of [RFC7457]) when using TLS 1.2, implementations and deployments SHOULD NOT support TLS-level compression (Section 6.2.2 of [RFC5246]); the only exception is when the application protocol in question has been proven not to be open to such attacks." |

## Sonuç

Üç sınır satırı politika kaynağını tutuyor. Kapsam dışı beş konu RFC 9325'te duruyor. Sıkıştırma cümlesi SHOULD NOT'tur ve kural yapılmadı. Yeni kural yok.
