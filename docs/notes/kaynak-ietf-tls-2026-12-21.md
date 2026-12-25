# IETF TLS baseline birincil kaynak denetimi

`policy/ietf-tls-baseline/UNVERIFIED.md` içinde `doğrulanamadı:` satırı yok.

Tarih: 21.12.2026. Dal `f7`. Kapsam: iki `yorum:` satırı, `docs/sources/RFC-9325.txt` üzerinde. Sınır ve kapsam dışı satırları bu notta yok. Yeni eşik, yeni kural ve yeni derece yazılmadı. `policy/*.rego` değişmedi. SHOULD NOT cümlesi MUST NOT kuralına çevrilmedi.

## Sağlama

`docs/sources/SHA256SUMS` ile karşılaştırıldı. Dört dosya da tuttu; denetime `RFC-9325.txt` alındı.

| Dosya | SHA-256 | Sonuç |
|---|---|---|
| `RFC-9325.txt` | `e3475381d056bde1eed65252954cce68250168454387f6799b38660806f215bc` | tuttu |
| `RFC-8996.txt` | `a8250792df7fc533328f2021dbdcce847bbdfbc703de89a93e18ce165d4b8d14` | tuttu |
| `RFC-7568.txt` | `84e8adcafd4cde891e258342f9d5c3381f746d0ff40b196a8b83bb0b6a43c7d1` | tuttu |
| `RFC-7465.txt` | `0c619db38176f199f739dc696a2d3faabbe658ee82d59621c6d040d0b7cce2dd` | tuttu |

## Satırlar

| Konu | Bölüm | Hüküm | Alıntı |
|---|---|---|---|
| "açıkça yasak" yalnız MUST NOT. 3DES, 112 bitten az güvenlik için yazılan cümlenin gerekçesinde; normatif sözcük SHOULD NOT. Statik RSA, statik DH ve DHE de SHOULD NOT. §4.5 DH alt sınırı REQUIRED; MUST NOT değil. `suite_rule` yalnız RC4, NULL ve 112 bit altı DES/EXPORT. 3DES eşlenmiyor. `test_only_prohibitions` 3DES takımı, `TLS_RSA_WITH_AES_128_CBC_SHA` ve `DH-2048` için bulgu sayısını 0 bekliyor. 224 bitten kısa eğri MUST NOT'u ayrı ve kodlanmış; bu DH alt sınırı değil. | §4.1; §4.5 | metin iddiayı destekliyor | "With a key exchange based on modular exponential (MODP) Diffie-Hellman groups ("DHE" cipher suites), DH key lengths of at least 2048 bits are REQUIRED." |
| §5 önerileri her kullanıma yazmıyor. §5.1, fırsatçı güvenlikte kimlik doğrulamasız TLS'i bu belgenin kapsamı dışında bırakıyor. §5.2, öneriye uymanın düz metne düşürebileceği için bazı önerilerin fazla katı olabileceğini yazıyor. Bu istisna kodda kural değil. | §5.1; §5.2 | metin iddiayı destekliyor | "In these scenarios, some of the recommendations in this document might be too strict, since adhering to them could cause fallback to cleartext, a worse outcome than using TLS with an outdated protocol version or cipher suite." |

## Sonuç

İki yorum satırı metni tutuyor. SHOULD NOT cümlesi bu oturumda MUST NOT kuralı yapılmadı.
