# Dış korpusla ölçüm (codex + gemini, 60 örnek)

17.12.2026. Korpus `pqtrail-corpus-ext` (depo dışında, salt okunur): `codex/` ext-001–030, `gemini/` ext-031–060, düzeltmeler `CORRECTIONS.md`. 252 etiket (249 kullanım; 3 `tweetnacl.box` etiketi ikiye bölündü), 38 tuzak.

**Sonuç: hedef (precision ≥ 0,95, recall ≥ 0,90) tutmadı. Precision 0,933, recall 0,833.**

## Yöntem

- Tarayıcı: `scanners/jsts`, `452ce98` kodundan derlendi, örnek başına **bir kez** çalıştı. Sonuçlara bakılarak hiçbir şey değiştirilmedi. Yalnız JS/TS tarayıcısı koştu; `pqtrail` ikilisinin öteki tarayıcıları (TLS yapılandırması, anahtar dosyası, imaj) koşmadı.
- Dönüştürücü ve eşleştirici (`tools/extcorpus/`) tarayıcı kodunu ve çıktısını görmeyen bir ajanca yazıldı ve çalıştırmadan önce commit edildi (`7b768f5`). Ham çıktıya uyarlama gerekmedi. Ham çıktı ve tam döküm: `tools/extcorpus/run-2026-12-17/`.
- Eşleşme: dosya + satır (±1) + algoritma, bire bir. Yalnız etiketleme kuralı farkı (satır, adlandırma, primitive adı) ayrı sütundadır ve doğru sayılır. Kurallar: `tools/extcorpus/README.md`.
- Korpusu yazan modeller tarayıcının yazarından farklı ailedendir. Yazarlar `corpus/jsts/CONVENTIONS.md`'yi görmedi; bazı "hatalar" bu yüzden kural çatışmasıdır (aşağıda).

## Toplam ve yarılar

"Kural farkı" tarayıcı hatası değildir; precision ve recall onu doğru sayar. "Katı" yalnız birebir eşleşmeyi sayar.

| Küme | Etiket | Bulgu | Birebir | Kural farkı | FN | FP | Precision | Recall | Katı P / R |
|---|---|---|---|---|---|---|---|---|---|
| **toplam** | 252 | 225 | 193 | 17 | 42 | 15 | **0,933** | **0,833** | 0,858 / 0,766 |
| codex | 104 | 94 | 78 | 7 | 19 | 9 | 0,904 | 0,817 | 0,830 / 0,750 |
| gemini | 148 | 131 | 115 | 10 | 23 | 6 | 0,954 | 0,845 | 0,878 / 0,777 |

17 kural farkının tümü adlandırmadır (ör. `AES-256-CBC` ↔ `AES-CBC`, boyut çağrıda yazmıyor). Satır farkı 0. Primitive adı 23 eşleşmede özgün etiketten farklı; hepsinde bulgu, CONVENTIONS'a göre dönüştürülen primitive ile aynı (ör. bcrypt `kdf` ↔ `hash`).

## Çözülemedi oranı

| Küme | Bulgularda UNRESOLVED | Etiketlerde UNRESOLVED | Çözülebilir etikete UNRESOLVED | Çözülemez etikete çözüm |
|---|---|---|---|---|
| toplam | 19 / 225 = %8,4 | 13 / 252 = %5,2 | 9 | 1 |
| codex | 8 / 94 = %8,5 | 3 / 104 = %2,9 | 6 | 1 |
| gemini | 11 / 131 = %8,4 | 10 / 148 = %6,8 | 3 | 0 |

## Tuzaklar

38 tuzakta **0 yanlış pozitif** (codex 0, gemini 0). Tuzakların 36'sı gemini'de, 2'si codex'te; yarılar bu bakımdan karşılaştırılamaz. ext-001'deki tuzak hatalı (aşağıda).

## Kütüphaneye göre

| Kütüphane | Etiket | Bulgu | Birebir | Kural farkı | FN | FP | Precision | Recall |
|---|---|---|---|---|---|---|---|---|
| node:crypto | 74 | 72 | 66 | 0 | 8 | 6 | 0,917 | 0,892 |
| webcrypto | 36 | 35 | 24 | 7 | 5 | 4 | 0,886 | 0,861 |
| tweetnacl | 21 | 19 | 19 | 0 | 2 | 0 | 1,000 | 0,905 |
| crypto-js | 19 | 19 | 14 | 3 | 2 | 2 | 0,895 | 0,895 |
| libsodium-wrappers | 18 | 13 | 12 | 0 | 6 | 1 | 0,923 | 0,667 |
| node-forge | 16 | 17 | 11 | 5 | 0 | 1 | 0,941 | 1,000 |
| jose | 13 | 12 | 12 | 0 | 1 | 0 | 1,000 | 0,923 |
| @noble/hashes | 11 | 11 | 9 | 2 | 0 | 0 | 1,000 | 1,000 |
| node:tls | 10 | 0 | 0 | 0 | 10 | 0 | – | 0,000 |
| @noble/curves | 9 | 9 | 9 | 0 | 0 | 0 | 1,000 | 1,000 |
| jsonwebtoken | 7 | 7 | 7 | 0 | 0 | 0 | 1,000 | 1,000 |
| node:https | 7 | 0 | 0 | 0 | 7 | 0 | – | 0,000 |
| argon2 | 5 | 5 | 4 | 0 | 1 | 1 | 0,800 | 0,800 |
| bcrypt | 3 | 3 | 3 | 0 | 0 | 0 | 1,000 | 1,000 |
| bcryptjs | 3 | 3 | 3 | 0 | 0 | 0 | 1,000 | 1,000 |

FP'nin kütüphanesi bulgunun API ipucundan alındı.

## En çok kaçırılan 10 kalıp

42 FN'nin 38'i. Nedenler tarayıcı kodunda doğrulanmadı; yazılan, gözlenen davranıştır.

| # | Kalıp | FN | Örnek | Not |
|---|---|---|---|---|
| 1 | `tls.createServer/connect`, `https.createServer` seçenekleri (sürüm, şifre takımı, eğri) | 17 | ext-013 `server.ts:17`, ext-025 `transport.ts:19` | JS/TS tarayıcısı hiç bulgu vermedi |
| 2 | libsodium örneği yerel yardımcıdan geliyor: `const s = await getSodium(); s.crypto_…` | 5 | ext-049 `auth.mjs:12,17`, `kx.mjs:5,6,15` | İmza, hash ve anahtar değişimi birlikte kaçtı |
| 3 | `createSign/createVerify('sha256')` → `UNRESOLVED` | 4 | ext-003 `tokens.cjs:12`, ext-018 `webhooks.cjs:8` | Kural çatışması: CONVENTIONS `UNRESOLVED` ister. Aynı 4'ü FP |
| 4 | `randomUUID()` | 3 | ext-001 `login.ts:16`, ext-033 `signer.test.ts:6` | Kural çatışması: CONVENTIONS saymaz |
| 5 | KDF taban anahtarı için `subtle.importKey` | 2 | ext-031 `vault.ts:21`, ext-034 `hkdf.mjs:4` | Kural çatışması: CONVENTIONS saymaz |
| 6 | Anahtar yardımcı fonksiyonun dönüşünden: `crypto.sign/verify('sha256', …, { key })` → `UNRESOLVED` | 2 | ext-018 `webhooks.cjs:24,25` | Aynı 2'si FP |
| 7 | crypto-js seçenek nesnesi fonksiyondan: `AES.encrypt(x, k, buildCipherParams(iv))` → `UNRESOLVED` | 2 | ext-042 `cipher.ts:15,21` | Aynı 2'si FP |
| 8 | `tweetnacl.scalarMult.base` | 1 | ext-046 `handshake.mjs:7` | |
| 9 | `tweetnacl.auth` | 1 | ext-047 `session.test.ts:11` | |
| 10 | `jose.importJWK` | 1 | ext-027 `jwk-service.ts:6` | |

Kalan 4 FN tekildir:

- ext-006 `signatures.ts:4`: RSA-PSS `subtle.generateKey`, bulgu `RSA-2048` (kural çatışması).
- ext-020 `auth.js:14`: `argon2.verify`, bulgu `Argon2`, etiket `UNRESOLVED` (kural çatışması).
- ext-032 `verify-webhook.ts:6`: `subtle.digest(hashAlg)`, bulgu `UNRESOLVED`.
- ext-050 `crypto-ops.cjs:20`: `crypto_kdf_derive_from_key`, bulgu `BLAKE2b`, etiket `BLAKE2b-KDF`. Bu bir adlandırma farkı sayılabilirdi; eşdeğerlik tablosu önceden sabitlendiği için hata sayıldı.

## Ek duyarlılık hesapları (ana sayı değil)

Sonuçlar görüldükten sonra yorum için hesaplandı; başarı diye sunulmamalı.

| Varsayım | Precision | Recall |
|---|---|---|
| CONVENTIONS ile çatışan 11 etiket ona göre sayılırsa (eşleştiricide önceden tanımlı) | 0,960 | 0,875 |
| `tls`/`https` etiketleri (17) kapsam dışı sayılırsa | 0,933 | 0,894 |

## Etiket hatası şüphesi

Korpusta hiçbir şey düzeltilmedi. Ana sayılar etiketleri olduğu gibi kullanır.

Yanlış ya da eksik görünenler:

| Örnek | Yer | Sorun | Ölçüme etkisi |
|---|---|---|---|
| ext-001 | `login.ts:10` (tuzak) | "Yorum MD5'ten söz ediyor" deniyor; satır `router.post(...)`, dosyada yorum yok | Yok |
| ext-007 | `legacy-adapter.ts:8` | `pbkdf2` içindeki `forge.md.sha256.create()` etiketsiz | 1 FP |
| ext-031 | `vault.ts:29` | `deriveKey`'in türettiği AES-256-GCM etiketsiz (ext-028 bu durumda iki etiket veriyor) | 1 FP |
| ext-055 | `web-ecdh.ts:8` | Aynısı | 1 FP |
| ext-027 | `jwk-service.ts:11` | İkinci `importJWK` etiketsiz (yalnız satır 6 var) | Yok (bulgu da yok) |
| ext-032 | `verify-webhook.ts:6` | `SHA-256`, çözülmüş; oysa `hashAlg` varsayılanı olan bir parametre (CONVENTIONS 10.4: `UNRESOLVED`) | 1 FN + 1 FP |

İlk üç FP (ext-007, 031, 055) etiket eksiğiyse precision 213/225 = 0,947 olurdu.

Kural çatışması (etiket olgusal olarak savunulabilir): ext-018 `webhooks.cjs:24,25` (CONVENTIONS `UNRESOLVED` der), ext-020 `auth.js:14` (`argon2.verify` çözülemez etiketlenmiş; CONVENTIONS `Argon2` der).

Örnekler ya da yarılar arası tutarsızlık:

- bcrypt primitive'i ext-001/020/021/026'da `hash`, ext-057/059'da `kdf`.
- `createSign` adı `SHA-256` (ext-003, 018, 030) ya da `RSA-SHA256` (ext-058).
- `tweetnacl.box`: `ae` (ext-009) ya da `pke` (ext-047).
- `randomUUID` adı `UUIDv4/CSPRNG` (ext-001) ya da `UUIDv4` (ext-033, 038).
- TLS etiket derinliği farklı: ext-013:17 dört etiket; ext-035:15, ext-036 `mtls-client.cjs:5`, ext-038:9 ayarlı takımları atlıyor, ext-025:19 etiketliyor.
- RSA `publicEncrypt/privateDecrypt` padding ext-016'da null, ext-059'da OAEP.
- API yazımı: `libsodium.*` / `libsodium-wrappers.*`, `@noble/hashes.x` / `@noble/hashes/x.x`.
- RSA/Ed25519 anahtar üretiminde primitive `other` ya da `signature` (ext-002, 006, 016, 018, 040).

## Sonraki kullanım

Bu korpusun ilk ölçümüdür. Tarayıcı bu dosyaya, döküme ya da korpusa bakılarak düzeltilirse sonraki ölçümler "ikinci kullanım" diye işaretlenmelidir. `olcum-heldout.md`'deki kural geçerli: düzelten ajan yalnız toplam metrikleri alır.
