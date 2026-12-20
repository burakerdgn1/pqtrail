# CBOMkit 2.5.0 yerel koşu — TR-02102-1

Tarih: 19.12.2026. Bu kayıt çalışan CBOMkit 2.5.0 resmi imajına karşı yapılan yerel denemedir. CBOMkit PR açık: https://github.com/cbomkit/cbomkit/pull/467.

İlk koşu aynı gün MD5 ve AES-ECB için `Not Applicable` gördü. Aynı gün yeniden koşuldu: itiraz edilen simetrik algoritma ve özet `quantum-vulnerable` olur; CBOMkit bunu `Not Quantum Safe` (`levelId` 1, uyumsuz) gösterir. CBOMkit 2.5.0'da ayrı bir `non-compliant` etiketi yoktur (`OPAResult.java`).

## Ne çalıştı

- Kaynak: `https://github.com/cbomkit/cbomkit/archive/refs/tags/2.5.0.tar.gz`
- Tarball SHA-256: `5a12e526e2b9db1801bdfa71f0d692716f777a18233817af5f148843937452cd` (önceki `docs/sources/cbomkit-2.5.0` kaydıyla aynı)
- Yama: `git apply docs/upstream/cbomkit-tr-02102-1.patch` çıkarılan 2.5.0 ağacına uygulandı. Beş dosya `docs/upstream/cbomkit/opa/tr_02102_1/` ile bayt bayt aynı.
- Backend: `ghcr.io/cbomkit/cbomkit:2.5.0` index digest `sha256:a1808958b4ca65de90a7d861a17befee82ea077cfc2d30e815040661957eebb6` (linux/arm64 `sha256:c1fe13c643eba0334b84b645f0e7e485833747b3e7dcc4f71d1602998ea1209d`)
- Frontend: `ghcr.io/cbomkit/cbomkit-frontend:2.5.0` index digest `sha256:007635eea7c9987c97827179a16dd7ff4ea456d8979d08083a94635215900822` (linux/arm64 `sha256:68025cd20f4d5ed8d0e881c5dab45797c7e1871bc05599ae0f97954dfc4db81a`)
- Veritabanı: mevcut pin `postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49`. Compose dosyası `postgres:16-alpine` yazar; 17.12 ile Flyway geçti.
- OPA: yerelde kurulu `opa` 1.23.2, yamalı `opa/` ağacı. Compose `openpolicyagent/opa:1.15.1` imajı çekilmedi.
- Backend günlüğü: `CBOMkit 2.5.0` başladı; `Using external compliance service: Open Policy Agent http://host.docker.internal:8181`
- Frontend `GET /` 200 (konteyner 8000). Backend `GET /q/health` 200.
- Örnek CBOM: `internal/policy/testdata/small.cbom.json`
- Zayıflık CBOM: MD5, RSASSA-PKCS1-SHA-1, AES-128-ECB, DES-EDE3-CBC, RC4, RSA-2048, SHA-256

İlk iki API denemesinde konak OPA süreci kabuk kapanınca durmuştu. Yeniden koşuda OPA ayrı süreç olarak açık tutuldu.

## OPA doğrudan yanıt (`/v1/data/policies/tr_02102_1`) — örnek CBOM

- crypto:aes128ecb: quantum-vulnerable / TR02102-1-ECB / critical; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 3.1.1 (Table 3.2), p. 41, 42
- crypto:md5: quantum-vulnerable / TR02102-1-MD5 / critical; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 1.1, 4 (Table 4.1), p. 19, 47
- crypto:mlkem768: quantum-safe / TR02102-1-MLKEM / info; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.1, 2.4, 2.4.3 (Table 2.7), p. 28, 37, 38
- crypto:rsa2048: quantum-vulnerable / TR02102-1-CLASSIC-KA / medium; deadline 2031-12-31; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.1, 2.3 (Table 2.2), 5.3.1, p. 28, 30, 52
- crypto:rsa2048: quantum-vulnerable / TR02102-1-RSA-KEYLEN / high; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.3.2, p. 33
- crypto:sha256: na / TR02102-1-HASH / info; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 4 (Table 4.1), p. 47
- crypto:unresolved: unknown / TR02102-1-UNRESOLVED / medium; deadline none; evaluated as of 2026-12-19; pqtrail policy tr-02102-1 2026-01 section unresolved assets (S1)
- crypto:x25519: quantum-vulnerable / TR02102-1-CLASSIC-KA / medium; deadline 2031-12-31; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.1, 2.3 (Table 2.2), p. 28, 30
- crypto:x25519: quantum-vulnerable / TR02102-1-EC-PARAMS / low; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section B.3 (Table B.3), p. 75

Her bulgunun `value` alanında `section` atfı durur. BSI kuralı `BSI TR-02102-1` belgesini yazar. `TR02102-1-UNRESOLVED` pqtrail ölçüm sınırıdır; bölüm `unresolved assets (S1)`.

## CBOMkit `POST /api/v1/compliance/check?policyIdentifier=tr_02102_1` — örnek CBOM

- complianceServiceName: `Open Policy Agent Compliance Service`
- policyName: `tr_02102_1`
- error: `false`
- globalComplianceStatus: `false`
- findings: 9

- crypto:aes128ecb: Not Quantum Safe — Rule 'TR02102-1-ECB' fired on asset property 'severity'='critical; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 3.1.1 (Table 3.2), p. 41, 42'
- crypto:md5: Not Quantum Safe — Rule 'TR02102-1-MD5' fired on asset property 'severity'='critical; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 1.1, 4 (Table 4.1), p. 19, 47'
- crypto:mlkem768: Quantum Safe — Rule 'TR02102-1-MLKEM' fired on asset property 'severity'='info; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.1, 2.4, 2.4.3 (Table 2.7), p. 28, 37, 38'
- crypto:rsa2048: Not Quantum Safe — Rule 'TR02102-1-CLASSIC-KA' fired on asset property 'severity'='medium; deadline 2031-12-31; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.1, 2.3 (Table 2.2), 5.3.1, p. 28, 30, 52'
- crypto:rsa2048: Not Quantum Safe — Rule 'TR02102-1-RSA-KEYLEN' fired on asset property 'severity'='high; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.3.2, p. 33'
- crypto:sha256: Not Applicable — Rule 'TR02102-1-HASH' fired on asset property 'severity'='info; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 4 (Table 4.1), p. 47'
- crypto:unresolved: Unknown — Rule 'TR02102-1-UNRESOLVED' fired on asset property 'severity'='medium; deadline none; evaluated as of 2026-12-19; pqtrail policy tr-02102-1 2026-01 section unresolved assets (S1)'
- crypto:x25519: Not Quantum Safe — Rule 'TR02102-1-CLASSIC-KA' fired on asset property 'severity'='medium; deadline 2031-12-31; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section 2.1, 2.3 (Table 2.2), p. 28, 30'
- crypto:x25519: Not Quantum Safe — Rule 'TR02102-1-EC-PARAMS' fired on asset property 'severity'='low; deadline none; evaluated as of 2026-12-19; BSI TR-02102-1 2026-01 section B.3 (Table B.3), p. 75'

Beklenen ve görülen:

| bom-ref | CBOMkit düzeyi | Neden |
|---|---|---|
| crypto:rsa2048 | Not Quantum Safe | klasik RSA, 2048 bit TR eşiğinin altında |
| crypto:x25519 | Not Quantum Safe | klasik anahtar anlaşması |
| crypto:mlkem768 | Quantum Safe | ML-KEM-768 |
| crypto:unresolved | Unknown | çözülmemiş varlık |
| crypto:md5, crypto:aes128ecb | Not Quantum Safe | TR itirazı; CBOMkit `quantum-vulnerable` sonucunu uyumsuz sayar |
| crypto:sha256 | Not Applicable | önerilen özet, yalnız info bulgusu |

`globalComplianceStatus` false.

## Zayıflık CBOM, `policyIdentifier=tr_02102_1`

- error: `false`
- globalComplianceStatus: `false`
- findings: 11

- crypto:3des: Not Quantum Safe — Rule 'TR02102-1-DES' … section 3.1 (Table 3.1), p. 40, 41
- crypto:aes128ecb: Not Quantum Safe — Rule 'TR02102-1-ECB' … section 3.1.1 (Table 3.2), p. 41, 42
- crypto:md5: Not Quantum Safe — Rule 'TR02102-1-MD5' … section 1.1, 4 (Table 4.1), p. 19, 47
- crypto:rc4: Not Quantum Safe — Rule 'TR02102-1-RC4' … section 3.2, p. 44
- crypto:rsa2048: Not Quantum Safe — Rule 'TR02102-1-CLASSIC-KA' … section 2.1, 2.3 (Table 2.2), 5.3.1, p. 28, 30, 52
- crypto:rsa2048: Not Quantum Safe — Rule 'TR02102-1-RSA-KEYLEN' … section 2.3.2, p. 33
- crypto:sha1sig: Not Quantum Safe — Rule 'TR02102-1-CLASSIC-SIG' … section 2.1, 5.3, p. 28, 52
- crypto:sha1sig: Not Quantum Safe — Rule 'TR02102-1-KEYLEN-UNKNOWN' … section 2.3.2, 2.3.5, 5.3.1, 5.3.2, p. 33, 36, 52, 53
- crypto:sha1sig: Not Quantum Safe — Rule 'TR02102-1-RSA-PKCS1V15' … section 1.5, 2.3.2 (Table 2.4), 5.3.1 (Table 5.4), p. 22, 33, 52
- crypto:sha1sig: Not Quantum Safe — Rule 'TR02102-1-SHA1' … section 4 (Remark 4.2), p. 47
- crypto:sha256: Not Applicable — Rule 'TR02102-1-HASH' … section 4 (Table 4.1), p. 47

MD5, SHA-1 imzası, AES-ECB, 3DES, RC4 ve kısa RSA `Not Applicable` değildir.

## Aynı örnek CBOM, yerleşik `quantum_safe`

- complianceServiceName: `Open Policy Agent Compliance Service`
- error: `false`
- globalComplianceStatus: `false`
- findings: 10

- crypto:aes128ecb: Not Applicable — Rule 'symmetric_na' fired on asset property 'algorithmProperties.primitive'='block-cipher'
- crypto:md5: Not Applicable — Rule 'symmetric_na' fired on asset property 'algorithmProperties.primitive'='hash'
- crypto:mlkem768: Not Quantum Safe — Rule 'asymmetric_quantum_safe' fired on asset property 'name'='ML-KEM-768'
- crypto:mlkem768: Quantum Safe — Rule 'nist_qs_level' fired on asset property 'nistQuantumSecurityLevel'='3'
- crypto:rsa2048: Not Quantum Safe — Rule 'asymmetric_quantum_safe' fired on asset property 'name'='RSA-2048'
- crypto:rsa2048: Not Quantum Safe — Rule 'nist_qs_level' fired on asset property 'nistQuantumSecurityLevel'='0'
- crypto:sha256: Not Applicable — Rule 'symmetric_na' fired on asset property 'algorithmProperties.primitive'='hash'
- crypto:unresolved: Not Applicable — Rule 'symmetric_na' fired on asset property 'algorithmProperties.primitive'='hash'
- crypto:x25519: Not Quantum Safe — Rule 'asymmetric_quantum_safe' fired on asset property 'name'='X25519'
- crypto:x25519: Not Quantum Safe — Rule 'nist_qs_level' fired on asset property 'nistQuantumSecurityLevel'='0'

`quantum_safe` ML-KEM-768 için hem `asymmetric_quantum_safe` (ad listede yok, Not Quantum Safe) hem `nist_qs_level` (seviye 3, Quantum Safe) üretti. TR-02102-1 paketi aynı varlık için `TR02102-1-MLKEM` ve Quantum Safe yazdı. Bu karşılaştırma tek örnektir; tarayıcı ölçümü değildir.

## Sınırlar

- Tarama, Git çözümleme ve CBOMkit tarayıcıları çalıştırılmadı. Yalnız yüklenen CBOM uyum kontrolü denendi.
- Değerlendirme tarihi pakette `2026-12-19` olarak sabittir.
- CBOMkit etiketi `Not Quantum Safe` yazar; MD5 kuantum kırılması değildir. Dört sonuçlu arayüzde uyumsuzluk bu etikete düşer.
- BSI bu politikayı incelemedi.
- CBOMkit PR açık: https://github.com/cbomkit/cbomkit/pull/467. 20.12.2026 bakımcı yanıtı: taban `2.x`. Replay yapıldı.
