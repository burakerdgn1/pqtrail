# TLS korpusu: sözleşme

Düzen, ayrılmış küme kuralı, demet ve sayım: `corpus/keyfiles/CONVENTIONS.md` bölüm 1–3 (o klasörün de yalnız `heldout/` kısmı yasaktır). Burada yalnız TLS'e özgü olanlar vardır.

Sunucular `internal/measure` tarafından 127.0.0.1 üzerinde, rastgele portta, süreç içinde açılır (R7). Tarayıcı `Input.Targets` hedeflerini izinli liste olarak alır.

## Konum

- **[okuma T1]** Occurrence konumu `<host>:<port>`, izin listesinde yazdığı gibi (`127.0.0.1:50123`); şema öneki yok, satır yok. Araç bunu `server:<ad>` biçimine çevirir.

## Ne sayılır

- **Protokol**: sunucunun kabul ettiği her TLS sürümü için bir `protocol` varlığı; `protocolProperties.type` = `tls`, `version` = `1.0` | `1.1` | `1.2` | `1.3`. **[okuma T2]** Plan varlığın adını vermez; ad ölçülmez. Sürüm başına bir varlık beklenir, çünkü şemadaki `version` tekildir.
- **Şifre takımları**: o varlığın `cipherSuites[].name` alanı, IANA adıyla. TLS 1.0–1.2 için sunucunun kabul ettiği ve Go'nun sunabildiği **tüm** takımlar beklenir. **[okuma T3]** TLS 1.3'te Go istemcisi takım seçtirmez: yalnız uzlaşılan takım (`TLS_AES_128_GCM_SHA256`, AES donanımı olan makinede) beklenir.
- **Grup**: uzlaşılan grup bir `algorithm` bileşenidir: `X25519`, `ECDH-P-256`, `ECDH-P-384`, `ECDH-P-521` (`key-agree`) ya da melez grubun IANA adı (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`). **[okuma T4]** Melez grubun primitive değeri planda yok (`kem` ve `combiner` ikisi de savunulabilir); ölçülmez. RSA anahtar taşımada grup yoktur.
- **[okuma T5]** Her sunucuda tek grup açıktır; birden çok grubun nasıl raporlanacağı planda yazmadığı için ölçülmez.
- **Sertifikalar**: sunucunun gönderdiği zincirdeki her sertifika, `corpus/keyfiles` kurallarıyla (sertifika + imza algoritması + anahtar algoritması). Güvenilmeyen ya da süresi dolmuş zincir de sayılır. Aynı sertifika birkaç el sıkışmada görülse de bir kez sayılır.
- **[okuma T6]** Plan çıktıyı protokol, grup ve sertifika olarak sayar; şifre takımından türetilen simetrik algoritma, hash, MAC, KDF ve aile adları (`ECDH`, `ECDSA`, `RSASSA-PKCS1`, `RSA`) `unscored`.

## Reddedilen el sıkışma

- Kapalı port, hemen kapanan bağlantı, HTTP yanıtı, TLS alert: varlık yok, hata da yok; hedef `pqtrail:tls.skipped.*` içinde `<host>:<port>` olarak geçer (`skipListed`). **[okuma T7]** Plan bunu dosyalar için söyler; hedeflere de uygulanır. Bir hedefin düşmesi diğerlerini etkilemez.
- İstemci sertifikası isteyen sunucu: sürüm, grup ve sunucu sertifikası el sıkışmada görünür, dolayısıyla beklenir.
- `serverName` verilmişse SNI olarak gönderilir.
