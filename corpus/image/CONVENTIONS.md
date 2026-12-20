# Konteyner imajı korpusu: sözleşme

Düzen, ayrılmış küme kuralı, demet ve sayım: `corpus/keyfiles/CONVENTIONS.md` bölüm 1–3. Katman içindeki anahtar, sertifika ve kaplar aynı dosyanın 4–7. bölümlerine uyar. Burada yalnız imaja özgü olanlar vardır.

Tarayıcı `Input.Archive` alır: `docker save` tar'ı (`manifest.json`), OCI tar'ı ya da OCI düzeni klasörü. Katmanlar düz ya da gzip'tir.

## Konum

- `<imaj>!/<yol>`; yol başında `/` olmadan yazılır (`app.tar!/etc/ssl/cert.pem`). **[okuma I1]** `<imaj>` kısmının dosya adı mı, etiket mi olduğu planda yazmaz; ölçülmez. `!/` bulunması zorunludur. PEM satırı dosya içindeki satırdır.

## Ne sayılır

- Whiteout'lar uygulandıktan sonra imajda kalan dosyalar. Üst katmanda değiştirilen dosyanın yalnız üst hali sayılır. Sembolik bağ izlenmez.
- **Silinmiş özel anahtar**: alt katmanda kalan, üst katmanda `.wh.<ad>`, silinen üst klasör ya da `.wh..wh..opq` ile gizlenen özel anahtar, ilk yoluyla beklenir ve `deleted` işaretlidir; algoritması da beklenir. **[okuma I2]** İşaret bileşen özelliği `pqtrail:layer.deleted=true` ya da occurrence'ın `additionalContext` metninde `pqtrail:layer.deleted=true` olabilir. Bir occurrence'ta işaret varsa o bileşen için yalnız occurrence işaretlerine bakılır; aynı bileşende hem silinmiş hem duran anahtar varsa ayırmanın tek yolu budur. Algoritma bileşeninde işaret ölçülmez.
- **[okuma I3]** Silinmiş sertifika ve açık anahtar raporlanmaz; plan yalnız özel anahtarı sayar. Üzerine yazılmış (silinmemiş) özel anahtar planda tanımsızdır, korpusta yoktur.
- **Kütüphaneler**: dpkg (`var/lib/dpkg/status`) ve apk (`lib/apk/db/installed`) veritabanındaki kripto paketleri, `library` bileşeni. **[okuma I4]** `name` veritabanındaki paket adı (`libssl3`), `version` tam paket sürümüdür; konum ölçülmez. Korpusta kripto sayılan paketler: `libssl3`, `libcrypto3`, `libgnutls30`, `libgcrypt20`. `openssl` komut satırı paketi, `libnettle`, NSS ve distroless `status.d` gibi tartışmalı durumlar korpusta yoktur.
- Kurulu olmayan paket (`deinstall ok config-files`) ve alt katmandaki eski veritabanı sayılmaz. Sürümden algoritma çıkarılmaz; çıkarılan algoritma FP'dir.

## Düşmanca arşivler

- Özeti tutmayan katmanın içeriği raporlanmaz; kesik arşiv ve `../` içeren girdi varlık üretmez. **[okuma I5]** Plan hatayla durma ile atlayıp sürme arasında seçim yapmaz: ikisi de kabul edilir (`allowError`). `../` içeren arşivdeki zararsız dosyalar `unscored`.
- Açılmış boyut ve oran sınırlarının değeri planda yok; sıkıştırma bombası bu korpusta değil, tarayıcının kendi testlerindedir.
