# ADR 0010: İmzalı zaman kaynağı ve hibrit checkpoint

Durum: kabul, uygulandı (F4-1). Tarih: 17.12.2026. ADR 0009'un "süre yerel saate göre değil" ön koşulunu karşılar; ADR 0007'nin "checkpoint yalnız Ed25519" sınırını kaldırır.

## Karar

1. **Zaman = tanık imzası.** C2SP `tlog-cosignature` (`cosignature/v1`, Ed25519) ve C2SP `tlog-witness` `add-checkpoint` protokolü. Kanıt zamanı T, doğrulanan bundle checkpoint'indeki güvenilen tanık imzalarının en yenisidir. RFC 3161 reddedildi (dış ağ bağımlılığı, standart kütüphanede CMS yok); günlüğün kendi yazdığı zaman reddedildi.
2. **Tanık** (`pqtrail witness keygen|serve`, `internal/witness`): ayrı anahtar ve ayrı durum dosyası. Yalnız önceki imzaladığıyla tutarlı checkpoint'i imzalar; zamanı kendi son imzasından geriye gidemez; yeni başı imzayı döndürmeden önce diske yazar. Durum dosyası yoksa `--init` olmadan açılmaz; ikinci süreç dosya kilidiyle reddedilir.
3. **Hibrit checkpoint:** Ed25519 satırına ek ML-DSA-65 satırı. C2SP bu algoritmaya tür baytı atamadığı için ayrılmış `0xff` + `pqtrail/ml-dsa-65/v1` kullanılır; anahtar DSSE ML-DSA anahtarıdır, FIPS 204 bağlamı `pqtrail/checkpoint/v1` iki kullanımı ayırır. Mevcut anahtar dizinleri aynen çalışır.
4. **Bilinmeyen ya da yinelenen imza satırı reddedilir** (tanık sunucusu hariç: protokol bilinmeyen satırın yok sayılmasını ister; imzası yalnız not metnini kapsar).
5. **Güven bant dışı:** doğrulayıcı `--witness witness.vkey` ile verir (F4-2'de güven dosyasının `timeSources` alanı). Tanık verildiyse tanıksız paket reddedilir. Günlüğün kendi anahtarı tanık olarak verilemez. `--max-age` T'yi yerel saatle yalnız reddetme yönünde karşılaştırır.

## Eski (F1–F3) paketler

`pqtrail-bundle/v0.1` varsayılan olarak **reddedilir**; `--allow-legacy` ile doğrulanır, çıktıda `LEGACY v0.1` ve "no trusted time" yazar. v0.1 checkpoint'i tam olarak tek Ed25519 satırı taşır. Yeni paketler `v0.2`'dir. Gerekçe: sürüm alanı imzalı değildir; sessiz kabul, yeni bir paketin PQ satırı silinip eski diye sunulmasına izin verirdi. Sonradan yazılmış (hibrit) bir günlük, eski paketle birlikte doğrulanabilir.

## Sınırlar

- Tanık imzası Ed25519'dur: kuantum saldırgan zamanı ve split view korumasını taklit edebilir (günlük imzasını değil). C2SP yeni kurulumlar için ML-DSA-44 cosignature (tür `0x06`) öneriyor (17.12.2026 metni); eklenmedi.
- Tanığın bağımsız işletilmesi kurulum koşuludur; kod doğrulayamaz. Aynı kişi işletiyorsa T kendi beyanıdır.
- Tek tanık; çoğunluk (quorum) yok. Protokolün `sign-subtree` ve izleme (GET) uçları yok.
- Tanık isteklerde kimlik doğrulamaz (protokol gereği); yalnız günlük imzalarını denetler. Varsayılan dinleme 127.0.0.1.
- T'den sonraki iptal ya da kayıt çevrimdışı görülemez.
- Durum dosyasını silip `--init` ile başlatmak ya da eski kopyayı geri koymak tanığın korumasını sıfırlar; dosya tanık işletenin sorumluluğundadır.
