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

## Uygulama notu (2026-12)

Denetim bulgusu İ1-01 üzerine karar günü kuralı daraltıldı. Yukarıdaki karar 1'de T "en yenisi" diye yazılıdır; paketteki kararlar için artık aşağıdaki kural geçerlidir.

- **T = en erken güvenilen tanık imzası.** Paket checkpoint'i üzerindeki, doğrulayanın güvendiği tanık anahtarlarına ait geçerli imzaların en erkenidir. CLI ve WASM'da güven `--witness` ya da isteğin tanık listesidir; sunucu içe aktarımında güven dosyasının `timeSources` listesidir. Sonradan eklenen imza T'yi değiştirmez.
- Raporun `evidenceTime` alanını günlük anahtarının sahibi yazar. T'den sonra olamaz (`evidence time after witness time`) ve T'den en çok `--max-evidence-skew` kadar önce olabilir (`evidence time older than max skew`). Varsayılan 1 saattir; WASM ve sunucu aynı varsayılanı kullanır.
- Karar günü T'nin UTC günüdür. Güvenilen tanık imzası yoksa karar taşıyan paket `decision time not witnessed` ile düşer. Karar taşımayan paketler etkilenmez.
- `scan`, rapor zamanı ile T arasında bir kararın durumu değişirse çıktı yazmaz ve sıfırdan farklı kodla biter. Tarama yeniden çalıştırılır. İmzalanan yapraklar günlükte kalır; günlük yalnız ekleme alır.
- En yeni tanık zamanı (`Verified.Time`) checkpoint'in güncelliğini gösterir ve `--max-age` için kullanılmaya devam eder.
- **Tüketilmiş eylem (24.12.2026, Burak'ın kararı).** Tüketilmiş bir eylem kararı T'de değil, tüketim anında (T_c) yargılanır: onay T_c'de geçerliyse sonradan dolan süre kararı düşürmez. T_c, tüketim kaydını içeren ve pakette bulunan checkpoint'ler üzerindeki en erken güvenilen tanık imzasıdır. Sunucu günlüğe yazdığı her karardan sonra ve açılırken günlüğü tanığa imzalatır ve checkpoint'i `<log>/witnessed/` altında saklar; `scan` onu v0.3 paketin isteğe bağlı `entry_checkpoints` alanına koyar. Saklanan checkpoint yoksa T_c = T'dir. Hiç güvenilen imza yoksa sonuç `consumption time not witnessed` ile düşer. T_c bir üst sınırdır: tüketim daha önce yazılmış olabilir. Yalnız günlükte tüketimden önce duran onaylar sayılır; sonradan verilen onay, tarihler uysa da tüketimi onaylamaz. `scan` tek `--witness` aldığı için yalnız o tanığın sakladığı checkpoint'leri kullanır. İptal kuralı değişmez; paketteki geçerli iptal kararı `revoked` yapar.
