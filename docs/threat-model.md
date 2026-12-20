# Tehdit modeli (F1 kapsamı; F4-1 eki sonda)

Tarih: 15.12.2026. Kapsam: `pqtrail scan` ve `pqtrail verify` CLI'si, yerel dosya tabanlı anahtarlar, yerel Tessera POSIX günlüğü. Sunucu, UI ve ağ taraması F1 dışında.

## Varlıklar

| # | Varlık | Neden değerli |
|---|---|---|
| V1 | İmza anahtarları (Ed25519, ML-DSA-65, checkpoint not anahtarı) | Sahte kanıt üretmeye yeter |
| V2 | CBOM | Envanterin doğruluğu; eksik varlık = görünmeyen risk |
| V3 | Politika paketi ve sürümü | Değerlendirmenin anlamını belirler |
| V4 | Değerlendirme sonucu ve rapor | Denetçiye sunulan karar |
| V5 | Günlük (tiles + checkpoint) | Kanıtın sonradan silinmediğinin tek dayanağı |
| V6 | Tarayan makine | Taranan kodun eriştiği ortam |

## Güven sınırları

- **G1 Taranan repo → tarayıcı.** Repo içeriği güvenilmez girdi.
- **G2 Tarayıcı (Node) → Go çekirdeği.** JSON sözleşmesi; Go tarafı şemaya karşı doğrular.
- **G3 Politika dizini → OPA.** Politika dosyaları yerel ama hash'lenir; sonuçta hash yer alır.
- **G4 Kanıt üreticisi → doğrulayıcı.** Doğrulayıcı yalnız bundle, günlük ve güvenilen açık anahtarlara güvenir; üreticiye değil. Düz `verify` imzalı bulgu sayılarını değerlendirme dosyasıyla karşılaştırır; değerlendirmenin ve rapor metninin gerçekten CBOM'dan çıktığını yalnız `--reevaluate` gösterir.

## Saldırgan modelleri

### S1 Kötü niyetli taranan repo
Amaç: tarayan makinede kod çalıştırmak, tarayıcıyı çökertmek/kilitlemek, kriptoyu gizlemek.
- Önlem: repo kodu asla çalıştırılmaz, `npm install` yapılmaz, yalnız TypeScript ayrıştırıcısı ile okunur. Sembolik bağlar repo kökü dışına izlenmez. Dosya boyutu ve dosya sayısı üst sınırı, tarama zaman aşımı. Go tarafı tarayıcı çıktısını şema + boyut sınırıyla doğrular. Parser'lar fuzz edilir.
- Kalan risk: dinamik (`eval`, hesaplanan modül adı) kullanım statik olarak görülemez; `unresolved` olarak raporlanır ya da hiç görülmez. Rapor "ölçüm sınırları" bölümünde bunu yazar. TypeScript derleyicisindeki bir hata (ör. patolojik girdide aşırı bellek) kalır.
- Kalan risk (kritiklik): bağlam dosyası verilmezse tarayıcının yola dayalı test işareti kullanılır; hedef repo `test/`, `*.spec.*` gibi adlarla kendi kritikliğini `none` yapabilir. Rapor bu kullanımları "Test code by path" bölümünde listeler. Bağlam dosyası verildiğinde işaret yalnız operatör `"testCode": "none"` yazarsa etkilidir. TR-02102-1 bulguları kritiklikten etkilenmez.
- Kalan risk (commit): hedefin `.git` dosyası hedef dışındaki bir repoyu gösterebilir; `scan` bunu stderr'de bildirir, imzalı ifadede ayrıca yazmaz.

### S2 Kurcalanmış günlük
Amaç: bir kaydı silmek, değiştirmek ya da farklı kişilere farklı günlük göstermek (split view).
- Önlem: her zarf için dahil etme kanıtı bundle'da; checkpoint imzalı; doğrulayıcı kaydın hash'ini kendisi hesaplar ve kanıtı checkpoint köküne karşı doğrular. Kayıt çıkarılırsa ya da tile değişirse kanıt tutmaz.
- Kalan risk: F1'de tanık (witness) yok ve tutarlılık kanıtı yalnız aynı makinede saklanan eski checkpoint varsa yapılabilir; split view tek başına F1'de tespit edilemez. Denetçi günlüğü ve güvenilen açık anahtarları bundle'dan ayrı bir kanaldan almalıdır; üçü birden aynı kişiden gelirse doğrulama yalnız iç tutarlılığı gösterir. Checkpoint imzası yalnız Ed25519 (ADR 0007).

### S3 Sızdırılmış imza anahtarı
Amaç: geçerli görünen sahte kanıt üretmek.
- Önlem: hibrit imza AND mantığıyla; tek bir anahtarın sızması yetmez, ikisi de gerekir (aynı dosya sisteminde durduklarından fiilen birlikte sızabilirler). Anahtar dosyaları 0600, `.gitignore`'da, çıktıya ve log'a yazılmaz. Günlük, sızma sonrası üretilen kayıtları en azından görünür kılar.
- Kalan risk: F1'de iptal (revocation), anahtar rotasyonu, HSM/PKCS#11 yok (A5). Anahtarlar aynı makinede aynı kullanıcıyla korunuyor.

### S4 Politika sürümü sahteciliği
Amaç: daha gevşek bir politikayla değerlendirip sonucu `tr-02102-1@2026-01` diye sunmak.
- Önlem: değerlendirme ifadesi politika paketinin içerik hash'ini (tüm `.rego` ve veri dosyalarının JCS manifest hash'i) ve OPA motor sürümünü taşır. `verify --reevaluate` verilen politika paketinin hash'ini kontrol eder, değerlendirmeyi yeniden çalıştırır ve sonuç hash'ini karşılaştırır.
- Kalan risk: "tr-02102-1@2026-01 = şu hash" eşlemesi F1'de yayımlanmış, imzalı bir kayıtta değil; denetçi beklenen hash'i ayrı bir kanaldan bilmeli. Kuralların BSI metnini doğru yansıtması insan incelemesine bağlı.

### S5 Tarayıcı çıktısının değiştirilmesi (G2)
- Önlem: CBOM imzalanmadan önce Go tarafında şema doğrulaması; CBOM hash'i JCS üzerinden alınır ve `cbom` ifadesinin konusudur.
- Kalan risk: aynı makinede tarayıcı ikilisini değiştiren saldırgan (yerel yetkili) doğru görünen eksik CBOM üretebilir. Tekrarlanabilir tarama (aynı commit → aynı CBOM hash'i) bunu üçüncü tarafça tespit edilebilir kılar.

## F1 dışı (bilinçli)
Ağ taraması ve tedarik zinciri imzası (cosign/SLSA) sonraki fazlardadır. Dört göz, sunucu ve kullanıcı kimliği F4 ekindedir. UI yoktur.

## F4-1 eki: tanık ve hibrit checkpoint (17.12.2026, ADR 0010)

Yukarıdaki "tanık yok" ve "checkpoint yalnız Ed25519" satırları F4 öncesi `v0.1` paketler için geçerlidir.

- Varlık: tanık anahtarı ve durum dosyası. Sızarsa ya da durum geri alınırsa sahte zaman ve split view mümkün olur.
- S2 önlemi: güvenilen tanık, tutarsız (çatallanmış ya da geri alınmış) günlüğü imzalamaz; checkpoint Ed25519 **ve** ML-DSA-65 ister; fazladan imza satırı reddedilir.
- Kalan risk: tanık imzası yalnız Ed25519; tek tanık; tanığın bağımsızlığı kurulum koşulu; tanık verilmeden yapılan doğrulama zaman göstermez.
- Kalan risk: `--allow-legacy` açıkken eski biçime indirilmiş bir paket F3 düzeyinde korunur.

## F4 eki: sunucu, onay ve çevrimdışı paket (18.12.2026)

F1'in "dört göz ve çok kiracılı sunucu yok" satırı F4 ile bitti. UI hâlâ yoktur.

- Dört ifade (talep, onay, tüketim, iptal) aynı günlüğe yazılır. Yazım sırası pending satırının commit'i, append, sonra kalıcı satırdır. Tüketim `consumption_pending`, diğer üçü `statement_pending` kullanır. Append ile kalıcı commit arasında süreç düşerse uzlaştırma, yaprak günlükteyse satırı tamamlar, değilse pending'i siler. Bu pencerede ikinci bir yazıcı aynı yaprağı yeniden append etmez.
- Tek kullanım yalnız sunucunun veritabanı kilidindedir. Çevrimdışı doğrulayıcı bir tüketimin ikinci kez kullanıldığını göremez. Paketin checkpoint'inden sonra günlüğe giren iptal, o paketin imzalı raporunu değiştirmez. İptali görmek için iptalin karar olarak girdiği yeni bir paket gerekir.
- Onayları insanlar imzalar. Sunucu tüketimi günlük anahtarıyla imzalar. Ele geçirilmiş bir sunucu append'i reddedebilir. Onaylayan özel anahtarlar sunucuda durmadığı için sunucu onay zarfı üretemez.
- Kanıt zamanı tanık kosignature'ıdır. `--server` talep tarihi bu zamanın UTC günüdür. Tanık politikası güven dosyasındaki `timeSources` listesidir: sayı 1, listedeki hiçbir anahtar tek başına zorunlu değildir, liste dışındaki imza sayılmaz (ADR 0010). Tanık imzası yalnız Ed25519'dur.
- Sunucu yapılandırmasında güven kökü doluysa, karar zinciri taşımayan bir tarama paketi reddedilir. Kök boşsa karar taşıyan paket reddedilir. İkisi aynı kök alanıyla birlikte yüklenmez.
- Konumu hashlenemeyen bulgu CBOM'da damgasız kalır ve envanter kimliği almaz. İmzalı değerlendirmede durur. Bozuk özet taramayı düşürür.
- F4-5 eki durur: süper kullanıcı `session_replication_role=replica` ve `TRUNCATE` ile satır tetikleyicisini atlar. `pqtrail_app` ikisini de yapamaz.

## F4-5 eki: geçmiş tabloları ve süper kullanıcı (18.12.2026)

Geçmiş tablolarındaki tetikleyiciler `BEFORE UPDATE OR DELETE` ve origin etkin (`tgenabled=O`). Süper kullanıcı `session_replication_role=replica` ile bu tetikleyicileri atlayabilir. `TRUNCATE` satır tetikleyicisini çalıştırmaz. `pqtrail_app` rolünün `TRUNCATE` yetkisi yoktur ve bu rol `session_replication_role` parametresini ayarlayamaz. Kalan risk süper kullanıcıdadır; uygulama rolünde bir açık değildir.
