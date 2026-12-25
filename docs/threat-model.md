# Tehdit modeli

Tarih: 15.12.2026; canlı durum 21.12.2026. F1 kapsamı `pqtrail scan` ve `pqtrail verify` CLI'si, yerel dosya tabanlı anahtarlar ve yerel Tessera POSIX günlüğüydü. Bugün sunucu, onay akışı ve UI vardır. UI ayrıntısı: `docs/notes/f5-rapor.md`. Ağ taraması yalnız izin listesindeki hedeflere yapılır.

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
Ağ taraması F3'te izin listesiyle geldi. Tedarik zinciri imzası (cosign) yerel anahtarla vardır; Rekor yüklemesi yoktur. Dört göz, sunucu ve kullanıcı kimliği F4 ekindedir. UI vardır; ayrıntı `docs/notes/f5-rapor.md`.

## F4-1 eki: tanık ve hibrit checkpoint (17.12.2026, ADR 0010)

Yukarıdaki "tanık yok" ve "checkpoint yalnız Ed25519" satırları F4 öncesi `v0.1` paketler için geçerlidir.

- Varlık: tanık anahtarı ve durum dosyası. Sızarsa ya da durum geri alınırsa sahte zaman ve split view mümkün olur.
- S2 önlemi: güvenilen tanık, tutarsız (çatallanmış ya da geri alınmış) günlüğü imzalamaz; checkpoint Ed25519 **ve** ML-DSA-65 ister; fazladan imza satırı reddedilir.
- Kalan risk: tanık imzası yalnız Ed25519; tek tanık; tanığın bağımsızlığı kurulum koşulu; tanık verilmeden yapılan doğrulama zaman göstermez ve karar taşıyan paketi kabul etmez.
- Kalan risk: karar günü en erken güvenilen tanık imzasıdır. Tanığı da işleten ya da ele geçiren günlük sahibi günü seçebilir. Rapor zamanı ile T arasında `--max-evidence-skew` (varsayılan 1 saat) kadar pay kalır; bu pay yalnız raporun yazdığı zamanı etkiler, karar gününü etkilemez.
- Tüketilmiş eylemin günü, tüketimi içeren ve pakete konan en erken tanık imzasından gelir (`entry_checkpoints`). Bu checkpoint paketinki gibi denetlenir: iki günlük imzası, güvenilen tanık, tüketimin içerme kanıtı ve günlükle tutarlılık. Günlük sahibi bu yolla tüketimi olduğundan erken gösteremez; checkpoint'i saklamaz ya da silerse gün geç çıkar ve karar en çok gereksiz yere düşer.
- Tüketimden sonra verilen onay sayılmaz: onayın günlük dizini tüketiminkinden küçük olmalıdır. İki dizini de paketin içerme kanıtları gösterir.
- CLI `scan` ve `verify`, paketteki her eylem talebi için günlüğü paketin checkpoint'ine kadar tarar. İlk tüketim yeterli onaydan önceyse karar `consumed before approval` (paketteki onaylar sayılır; günlükte olup pakete konmayan onay da bu hatayı verir), farklı içerikli birden çok tüketim kaydı varsa ya da bir kullanım kimliği iki talepte geçiyorsa `multiple consumptions` ile düşer. Her tüketim, sunucunun imzalarken ürettiği rastgele 128 bitlik bir kullanım kimliği (`useID`) taşır; ikinci kullanımın kimliği başkadır ve karar düşer. Aynı içerik, aynı kimliği taşıyan aynı DSSE yüküdür: bu kayıtlar tek tüketim sayılır (yeniden denenen istek ikinci bir kayıt bırakabilir) ve çıktıya kaç kez yazıldıklarını söyleyen bir not konur. Kaydın imzası sorulmaz: günlük sahibi kendi imzasını bozarak kaydı gizleyemez. DSSE zarfı olarak okunamayan, hiç imza taşımayan, başka bir `payloadType` ya da `predicateType` taşıyan, ifadesi bozuk olan (bilinmeyen ya da yinelenen alan) veya talebin özetini yanlış yazan girdi ise tüketim sayılmaz ve not edilmez; bu, kullanımı günlüğe hiç yazmamakla aynıdır. Dürüst sunucu böyle bir girdi üretmez. Not imzalı raporda yoktur. Tarayıcıdaki doğrulayıcı yalnız paketteki yinelenen kayıtları görür ve sayısını uyarı olarak yazar.
- Kalan risk: kullanım kimliğini günlük sahibinin sunucusu seçer. Dürüst sunucu her imzalamada yenisini üretir ve veritabanı bir onayı bir kez tükettirir. Günlük anahtarını elinde tutan ve hile yapmak isteyen biri ikinci kullanımda ilk kimliği yineleyebilir; kayıt o zaman yeniden deneme gibi görünür ve yalnız not edilir. Kimliğin tahmin edilebilmesi ayrıca bir şey kazandırmaz, çünkü kayıt günlük anahtarıyla imzalanır ve kimlik gizli değildir. Kimlik, sunucunun ikinci bir kullanımı fark etmeden kaydetmesini görünür kılar; sunucunun dürüstlüğünü kanıtlamaz.
- Kalan risk: 25.12.2026'dan önceki kayıtlarda kullanım kimliği yoktur. İkinci kullanım orada yeniden denemeyle aynı yükü üretir. Böyle kayıt geçer; CLI ve tarayıcı `legacy consumption without useID` uyarısını yazar. Günlük sahibi, kimliksiz eski biçimde yeni bir kayıt da yazabilir; uyarı bu yüzden kaydın tarihine bakmadan çıkar.
- Kalan risk: WASM'ın günlüğü yoktur; eylem taşıyan pakette `consumption history not checked: no log` uyarısını yazar. Paketin checkpoint'inden sonraki tüketimi CLI da görmez. Günlüğe hiç yazılmamış bir kullanım hiçbir doğrulayıcıda görünmez.
- Kalan risk: tanık anahtarı değişirse, eski tanığın sakladığı checkpoint'ler `scan` için geçersizdir (tek `--witness`). Eski tüketimler o zaman yeni tanığın sakladığı ilk checkpoint'le, o da yoksa paketin T'siyle, yani olduğundan geç tarihlenir ve süresi dolmuş onayla düşebilir; yanlış kabul olmaz.
- Kalan risk: tanık imzası tüketim için yalnız üst sınırdır. Onay başlamadan önce günlüğe yazılıp sonra imzalanan tüketim, imza günüyle yargılanır.
- Kalan risk: `--allow-legacy` açıkken eski biçime indirilmiş bir paket F3 düzeyinde korunur.

## F4 eki: sunucu, onay ve çevrimdışı paket (18.12.2026)

F1'in "dört göz ve çok kiracılı sunucu yok" satırı F4 ile bitti. UI vardır; ayrıntı `docs/notes/f5-rapor.md`.

- Dört ifade (talep, onay, tüketim, iptal) aynı günlüğe yazılır. Yazım sırası pending satırının commit'i, append, sonra kalıcı satırdır. Tüketim `consumption_pending`, diğer üçü `statement_pending` kullanır. Append ile kalıcı commit arasında süreç düşerse uzlaştırma, yaprak günlükteyse satırı tamamlar, değilse pending'i siler. Bu pencerede ikinci bir yazıcı aynı yaprağı yeniden append etmez. Zaman aşımına uğrayan istek yeniden gönderilirse sunucu bekleyen ilk zarfı tamamlar, imzalar farklı olsa da; günlükte ikinci kayıt oluşmaz. Bir girdiye "günlükte yok" denmeden önce checkpoint'in bütün girdileri kapsaması beklenir; süre dolarsa satır yerinde kalır ve istek hata alır. Açılışta 30 saniye içinde böyle bir checkpoint çıkmazsa ve bekleyen satır varsa sunucu başlamaz.
- Kalan risk: bu koruma tek sunucu süreci içindir. Aynı günlüğe yazan iki sunucu ya da çevrimdışı CLI aynı ifadeyi iki kez yazabilir; iki sunucunun ayrı ayrı imzaladığı tüketimlerin kullanım kimlikleri farklıdır ve karar `multiple consumptions` ile düşer; aynı zarfın iki kez yazılması tek sayılır ve not edilir.
- Tek kullanım yalnız sunucunun veritabanı kilidindedir. Çevrimdışı doğrulayıcı yalnız günlüğe yazılmış, farklı içerikli ikinci tüketimi reddeder; aynı içerikli kaydı not eder. Hiç yazılmamış bir kullanımı ve kimliği bilerek yinelenen bir kaydı göremez. Paketin checkpoint'inden sonra günlüğe giren iptal, o paketin imzalı raporunu değiştirmez. İptali görmek için iptalin karar olarak girdiği yeni bir paket gerekir.
- İptal, paketin checkpoint boyutuna kadar günlükteyse ama pakete konmadıysa CLI `verify` onu günlükte arar ve paketi `revoked in log` ile düşürür (İ1-02). Taranan girdiler checkpoint köküyle yeniden hashlenir; değiştirilen girdi hatadır. Güven dosyasına göre yetkisi yetmediği kanıtlanan iptal sayılmaz; paketteki güven dosyasıyla yargılanamayan iptal (başka güven sürümü, kötü imza) sayılır.
- `migrate apply` eski bir günlük kopyasını kabul etmez: apply anında, güven dosyasının `timeSources` listesindeki her tanıktan günlük başına yeni bir eş imza ister (her biri için bir `--witness` ve bir `--witness-url`). Biri eksikse, yanıt vermezse ya da imzasının saati tutmazsa apply o tanığı adıyla yazarak düşer. İptal, her tanığın imzaladığı checkpoint'e karşı ayrı aranır ve girdiler o checkpoint'in köküne yeniden hashlenir; iki tanık arasında yerine eski kopya konan günlük bu yüzden düşer. Sunucunun yazdığı her karar ve `pqtrail revoke --log` günlüğü tanığa gösterir; tanık gördüğünden kısa ya da onunla tutarsız bir günlüğü imzalamaz. İmza alınamazsa apply `log checkpoint not fresh` ya da `witness unreachable` ile düşer, dosya yazmaz ve onayı harcamaz. `<log>/witnessed/` altındaki imzalar bu denetimde kullanılmaz; yalnız kayıttır ve `scan` tüketimi onlarla tarihler (ADR 0010).
- Kalan risk: bu denetim yalnız tanık kadar korur. Tanığı da işleten ya da ele geçiren, tanığın durum dosyasını silen ya da eski haline döndüren biri eski kopyayı imzalatabilir.
- Kalan risk: tanığın görmediği iptal korunmaz. Tanık o an yanıt vermediyse `revoke` 1 verir, sunucu ise uyarı yazar ve sonraki kayıtta ya da açılışta yeniden dener. Append zaman aşımına uğrarsa girdi günlüğe sonradan girebilir; sunucu bunu uyarıyla bildirir ve günlüğü 10 saniye sonra tanığa bir kez yeniden gösterir. Girdi bundan da geç inerse tanık onu ancak sonraki kayıtta ya da açılışta öğrenir. O ana kadar iptalden önceki kopya geçer. Güven dosyası birden çok tanık listeliyorsa iptali bir tanığın görmüş olması yeter, çünkü apply hepsine sorar; bunun bedeli, bir tanık kapalıyken apply yapılamamasıdır. `revoke` ve sunucu tek `--witness-url` kullanır ve `revoke` diğerleri için uyarı yazar.
- Kalan risk: `--witness-url` ile apply arasına giren biri, eski kopyanın yanındaki saklanmış bir eş imzayı yeniden oynatabilir. Birden çok tanıkta iptali gören her tanığın bağlantısını ele geçirmesi gerekir. Her imzanın saati yerel saatten en çok `--max-age` (varsayılan 5 dakika) sapabildiği için pencere bu kadardır. Uzak tanığa TLS ile bağlanılmalıdır.
- Kalan risk: apply'ın aldığı eş imzadan sonra günlüğe yazılan iptal görülmez.
- Kalan risk: WASM doğrulayıcının günlüğü yoktur. Karar taşıyan paketin sonucuna `revocation not checked: no log` uyarısını yazar; `decision-validity` geçmiş görünse de günlükteki iptal denetlenmemiştir.
- Kalan risk: arayüzde anahtarlar, güven kökü, WASM ve sayfa aynı kaynaktan gelir ve yalnız gömülü demo anahtarları kullanılır. O kaynağı yöneten sonucu da yönetir. Bağımsız doğrulama, ayrı kanaldan alınmış anahtar ve kökle CLI üzerinden yapılır.
- Onayları insanlar imzalar. Sunucu tüketimi günlük anahtarıyla imzalar. Ele geçirilmiş bir sunucu append'i reddedebilir. Onaylayan özel anahtarlar sunucuda durmadığı için sunucu onay zarfı üretemez.
- Kanıt zamanı tanık kosignature'ıdır. `--server` talep tarihi bu zamanın UTC günüdür. Tanık politikası güven dosyasındaki `timeSources` listesidir: sayı 1, listedeki hiçbir anahtar tek başına zorunlu değildir, liste dışındaki imza sayılmaz (ADR 0010). Tanık imzası yalnız Ed25519'dur. Paket doğrulamada karar günü, checkpoint üzerindeki en erken güvenilen kosignature'dır; raporun kendi `evidenceTime` alanı yalnız bu zamanla karşılaştırılır.
- Sunucu yapılandırmasında güven kökü doluysa, karar zinciri taşımayan bir tarama paketi reddedilir. Kök boşsa karar taşıyan paket reddedilir. İkisi aynı kök alanıyla birlikte yüklenmez.
- Konumu hashlenemeyen bulgu CBOM'da damgasız kalır ve envanter kimliği almaz. İmzalı değerlendirmede durur. Bozuk özet taramayı düşürür.
- F4-5 eki durur: süper kullanıcı `session_replication_role=replica` ve `TRUNCATE` ile satır tetikleyicisini atlar. `pqtrail_app` ikisini de yapamaz.

## F4-5 eki: geçmiş tabloları ve süper kullanıcı (18.12.2026)

Geçmiş tablolarındaki tetikleyiciler `BEFORE UPDATE OR DELETE` ve origin etkin (`tgenabled=O`). Süper kullanıcı `session_replication_role=replica` ile bu tetikleyicileri atlayabilir. `TRUNCATE` satır tetikleyicisini çalıştırmaz. `pqtrail_app` rolünün `TRUNCATE` yetkisi yoktur ve bu rol `session_replication_role` parametresini ayarlayamaz. Kalan risk süper kullanıcıdadır; uygulama rolünde bir açık değildir.
