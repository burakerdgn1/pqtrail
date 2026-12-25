# ADR 0009: Risk kabulü ve eylem onayı

Durum: kabul edildi, F4'te uygulandı. Tarih: 17.12.2026. Durum güncellemesi: 23.12.2026. Zaman kaynağı ADR 0010 ile kararlaştırıldı. Açık bulgular public dışı denetim notundadır.

## Bağlam

Bir bulgu düzeltilmeyip kabul edilirse ya da bir eylem onaya bağlanırsa, denetçi kimin, neyi, hangi koşulda onayladığını çevrimdışı doğrulayabilmelidir. Bir onay başka bir bulguya ya da başka bir eyleme sessizce taşınmamalıdır.

## Karar

### 1. İki onay türü

- **Risk kabulü:** Süresi boyunca ve bulgu parmak izi değişmedikçe her taramada geçerlidir.
- **Eylem onayı:** Tek kullanımlıktır; günlükte tüketilir, ikinci kullanım reddedilir.

**Gerekçe:** Risk kabulü süren bir durumu, eylem onayı tek bir işlemi kapsar.
**Reddedilen:** Her onayı tek kullanımlık yapmak, değişmeyen bulgu için her taramada yeni imza istetirdi.

### 2. Bulgu parmak izi

Parmak izi şunların kanonik (RFC 8785) özetidir: varlık bom-ref, kural kimliği, kuralın içerik hash'i ve konumlar (dosya yolu + normalleştirilmiş kod parçasının hash'i). Satır numarası ve politika paketinin tamamı girmez.

**Gerekçe:** Onay, kod ya da uygulanan kural değiştiğinde düşmeli, satır kaymasında ya da ilgisiz bir kural güncellemesinde düşmemelidir.
**Reddedilen:** Politika paketinin adı, sürümü, özeti ve satır numaralarını özete katmak, ilgisiz her değişiklikte onayları toplu düşürürdü.

### 3. Onaylayıcı güven dosyası

İmzalı bir dosyadır: kimlikler, anahtarları ve her birinin hangi önem derecesini onaylayabileceği. Kritik bulgular iki onaylayıcı ister. Güven dosyasını değiştirmek de dört göz ister. Talep eden, kendi talebini onaylayamaz; onaylayıcılar farklı kimlikler ve farklı anahtarlardır.

**Gerekçe:** Doğrulayıcı, imzanın geçerli olduğunu değil, yetkili kişiye ait olduğunu da çevrimdışı gösterebilmelidir.
**Reddedilen:** Geçerli imzası olan herkesi onaylayıcı saymak ya da listeyi tek kişiye değiştirtmek, bir kişinin kendine yetki vermesine izin verirdi.

### 4. Geri çekme

Onay süresi dolmadan iptal edilebilir. İptal, günlüğe ayrı bir ifade olarak yazılır.

**Gerekçe:** Günlük yalnız ekleme kabul eder ve onayın ne zamandan ne zamana geçerli olduğu görünür kalmalıdır.
**Reddedilen:** Onay kaydını silmek ya da değiştirmek, günlüğün kanıt değerini bozardı.

### 5. Süre

Her onayın bitiş tarihi vardır. Düzenleyici son tarihi olan bulgularda bu tarih aşılamaz; son tarihi olmayanlarda varsayılan üst sınır 90 gündür (ayarlanabilir). Süre, yerel saate göre değil, günlük checkpoint zamanına göre kontrol edilir.

**Gerekçe:** Süresiz kabul unutulur; yerel saat ise geri alınarak süresi dolmuş onay canlandırılabilir.
**Reddedilen:** Makine saatine ya da `--date` değerine güvenmek, sonucu taramayı çalıştırana bırakırdı.

**Ön koşul:** Bugünkü checkpoint (C2SP signed-note; ADR 0007) zaman taşımaz ve ayrıştırıcımız ek satırı reddeder. F4'te bu karar uygulanmadan önce imzalı bir zaman kaynağı eklenmelidir.

## Kanıt ve görünürlük

- Talep, onay, kullanım ve iptal ayrı in-toto ifadeleridir; DSSE ile Ed25519 ve ML-DSA-65 imzalanır ve aynı şeffaflık günlüğüne yazılır.
- Kabul edilen bulgu rapordan silinmez; "kabul edildi" diye, onay kaydına atıfla gösterilir.

## Sonuçlar

- Kod parçası, kuralın içeriği, dosya yolu ya da bom-ref değişirse yeni onay gerekir; dosya taşımak da buna dahildir.
- Tek kullanım günlük ve sunucu durumu ister; tek başına CLI bunu zorlayamaz.
- Çevrimdışı doğrulayıcı, elindeki checkpoint'ten sonra yazılan bir iptali göremez.

## Açık noktalar (F4'te karar verilecek)

- **Zaman kaynağı:** Adaylar, zaman damgalı tanık imzası (C2SP tlog-cosignature) ya da RFC 3161 zaman damgasıdır. Günlük anahtarını tutanın kendi yazdığı zaman, yerel saatten daha güvenilir değildir.
- **Önem derecesi değişimi:** Önem derecesi parmak izinde yoktur. Kural içeriği aynı kalıp derece yükselirse (ör. tarih geçince), onaylayıcı yetkisi ve sayısı güncel dereceye göre yeniden denetlenmelidir.
- **Kural içerik hash'inin kapsamı:** Kuralın kullandığı ortak Rego yardımcıları ve veriler dahil edilmezse davranış değişikliği onayı düşürmez.
- **Aynı kod parçasının tekrarı:** Konumlar küme değil çoklu küme olarak özetlenmelidir; yoksa aynı dosyaya eklenen özdeş bir kullanım eski onayın altına girer.
- **İlk güven dosyası:** Doğrulayıcının ilk sürüme neye dayanarak güveneceği belirlenmelidir.
