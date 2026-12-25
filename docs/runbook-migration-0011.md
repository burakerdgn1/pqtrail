# Migration 0011 çakışmada durursa

Bu belge, `pqtrail server migrate` komutunun 0011'de durduğu durum içindir. Ürün kodu bu durumda hiçbir satırı silmez, birleştirmez ya da seçmez.

## Ne olur

0011, bir talebin en fazla bir kez uygulanmış sayılmasını veritabanı kısıtına bağlar (`patch_applies.request_id` tekil olur). Eski satırlar bu kurala uymuyorsa migration hata verir ve kendi işlemini geri alır:

- `request(s) applied more than once`: aynı talebe birden çok uygulama satırı bağlı.
- `request id does not match approval(s)`: satırdaki talep, onayın bağlı olduğu talep değil.
- `has no request id for approval(s)`: satırın talebi yok ve onayından da bulunamadı.

Veritabanı şema 10'da kalır. Yeni sürüm yalnız şema 11'i açar; bu yüzden sunucu ve veritabanı kullanan komutlar `goose version is not 11` ile düşer. Veri değişmemiştir.

## 1. Durumu listele (salt okunur)

Yönetici bağlantısıyla `psql` içinde çalıştırın. İşlem salt okunurdur ve sonunda geri alınır.

```sql
BEGIN TRANSACTION READ ONLY;

-- Uygulanmış şema sürümü: 10 beklenir.
SELECT max(version_id) AS schema_version FROM goose_db_version WHERE is_applied;

-- Kurala uymayan uygulama satırları. Boş request_id, onaydan tamamlanmış sayılır;
-- migration da aynısını yapar.
WITH applied AS (
    SELECT p.approval_id,
           p.request_id AS recorded_request,
           a.request_id AS approval_request,
           COALESCE(NULLIF(p.request_id, ''), a.request_id, '') AS request_id,
           a.approver,
           p.applied_at
    FROM patch_applies p
    LEFT JOIN approvals a ON a.id = p.approval_id
), judged AS (
    SELECT *, count(*) OVER (PARTITION BY request_id) AS applies FROM applied
)
SELECT CASE
           WHEN request_id = '' THEN 'no request id'
           WHEN approval_request <> request_id THEN 'request mismatch'
           ELSE 'applied more than once'
       END AS problem,
       request_id, approval_id, approver, applied_at, recorded_request, approval_request
FROM judged
WHERE request_id = '' OR approval_request <> request_id OR applies > 1
ORDER BY request_id, applied_at, approval_id;

ROLLBACK;
```

Çıktıyı saklayın. Sorgu satır döndürmüyorsa migration başka bir nedenle durmuştur; bu belge o durumu kapsamaz.

## 2. Hangi uygulamanın geçerli sayılacağına insan karar verir

Araç bu seçimi yapmaz ve bir satırı önermez. `applied_at` tek başına ölçüt değildir: ilk satır yarıda kalmış, ikincisi dosyaları gerçekten değiştirmiş olabilir. Karar veren kişi en az şunlara bakar:

- hedef deponun geçmişi: yama kaç kez ve hangi commit'te uygulanmış
- günlükteki talep, onay, tüketim ve varsa iptal ifadeleri
- iki uygulamanın aynı yamayı aynı ağaca mı yazdığı

Karar sahibi Burak'tır.

## 3. Silme yoktur

- Migration ve sunucu hiçbir satırı kendiliğinden silmez.
- `patch_applies` yalnız eklemeye açıktır; `UPDATE` ve `DELETE` tetikleyiciyle reddedilir.
- Tetikleyiciyi kapatıp satır silmek bu belgenin bir adımı değildir. Bunun için ayrı ve yazılı bir karar ile önceden alınmış tam bir yedek gerekir.

Çakışan satırlar durdukça 0011 geçmez. Bugün bunu satır silmeden çözen bir komut yoktur; bu bilinen bir sınırdır. O zamana kadar veritabanı şema 10'da, onu açabilen eski sürümle kalır.

## 4. Kararı kaydet

`docs/decisions.md` içine tek satır yazın:

- tarih ve karar veren
- talep kimliği ve o talebe bağlı bütün `approval_id` değerleri
- geçerli sayılan uygulama ve gerekçe
- 1. adımdaki sorgu çıktısının saklandığı yer
- varsa sonraki işlem (yedeğin yeri, kimin ne yapacağı)

Ardından `docs/notes/insan-gerekli.md` içindeki "Migration 0011" kaydına kararın tarihini ekleyin. Belirteç, parola ve bağlantı adresi yazmayın.
