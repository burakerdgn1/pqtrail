# F3 bitiş raporu (16.12.2026)

**Teslim edilen**
- Tarayıcılar: anahtar/sertifika dosyaları (`keyfiles`), TLS (yalnız izin listesi; `tlsscan`), yerel konteyner imajı (`image`), CycloneDX içe alma ve sıradan bağımsız birleştirme.
- CLI: `pqtrail scan [<repo>] [--keyfiles] [--tls-targets FILE] [--image ARCHIVE]... [--import CBOM]...`; tek CBOM, tek imzalı zincir.
- Politikalar: sertifika, anahtar ve protokol varlıkları için kurallar; `opa test policy/` 309/309.
- Demo: `demo/npm-2026-12-17/` (jose 6.3.1, node-forge 1.4.5, sentetik sertifika ve anahtar dosyaları; 21 varlık, `verify --reevaluate` OK). TLS, imaj ve içe alma demoda yok; uçtan uca testle sınanıyor.

**Ölçüm** (`olcum-f3.md`, ilk kullanım): heldout precision/recall keyfile 0,962/0,987, TLS 1,000/1,000, imaj 1,000/1,000. İmaj dev precision 0,949 ile 0,95 eşiğinin altında. Korpus yazarı aynı model ailesinden; genel başarı kanıtı sayılmaz.

**Denetim:** `make check` yeşil; faz sonu fuzz 26 hedef, 30 s, hata yok.

**İnceleme** (`review-F3.md`): 3 yüksek, 3 orta, 7 düşük. Yüksekler testle düzeltildi:
- Y1: addan çözülen iç adresler taranıyordu. Artık yalnız genel adres; `allowPrivate: true` ile iç ağ; bulut metadata adreslerine addan hiç gidilmez.
- Y2: `manifest.json` varken `index.json` okunmuyordu. İkisi de okunuyor, fark `image.skipped.manifestMismatch` sayacında.
- Y3: `manifests` üyesi taşıyan manifest boş indeks sanılıyordu. Tür ile içerik çelişirse arşiv reddediliyor.

**Orta bulgular: O1–O3 kapandı** (A-07; kapanış `policy/tr-02102-1/rules.rego` ve `cmd/pqtrail/sources.go` içinde, testli). Rapor tarihindeki metin:
- O1: `PRIVATE-KEY-STORAGE` kuralı imajdan gelen anahtarlarda çalışmıyor.
- O2: aynı taban adlı iki `--image` birleşiyor; canlı anahtar "silinmiş" görünebiliyor.
- O3: zstd/bzip2/xz katmanları yalnız sayaçta görünüyor, rapor sınırlarında yazmıyor.
- Düşükler D1–D7 açık (kapanış kaydı yok).

**Diğer sınırlar**
- Gerçek CBOMkit çıktısıyla ve gerçek `docker save` çıktısıyla denenmedi; testlerdeki arşivler elle kuruluyor.
- TLS sürüm/takım eşikleri: F3 kapanışında yoktu. Bugün `policy/tr-02102-2/` ve `docs/sources/BSI-TR-02102-2*` repodadır; paket `tr-02102-2@2026-01` TLS sürümü, şifre takımı ve grup kurallarını taşır.
