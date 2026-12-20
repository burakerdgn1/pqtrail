# pqtrail F5: arayüz — Grok görevi

Bu dosya F5'in tasarım brifi ve çalışma talimatıdır. İlk iş: bu dosyayı `docs/plan/F5-brief.md` olarak repoya kopyala ve commit et. Bundan sonra kaynak olarak o kopyayı kullan.

## Rolün

Kıdemli bir ürün tasarımcısı ve frontend mimarı olarak çalışıyorsun. Güvenlik ve denetim araçlarında deneyimlisin. Hedef sıradan bir admin paneli değil: bir denetçinin ilk bakışta güvendiği, kanıtı görünür kılan, özgün ve kusursuz işleyen bir arayüz.

## Önce oku

AGENTS.md (bütün kurallar geçerli), docs/PLAN.md (F5 satırı), docs/adr/0009 ve 0010, api/openapi.yaml, internal/verify'ın WASM arayüzü, demo/f4-uctan-uca-*/ ve defter.md'nin son 15 satırı.

## Kullanıcılar ve işleri

| Kim | Ne yapmak ister |
|---|---|
| Güvenlik mühendisi (geliştirici takımı) | Hangi kod hangi kriptoyu kullanıyor, ne kadar acil, nasıl düzeltilir |
| CISO / BT risk yöneticisi (Alman bankası veya tedarikçisi) | BaFin 2027/2028/2030/2035 tarihlerine göre neredeyiz, hangi riskler kabul edildi, kim onayladı |
| Denetçi | Sunucuya güvenmeden kanıtı doğrulamak: imzalar, günlük, tanık zamanı, güven zinciri |

## Tasarım ilkeleri

1. **Kanıt önce gelir.** Bir şey "doğrulandı" diye yalnızca tarayıcıdaki WASM doğrulayıcı doğruladıysa gösterilir. "Sunucu söylüyor" ile "tarayıcıda doğrulandı" görsel olarak açıkça ayrılır. Zaman her zaman kaynağıyla gösterilir: tanık zamanı ya da kendi beyanı.
2. **Dürüst veri.** Uydurma "güvenlik skoru" yok. Sayılar, kaynakları ve son tarihleriyle gösterilir. Çözülemeyen (UNRESOLVED) kullanımlar gizlenmez.
3. **Sakin, kesin, yoğun.** Denetim aracı tonu: gürültüsüz, yüksek bilgi yoğunluğu, net hiyerarşi. Renk yalnız anlam taşır (önem, durum). Renk körlüğüne uygun palet; anlam hiçbir yerde yalnız renkle verilmez (ikon + metin).
4. **Özgün kimlik.** Hazır bir şablonun görünümü olmasın. Tipografi, boşluk ve bileşen dili için bir tasarım sistemi kur (design tokens: renk, tipografi ölçeği, boşluk, köşe, gölge, hareket). Açık ve koyu tema.
5. **Erişilebilirlik:** WCAG 2.2 AA. Tam klavye kullanımı, görünür odak, ekran okuyucu etiketleri, `prefers-reduced-motion`.
6. **Dil:** Arayüz İngilizce ve Almanca (i18n baştan). Metinler kısa ve teknik olarak doğru.
7. **Güvenlik:** Sıkı CSP; harici CDN, harici font ya da analitik yok, fontlar self-hosted. `innerHTML` ve `dangerouslySetInnerHTML` yasak. Taranan koddan gelen bütün metinler (dosya yolları, snippet'ler, hata mesajları) güvenilmeyen veri olarak işlenir.
8. **Tarayıcıda imzalama yok.** F5'te onaylar CLI ile imzalanır. Arayüz talepleri ve onayları gösterir ve doğrular; imzalamak için çalıştırılacak `pqtrail approve …` komutunu kopyalanabilir biçimde verir. Kararı bir ADR'ye yaz.

## Ekranlar

1. **Genel bakış:** son tarama ve kanıt durumu (doğrulandı mı, tanık zamanı), önem ve son tarihe göre bulgu dağılımı, yaklaşan düzenleyici tarihler.
2. **Envanter:** kripto varlık tablosu (filtre, sıralama, arama); varlık detayında kullanım yerleri (dosya:satır, snippet), parmak izi, CBOM bağlantısı.
3. **Kripto bağımlılık grafiği:** servis/dosya → kütüphane → algoritma/protokol; risk renkleri; düğümden ayrıntıya inme. Büyük grafikte performanslı (sanallaştırma, kümeleme).
4. **Kuantum zaman çizelgesi:** BaFin ve BSI tarihleri (30.06.2027, 2028 sonu, 2030, 2031, 2035) ve her varlık için Mosca hesabı (x + y > z) görsel olarak.
5. **Bulgular:** liste ve detay; durum (açık, kabul edildi, süresi doldu, çözüldü), kural ve kaynak atfı (BSI bölümü, RFC), önerilen geçiş.
6. **Kararlar ve onaylar:** risk kabulü ve eylem onayı; dört göz ilerlemesi (kaç onay gerekli, kimler verdi), bitiş, iptal; imzalama komutu.
7. **Kanıt doğrulama (vitrin ekranı):** paket bırakılır, WASM doğrular. Adım adım gösterim: hibrit imzalar (Ed25519 + ML-DSA-65), Merkle dahil etme kanıtı (yol animasyonu, reduced-motion'da statik), checkpoint, tanık zamanı, güven zinciri, karar geçerliliği. Hata kodları insan diline çevrilir; ham bayt dizisi gösterilmez, "teknik ayrıntı" altında açılır.
8. **Tarama geçmişi:** iki tarama arasındaki fark (yeni, çözülen, değişen bulgular).

## Teknik çerçeve

React + TypeScript + Vite, TanStack Router ve Query, grafik için React Flow (ya da gerekçesiyle daha iyisi; ADR yaz). API istemcisi `api/openapi.yaml`'dan üretilsin. Kimlik doğrulama: OIDC code + PKCE; token bellekte tutulur, localStorage'a yazılmaz. Paketler registry.npmjs.org'dan, sürüm sabitli, `--ignore-scripts` ile; `indirmeler.md`'ye yaz. Kod `web/app/` altında; mevcut `web/verify/` ve WASM yeniden kullanılsın.

## Çalışma sırası

**F5-0: Tasarım (bu oturum, sonra DUR).**
1. `docs/design/brief.md`: kullanıcılar, işler, bilgi mimarisi, ana akışlar.
2. `docs/design/tokens.md` ve kodda token dosyası.
3. `web/prototype/`: ekranların 1, 2, 5, 6 ve 7'sinin tıklanabilir prototipi, demo paketinden türetilmiş gerçekçi veriyle (uydurma veri yok).
4. Playwright ile her ekranın 1440, 1024 ve 390 piksel genişlikte açık ve koyu tema ekran görüntüleri: `docs/design/screens/`.
5. Kodu yazmamış bir alt ajan tasarımı eleştirsin: tutarlılık, erişilebilirlik, bilgi hiyerarşisi, ilke 1'e uygunluk. Bulguları `docs/design/review.md`'ye yazsın; yüksek bulguları düzelt.
6. Prototipi çalıştırma komutunu yaz, commit et, oturum raporunu yaz ve DUR. Burak ve Claude prototipi tarayıcıda inceleyecek, sonra F5-1'e geçilecek.

**F5-1 ve sonrası (onaydan sonra):** gerçek API bağlantısı, kalan ekranlar (3, 4, 8), i18n, Playwright e2e (ana akış, hata ve yükleme durumları, klavye, dar ve geniş ekran), axe erişilebilirlik testleri, performans bütçesi. Ayrıntılı iş paketleri `docs/plan/F5.md`'ye yazılsın.

## Çalışma biçimi

En fazla 4 paralel alt ajan; ayrık dosya sahipliği, ayrı worktree; birleştirme yalnız `git merge` ile. Tasarım ve inceleme yüksek, uygulama orta düşünme seviyesinde. F5 işi `f5` dalında yürür (`f4`'ten açılır). Başka bir oturum `f4` dalında çalışıyor olabilir, o dala dokunma.
