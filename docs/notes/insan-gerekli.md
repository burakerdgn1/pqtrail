# İnsan gerekli

Kurallar yüzünden yapılmayan ya da insan kararı/eylemi gereken işler. Biçim: tarih, ne, neden, önerilen eylem.

- 15.12.2026 — **NIS CG "Coordinated Implementation Roadmap for the Transition to PQC" birincil metni indirilemedi.** Kaynak digital-strategy.ec.europa.eu, izinli kaynak listesinde yok. `policy/nis-cg-roadmap` paketi bu yüzden ikincil atıfla (BaFin AM 11/2026 §2'deki özet: yüksek risk 2030 sonu, orta risk 2035 sonu) yazıldı ve `UNVERIFIED.md`'de işaretlendi. Eylem: Burak PDF'i indirip `docs/sources/` altına koyarsa kurallar birincil metne göre doğrulanır.
- 16.12.2026 — **CBOMkit dışa aktarımı çalışan bir CBOMkit'e karşı denenmedi.** İmaj indirmek R2 onayı ister. Eylem: onay ver ya da `pqtrail export cbomkit` çıktısını kendi kurulumunda dene.
- 19.12.2026 — **CBOMkit 2.5.0 yerelde denendi.** Resmi imaj, uygulanmış yama ve örnek CBOM: `docs/upstream/cbomkit-2.5.0-local-run.md`. PR hâlâ Burak'tadır.
- 19.12.2026 — **F7 upstream gönderimi Burak'tadır.** Ajan push etmedi, PR açmadı, issue göndermedi, dış hesaba dokunmadı. Katkı yerelde hazır: `docs/upstream/`. Aşağıdaki adımlar sırayla yapılır. CBOMkit 2.5.0 uyum motoru OPA'dır; PLAN'daki "Themis" bu arayüze karşılık gelir.

  **A. CBOMkit TR-02102-1 politikası (PR)**

  1. GitHub'da [PQCA/cbomkit](https://github.com/PQCA/cbomkit) deposunu kendi hesabına fork et. Bu depo pqtrail değildir; pqtrail'i public yapma (A3).
  2. Fork'u yerelde ayrı bir dizine klonla. pqtrail çalışma ağacına CBOMkit kodu kopyalama.
  3. Güncel varsayılan dalı al. Yama `opa/tr_02102_1/` altına yeni dosyalar ekler; mevcut `quantum_safe` dosyasına dokunmaz.
  4. pqtrail çalışma ağacından yamayı uygula:
     pqtrail çalışma ağacının kökünden: `git apply docs/upstream/cbomkit-tr-02102-1.patch` (CBOMkit klonunun içindeyken yama yolunu o ağaca göre ver).
     Uygulanmazsa aynı içeriği `docs/upstream/cbomkit/opa/tr_02102_1/` dizininden CBOMkit deposundaki `opa/tr_02102_1/` altına kopyala.
  5. Yerel kontrol 19.12.2026'da yapıldı: yama 2.5.0 ağacına uygulandı, resmi imaj örnek CBOM'u `tr_02102_1` ile değerlendirdi. Kayıt: `docs/upstream/cbomkit-2.5.0-local-run.md`. PR yine sende.
  6. PR başlığı ve gövdesi: `docs/upstream/cbomkit-tr-02102-1-pr.md`. Açık sorular: `docs/upstream/cbomkit-opa-policies.md`. PR'ı sen aç; ajan açmaz.
  7. Maintainer yanıtını kaydet. Politikanın `opa/` içinde mi yoksa ayrı depoda mı duracağı, değerlendirme tarihi ve `OPAFinding` alanları onların kararıdır.
  8. BSI bu politikaları incelemedi. PR metnindeki bu cümleyi silme.

  **B. sonar-cryptography JS/TS (issue)**

  1. sonar-cryptography deposunun güncel GitHub adresini doğrula. Bu oturum ağacı indirmedi (R2); issue metni pqtrail tarayıcısı ve yayımlanmış ölçümlere dayanır.
  2. Gerekirse fork et. Issue için fork şart değildir.
  3. Issue başlığı ve gövdesi: `docs/upstream/sonar-cryptography-jsts-issue.md`. Dondurulmuş dış ölçüm precision 0,933, recall 0,833 olarak kalır; iç korpus 1,0 genel başarı diye yazılmaz.
  4. Issue'yu sen aç. Maintainer'a tip çözümlemesi, `unresolved` ve korpus kabulünü sor. pqtrail'i çalışma zamanı bağımlılığı yapma.
  5. Yanıt gelince karşılaştırmalı benchmark yazısı sonraki F7 işidir. Sayı uydurma.

  **C. Yapılmayacaklar**

  - pqtrail'i GitHub'a push etme, yeni remote ekleme, pqtrail için GitHub deposu açma — bunlar ayrı onay ister (R1, A3).
  - CBOMkit veya sonar-cryptography bakımcılarına ajan adına yazma.
  - Dondurulmuş dış ölçüm sayılarını değiştirme.

- 19.12.2026 — **F8 yayın adımları Burak'tadır.** Ajan public repo açmadı, push etmedi, remote eklemedi. Kararlar: repo adı `pqtrail` (GitHub, Burak'ın hesabı); imza yerel cosign anahtarı; GoReleaser 2.20.6 ve cosign v2.6.6 indirildi (`docs/notes/indirmeler.md`). Sıra:

  1. Public repo adı ve barındırıcı seçildi: GitHub `pqtrail`.
  2. İmza kimliği seçildi: yerel anahtar. Özel anahtar repoya girmez; açık anahtar yayımlanır.
  3. GoReleaser ve cosign R2 onayı verildi ve indirildi. SLSA doğrulayıcı inmedi; provenance yerel kayıttır.
  4. Temiz ağaç: `scripts/export-public.sh ~/Code/pqtrail-public` sonra `scripts/check-public.sh ~/Code/pqtrail-public`.
  5. `~/Code/pqtrail-public` içinde `git init`, tek kök commit. Eski `f4`…`f7` geçmişini kopyalama.
  6. Yeni klonda `npm ci --ignore-scripts` ve `make check`.
  7. Public remote'u sen ekle ve ilk kez sen push et. Ajan push etmez.
  8. Araçlar kurulunca `make release-snapshot` veya `make snapshot-local`. İmzasız snapshot sürüm değildir.
  9. Yerel anahtar: `COSIGN_PASSWORD` ortamda, `make sign-local DIST=… COSIGN_KEY=~/.pqtrail-release/cosign.key`. Keyless kip çalıştırılmaz.
  10. `scripts/verify-release.sh DIST "$(git rev-parse --short HEAD)" cosign.pub` ile sağlama, provenance ve imzayı doğrula. COMMIT için `git rev-parse --short HEAD` kullan; sabit eski hash yazma. Kendi CBOM: `demo/own-cbom-2026-12-19/`.
  11. GitHub release, provenance ve CBOM'u ikilinin yanına sen koy. Biri eksikse sürümü "doğrulanabilir" diye yazma.
  12. Demo videosu ve blog yeri sendedir (F8 H4). Ajan video yüklemez.
  13. `SECURITY.md` için yayın sonrası iletişim adresi ve PGP/age anahtarı sendedir. Adres yok; ajan uydurmadı. "Herkese açık issue açmayın" durur.

- 20.12.2026 — **SECURITY.md iletişim adresi yok.** Herkese açık güvenlik adresi ve PGP/age anahtarı yayımlanmadı. Ajan adres uydurmadı. `SECURITY.md` "herkese açık issue açmayın" der. Eylem: adresi ve anahtarı sen yaz.

- 20.12.2026 — **Public kök ve snapshot.** İlk public kaynak bu ağaçtır; tek kök. Snapshot sürüm değildir. İmza yerel anahtardır; tlog yoktur. Doğrulama `--insecure-ignore-tlog` kullanır. `scripts/verify-release.sh` COMMIT değeri için `git rev-parse --short HEAD` kullan; sabit eski hash yazma. Eski snapshot imzası yeni ağaca kopyalanmaz. GitHub release yok. Eylem: `COSIGN_PASSWORD` ortamda ise `make sign-local DIST=dist COSIGN_KEY=~/.pqtrail-release/cosign.key`, sonra `scripts/verify-release.sh dist "$(git rev-parse --short HEAD)" ~/.pqtrail-release/cosign.pub`. Açık anahtarı `dist` yanına koy. Keyless kip çalıştırma.

- 19.12.2026 — **Cosign bayrak denemesi kamu Rekor günlüğüne bir kayıt yazdı.** Yerel anahtar varsayılanı `--tlog-upload=true` olduğu için, `hello` içerikli deneme dosyası geçici bir test anahtarıyla imzalanıp yüklendi (tlog index `4496625159`). Yayın anahtarı ve yayın arşivi yüklenmedi. Betikler artık `--tlog-upload=false` kullanır. Eylem: kaydı silmek mümkün değil; yayın imzasını Rekor'a yükleme.
