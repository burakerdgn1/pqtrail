# Güvenlik politikası

pqtrail erken geliştirme aşamasındadır. Üretim kullanımı için uygun değildir. GitHub kaynağı private'tır; herkese açık değildir. v0.8.0 imzalı artefaktlar private depodadır.

## Açık bildirme
Herkese açık bir güvenlik iletişim adresi henüz yoktur. Bulgularınızı doğrudan proje sahibine iletin; herkese açık issue açmayın.

## Kapsam
- `pqtrail verify` doğrulamayı atlatma (sahte bundle'ın geçmesi)
- Taranan repo üzerinden tarayan makinede kod çalıştırma
- Anahtar materyalinin çıktıya, log'a ya da CBOM'a sızması
- Yayın artefaktının sağlaması, provenance'ı veya imzası

## Bilinen sınırlar
`docs/threat-model.md` içindeki "kalan risk" maddeleri bilinen sınırlardır. İmzalı GitHub release, provenance ve CBOM release sayfasında birlikte durur; biri eksikse "doğrulanabilir sürüm" denmez. İmza yerel cosign anahtarıdır (`--tlog-upload=false`); doğrulama `--insecure-ignore-tlog` kullanır; Rekor şeffaflığı yoktur.
