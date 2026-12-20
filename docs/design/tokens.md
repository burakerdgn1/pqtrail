# Tasarım token'ları

Kod: `web/app/src/tokens.css` (prototip kopyası `web/prototype/src/tokens.css`). Açık ve koyu tema `data-theme` ile seçilir. Harici font yoktur; yığın işletim sistemindeki yüzlerdir. F5.2 aynı token’ları kullanır; yeni palet yoktur.

## Kimlik

pqtrail bir denetim defteridir. Omurga solda, içerik sağda. Başlıklar serif, gövde grotesk, özetler mono. Köşe yarıçapı küçüktür (2–4 px). Gölge neredeyse yoktur; ayrım çizgi ve zemin farkıyla yapılır.

## Renk

Anlam yalnız renkle verilmez. Her önem ve durum yanında metin ve işaret vardır.

| Token | Açık | Koyu | Kullanım |
|---|---|---|---|
| `--bg` | `#f3efe6` | `#121410` | sayfa |
| `--surface` | `#fbf8f1` | `#1b1e19` | panel |
| `--ink` | `#1a1814` | `#ece6d8` | metin |
| `--muted` | `#5a544a` | `#b3aa9a` | ikincil metin |
| `--line` | `#d2cbbd` | `#34382f` | çizgi |
| `--focus` | `#0c5c56` | `#7ed4c8` | odak halkası |
| `--verified` | `#0c5c56` | `#7ed4c8` | tarayıcıda doğrulandı |
| `--unverified` | `#6a4a12` | `#e0b15a` | paketten okundu |
| `--critical` | `#8c1d1d` | `#f0a3a3` | kritik |
| `--high` | `#8a3b12` | `#f0b48a` | yüksek |
| `--medium` | `#7a4e00` | `#e6c36a` | orta |
| `--low` | `#2c4a6e` | `#9bb6d6` | düşük |
| `--info` | `#3d4a42` | `#b7c4bb` | bilgi |

Kontrast hedefi WCAG 2.2 AA: gövde metni en az 4.5:1, büyük metin 3:1. Odak halkası 2 px, ofset 2 px.

Renk körlüğü: kırmızı/yeşil tek başına durum taşımaz. Doğrulandı = mühür ikonu + "Verified in this browser". Geçti = kare içinde onay + "Passed". Kaldı = kare içinde çarpı + "Failed". Kontrol edilmedi = boş daire + "Not checked". Önem = etiket (`CRIT`, `MED`, `LOW`) + metin.

## Tipografi

| Token | Değer |
|---|---|
| `--font-display` | `"Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", serif` |
| `--font-ui` | `"Avenir Next", Avenir, "Gill Sans", "Trebuchet MS", sans-serif` |
| `--font-mono` | `"SF Mono", Menlo, Consolas, monospace` |
| `--step-0` | 0.8125rem |
| `--step-1` | 0.9375rem |
| `--step-2` | 1.125rem |
| `--step-3` | 1.5rem |
| `--step-4` | 2rem |
| tabular | `font-variant-numeric: tabular-nums` |
| `--leading` | 1.45 |

Gövde `--step-1`. Tablo `--step-0`. Ekran başlığı `--step-3` serif.

## Boşluk, köşe, gölge, hareket

| Token | Değer |
|---|---|
| `--space-1` … `--space-6` | 4, 8, 12, 16, 24, 40 px |
| `--radius` | 3 px |
| `--shadow` | yok; `1px` çizgi |
| `--motion` | 160 ms |
| `--spine` | 13.5 rem |

`prefers-reduced-motion: reduce` iken `--motion` 0 olur; Merkle yol animasyonu statik kalır.

## Bileşen dili

- **Kanıt mührü:** hibrit imza durumu, tanık zamanı ve doğrulama kaynağı tek bakışta. Dolu çerçeve = tarayıcıda doğrulandı. Kesik çerçeve = paketten okundu. Çarpı = bu tarayıcıda reddedildi. Uygulamanın her yerinde aynı bileşen.
- **Durum işareti:** geçti `▣`, kaldı `×`, kontrol edilmedi `○`. Anlam her zaman ikon + metin.
- **Sayı:** `--step-4`, tabular rakam.
- **Önem rozeti:** kısa kod + tam sözcük.
- **Defter tablosu:** sıkışık satır, mono kimlik, sağa hizalı sayı.
- **Komut şeridi:** kopyalanabilir CLI; imza düğmesi yoktur.
- **Adım şeridi:** doğrulayıcının yedi kontrolü tek bakışta; numara, ad, sonuç. Anahtar kimliği teknik ayrıntıdadır.
- **Bırakma alanı:** kesik çerçeveli dropzone; dosya alanı görünür, düğme değildir.
- **Zaman bandı:** 2026–2035; BaFin/BSI işaretleri numaralıdır ve listedeki satıra bağlıdır. Mosca `x + y` ile `z` karşılaştırması yazılır.
- **Merkle yolu:** yaprak, kardeş, kök düğümleri. Ham özet teknik ayrıntıdadır. `prefers-reduced-motion` iken yol statik kalır.
