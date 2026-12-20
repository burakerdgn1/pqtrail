# ADR 0008: Korpus tabanlı ölçüm

- Durum: Kabul edildi (15.12.2026)

## Bağlam
"Tarayıcı çalışıyor" iddiası ölçülmeden değersiz. Pazarlama dili yok kuralı (plan §5).

## Karar
`corpus/<dil>/<örnek>/` altında elle yazılmış küçük örnekler ve her biri için elle yazılmış `expected.cbom.json`. Ölçüm betiği her örnekte tarayıcı çıktısını beklenenle karşılaştırır; eşleşme anahtarı (dosya, satır, algoritma adı, primitive). Raporlanan: precision, recall, çözülemedi oranı (`unresolved` / toplam beklenen). Yanlış pozitif örnekleri (yorumlar, string içinde geçenler) `expected` içinde boş liste ile temsil edilir. Eşikler `make check` içinde zorunlu; düşürülmez (R6).

## Alternatifler
- Gerçek açık kaynak repolar: ground-truth yok, elle etiketlemek pahalı; F3'te ek ölçüm olarak.
- Yalnız birim testleri: kapsama değil davranış ölçer.

## Sonuç
Korpusu yazan ile tarayıcıyı yazan aynı kişi/ajan; önyargı riski. Azaltma: korpus tarayıcıdan önce yazılır ve commit edilir (WP1 → WP2 sırası).
