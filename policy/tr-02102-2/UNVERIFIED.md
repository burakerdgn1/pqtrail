# Doğrulanamayan / yorum gerektiren noktalar (tr-02102-2)

Sayfa numaraları İngilizce PDF'e (BSI-TR-02102-2-en.pdf, 2026-01) göredir.

- doğrulanamadı: TR-02102-2 RC4, DES/3DES, NULL, EXPORT ve anonim takımları adıyla yasaklamıyor (RFC 7465 yalnız kaynakçada). Kurallar bu takımların Tablo 3, 4, 5 ve 13'te bulunmamasına dayanıyor; RC4 ve 3DES için mesaj TR-02102-1'i de gösteriyor. Bölüm 1 (s. 4): listelenmeyen mekanizma kendiliğinden güvensiz sayılmaz. Tüm dereceler pqtrail kararıdır.
- doğrulanamadı: X25519, X448 ve X25519MLKEM768 metinde hiç geçmiyor; "BSI önerileri arasında değil; yasak değil" (low) olarak raporlanıyor. "Yasak değil" yalnız bu TR için bir okumadır: TR hiçbir grubu adıyla yasaklamıyor. RFC 9325 §4.5 sınırının altındaki gruplara bu ifade yazılmaz. X25519MLKEM768'in bugün kullanılabileceğine dair bir BSI ifadesi bu belgede bulunamadı, kurala yazılmadı.
- yorum: SecP256r1MLKEM768 / SecP384r1MLKEM1024 bir niyet beyanı (s. 12, internet taslağı RFC olunca); öneri olarak kodlanmadı, `info` "henüz tabloda değil".
- yorum: ffdhe3072/4096 TLS 1.2'de 2029, TLS 1.3'te 2031'e kadar; varlıktan sürüm bilinmediği için erken tarih uygulanıyor.
- sınır: CBC takımları yalnız Encrypt-then-MAC ile önerilir (s. 8, 11); koddan ya da el sıkışmadan bu uzantı okunmuyor, her listeli CBC takımı `CBC-ETM` alıyor.
- sınır: anahtar uzunlukları (Tablo 14) burada kodlanmadı; TR-02102-1 kuralları algoritma varlıklarında aynı eşikleri uyguluyor.
- kapsam dışı: imza algoritmaları (Tablo 7, 8, 11, 12; `sigalgs` seçeneği), PSK modları (Tablo 9), 0-RTT, sıkıştırma, Heartbeat, yeniden müzakere, Extended Master Secret.
- sınır: grup varlığı TLS'e yalnız occurrence bağlamıyla bağlanır (`node:tls|https|http2.*` ya da sunucu yoklamasının `tls:key-exchange` belirteci). Başka araçtan içe aktarılan CBOM'daki gruplar TLS sayılmaz.
