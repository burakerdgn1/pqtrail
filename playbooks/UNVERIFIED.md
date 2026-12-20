# Playbooks: doğrulanamayan / yorum gerektiren noktalar (F6-1)

Sayfa numaraları İngilizce PDF'lere göredir (BSI-TR-02102-1-en.pdf, BSI-TR-02102-2-en.pdf, 2026-01). Bölüm numaraları politika paketlerinde zaten kullanılanlardır.

- doğrulanamadı: MD5, TR-02102-1 metninde adıyla geçmiyor. Playbook `md5-to-sha2-or-sha3` kural `TR02102-1-MD5` ile eşleşir; kural Bölüm 1.1 (s. 19, hash çıktısı en az 240 bit) ve Tablo 4.1'de (s. 47) yer almamaya dayanır. Hedef algoritmalar Tablo 4.1'deki SHA-256 / SHA-3 listesidir. 240 bit eşiği playbook'a ayrıca kodlanmadı.
- yorum: TR-02102-1 Bölüm 5.3.4 (s. 54) kuantum güvenli imzayı klasik imza ile birlikte (hibrit) önerir; hash tabanlı imzalar tek başına da kullanılabilir. İş paketi hedefi "ML-DSA veya hibrit" olduğu için playbook her iki seçeneği de yazar; ML-DSA'nın tek başına kullanımı TR'nin 5.3.4 cümlesinden daha geniştir.
- yorum: TLS 1.2, Bölüm 3.2 Tablo 2'ye göre 2031 sonuna kadar önerilir. Playbook hedefi TLS 1.3'tür; 2031 tarihi playbook kabul testine eşik olarak yazılmadı.
- kapsam: `TR02102-1-SHA1`, ECDSA/EdDSA `TR02102-1-CLASSIC-SIG` ve diğer eşleşmeyen bulgular playbook'suz kalır. Bu paket onlara adım uydurmaz.
- kapsam: dokunulacak dosya türleri tarayıcıların gördüğü kaynak, yapılandırma ve anahtar dosyası uzantılarıdır; BSI eşiği değildir.
