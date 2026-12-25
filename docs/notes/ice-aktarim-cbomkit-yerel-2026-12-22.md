# CBOMkit yerel içe aktarma

Tarih: 22.12.2026. Dal `f7`. İçe aktarıcı, tarayıcı ve politika değişmedi. Elle CBOM yazılmadı. `docker pull` yok. cdxgen yok. Repoya anahtar veya CBOM yazılmadı.

## İmaj

`docker image inspect ghcr.io/cbomkit/cbomkit:2.5.0` etiketi görmedi: `No such image: ghcr.io/cbomkit/cbomkit:2.5.0`.

Index digest yerelde duruyor. `docker image inspect ghcr.io/cbomkit/cbomkit@sha256:a1808958b4ca65de90a7d861a17befee82ea077cfc2d30e815040661957eebb6` RepoDigests içinde aynı digest'i gösterdi. `docker image ls` satırı `ghcr.io/cbomkit/cbomkit:<none>`; etiket listesi boş. İmaj çekilmedi.

## Yardım

Çalıştırılan komut, çekmeden:

`docker run --pull never --network none ghcr.io/cbomkit/cbomkit@sha256:a1808958b4ca65de90a7d861a17befee82ea077cfc2d30e815040661957eebb6 --help`

Süreç bayrağı `/deployments/quarkus-run.jar --help` olarak geçirdi. Kullanım metni basmadan sunucuyu açmaya çalıştı ve çıktı kodu 1 ile durdu. Çıkış metni: `Connection to localhost:5432 refused`.

Günlükte komut listesi yok. Kaynak dizinden CBOM dosyası yazan bir komut yok. Websocket yolu `/v1/scan/{clientId}` bir API yoludur; kaynak dizinden dosya yazan komut değildir.

tarama komutu yardımda yok

Komut uydurulmadı. `corpus/migrate-app` taranmadı. `metadata.tools` bakılmadı.

## Sonuç

| Alan | Değer |
|---|---|
| Dosya | yok |
| Araç | yok |
| İçe aktarma | olmadı; `scan --import` çalıştırılmadı |
| Politika bulgusu | yok; politika çalıştırılmadı |
| Verify | geçmedi; `verify` çalıştırılmadı |

Dondurulmuş dış ölçüm 0,933 / 0,833 durur.
