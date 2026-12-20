# Desteklenmeyen yapılar

Bilinerek kapsam dışı bırakılanlar. Bu yapılarda tarayıcı bulgu üretmez; bulgu olmaması kullanım olmadığı anlamına gelmez. Sözleşme: `corpus/jsts/CONVENTIONS.md`.

- `{ lib }` gibi nesne döndüren `async` factory'ler (`const { lib } = await load()`, `load().then(({ lib }) => ...)`).
- `.then`: yalnız `import()` ya da proje fonksiyonu çağrısına doğrudan bağlı ilk `then` ve yerinde yazılmış geri çağırım izlenir. Adlı geri çağırım, `Promise.all`, zincirdeki sonraki `then`'ler ve `x.ready.then((v) => ...)` içindeki `v` izlenmez.
- TLS seçenekleri: sınıf ya da nesne metodundan dönen seçenek nesnesi; `https.request` / `get` / `Agent`, `http2.connect`, `secureProtocol`.
