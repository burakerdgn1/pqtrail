# ADR 0002: JS/TS tarayıcısında TypeScript Compiler API

- Durum: Kabul edildi (15.12.2026)

## Bağlam
`const c = require('crypto'); c.createSign(alg)` gibi çağrılarda hem çağrının gerçekten `node:crypto`'ya ait olduğunu hem de `alg` değerini bilmek gerekir. Regex ya da yalnız sözdizimi ağacı, takma adları, yeniden dışa aktarımları ve başka dosyadaki sabitleri kaçırır ya da yanlış pozitif üretir.

## Karar
`scanners/jsts` ayrı bir TypeScript paketi. `typescript` paketinin Program + TypeChecker API'si ile sembolleri modül kaynağına kadar çözer, algoritma argümanını sabit yayılımla değerlendirir. Değer statik olarak belirlenemiyorsa varlık `unresolved` olarak işaretlenir, tahmin yapılmaz. Çıktı CycloneDX 1.7 JSON parçasıdır; Go tarafı (ADR 0003) bunu doğrular ve birleştirir.

## Alternatifler
- Babel/SWC/tree-sitter: hızlı ama type checker yok; modül çözümü elle yazılır.
- Semgrep kuralları: sabit yayılımı sınırlı, çıktı CBOM'a çevirmek için ayrıca iş.
- Go içinde JS ayrıştırma (esbuild AST): tip bilgisi yok.

## Sonuç
Node.js çalışma zamanı gerekir (tarama sırasında). Doğruluk korpusla ölçülür (ADR 0008). Taranan repo kodu asla çalıştırılmaz; yalnız ayrıştırılır.
