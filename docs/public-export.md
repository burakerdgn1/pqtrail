# Public dışa aktarma

Eski git geçmişi public olmaz. İçinde başka proje adları, yerel yollar ve `_to_delete/` vardır. Public repo yeni, tek kök commit ile açılır. Bu depo o repoyu oluşturmaz.

## Betik

Kaynak ağacın kökünden, hedef kaynak ağacın dışında ve boş olmalıdır:

```
scripts/export-public.sh ~/Code/pqtrail-public
```

Betik yalnız `git ls-files` ile izlenen dosyaları kopyalar. Şunları çıkarır:

- `_to_delete/`
- `docs/notes/defter.md`
- `docs/notes/ilerleme/`
- `docs/notes/review-*.md`
- `pqtrail-keys/`, `keys/`, `*.key`, `*.priv`

Sonra `scripts/check-public.sh` çalışır.

## Kontrol listesi

Dışa aktarılan ağaçta:

1. `_to_delete/` yok.
2. `docs/notes/defter.md` yok.
3. Eski proje adı yok (`scripts/check-public.sh`).
4. Kişisel yol ve worktree öneki yok.
5. İç prompt adı yok.
6. Özel anahtar dosyası ve `BEGIN … PRIVATE KEY` bloğu yok. `TEST-ONLY` işaretli sahte korpus anahtarı kalabilir.
7. `LICENSE` Apache-2.0 ve `SECURITY.md` durur.
8. `git init` sonrası tek kök commit. Eski `f4`…`f7` geçmişi kopyalanmaz.

```
scripts/check-public.sh ~/Code/pqtrail-public
```

Yeni klonda `npm ci --ignore-scripts` ve `make check` çalışmalıdır. Public remote'u Burak ekler.
