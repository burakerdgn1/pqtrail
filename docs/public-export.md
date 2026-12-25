# Public dışa aktarma

Eski git geçmişi public olmaz. İçinde başka proje adları, yerel yollar ve `_to_delete/` vardır. Public repo yeni, tek kök commit ile açılır. Bu depo o repoyu oluşturmaz.

## Betik

Kaynak ağacın kökünden, hedef kaynak ağacın dışında ve boş olmalıdır:

```
scripts/export-public.sh /boş/bir/dizin
```

Var olan public deposunu güncellemek için `--sync` kullanılır. Hedef temiz bir git çalışma ağacı olmalıdır. Betik önce geçici bir dizine dışa aktarır, sonra hedefin izlenen dosyalarını bu kopyaya eşitler. Dışa aktarımda olmayan izlenen dosya silinmez, bu deponun `_to_delete/public-sync-<zaman>/` dizinine taşınır (`PUBLIC_SYNC_MOVED_TO` başka bir dizin verir). Hedefte commit atılmaz; yok sayılan dosyalara dokunulmaz.

```
scripts/export-public.sh --sync ~/Code/pqtrail-public
```

Betik yalnız `git ls-files` ile izlenen dosyaları kopyalar. Şunları çıkarır:

- `_to_delete/`
- `docs/notes/defter.md`
- `docs/notes/ilerleme/`
- `docs/notes/review-*.md`, `docs/notes/denetim-*`
- `docs/notes/olcum-benchmark-*`, `docs/notes/olcum-cdxgen-*`, `docs/notes/olcum-insan-gerekli-*`
- `docs/notes/olcum-korpus-rw-manifest.md` ve `docs/notes/olcum-korpus-rw-ilk-*` (korpusun paket adlarını taşırlar)
- `pqtrail-keys/`, `keys/`, `*.key`, `*.priv`

İki dosya değiştirilerek kopyalanır: `docs/notes/indirmeler.md`'nin gerçek dünya korpusu bölümü (paket listesi) çıkarılır, korpusun yerel dizin adı her dosyada "the held-out corpus repository" olur. Betik sonucu yeniden tarar; dışlanan bir yol, dizin adı ya da korpus paket satırı kalmışsa durur.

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

Yeni klonda `npm ci --ignore-scripts` ve `make check` çalışmalıdır. Dışa aktarma köke `.public-export` işaretini yazar; dışa aktarma testleri public kopyada bu işareti görünce iç notların kaynakta bulunmasını değil, kopyanın onları izlemediğini denetler. Public remote'u Burak ekler.
