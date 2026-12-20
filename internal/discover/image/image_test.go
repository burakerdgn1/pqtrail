package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

type entry struct {
	name, data, link string
	typ              byte
}

func file(name, data string) entry { return entry{name: name, data: data} }

func makeTar(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: 0o644, Size: int64(len(e.data))}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gz(t testing.TB, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(data)
	if err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func jsonOf(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func configFor(t testing.TB, layers [][]byte) string {
	ids := []string{}
	for _, l := range layers {
		ids = append(ids, "sha256:"+hashHex(l))
	}
	return jsonOf(t, map[string]any{"rootfs": map[string]any{"type": "layers", "diff_ids": ids}})
}

// dockerEntries builds the files of a "docker save" archive.
func dockerEntries(t testing.TB, layers ...[]byte) []entry {
	cfg := configFor(t, layers)
	cfgName := hashHex([]byte(cfg)) + ".json"
	var names []string
	var out []entry
	for i, l := range layers {
		n := string(rune('a'+i)) + "/layer.tar"
		names = append(names, n)
		out = append(out, file(n, string(l)))
	}
	m := jsonOf(t, []any{map[string]any{"Config": cfgName, "Layers": names}})
	return append(out, file(cfgName, cfg), file("manifest.json", m))
}

// ociEntries builds the files of an OCI layout with gzip layers.
func ociEntries(t testing.TB, layers ...[]byte) []entry {
	var out []entry
	blob := func(data []byte, mt string) map[string]any {
		h := hashHex(data)
		out = append(out, file("blobs/sha256/"+h, string(data)))
		return map[string]any{"mediaType": mt, "digest": "sha256:" + h, "size": len(data)}
	}
	var descs []any
	for _, l := range layers {
		descs = append(descs, blob(gz(t, l), "application/vnd.oci.image.layer.v1.tar+gzip"))
	}
	cfg := blob([]byte(configFor(t, layers)), "application/vnd.oci.image.config.v1+json")
	man := blob([]byte(jsonOf(t, map[string]any{"schemaVersion": 2, "config": cfg, "layers": descs})), "application/vnd.oci.image.manifest.v1+json")
	return append(out, file("oci-layout", `{"imageLayoutVersion":"1.0.0"}`),
		file("index.json", jsonOf(t, map[string]any{"schemaVersion": 2, "manifests": []any{man}})))
}

func write(t testing.TB, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "img.tar")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeDir(t testing.TB, entries []entry) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "img")
	for _, e := range entries {
		p := filepath.Join(dir, filepath.FromSlash(e.name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(e.data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newKey(t testing.TB) (string, []string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	p := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	b64 := base64.StdEncoding.EncodeToString(der)
	// Fragments that must never appear anywhere.
	d, err := k.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return p, []string{b64[40:72], b64[80:112], hex.EncodeToString(d), base64.StdEncoding.EncodeToString(d)}
}

func scan(t testing.TB, path string, o Options) (*cbom.BOM, string) {
	t.Helper()
	b, err := Scan(context.Background(), path, o)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatal(err)
	}
	again, err := Scan(context.Background(), path, o)
	if err != nil {
		t.Fatal(err)
	}
	if raw2, _ := cbom.Marshal(again); !bytes.Equal(raw, raw2) {
		t.Fatal("output is not deterministic")
	}
	return b, string(raw)
}

func privateKeys(b *cbom.BOM) (out []cbom.Component) {
	for _, c := range b.Components {
		if strings.HasPrefix(c.Name, "private-key") {
			out = append(out, c)
		}
	}
	return out
}

func locations(c cbom.Component) string {
	var l []string
	for _, o := range c.Evidence.Occurrences {
		l = append(l, o.Location)
	}
	return strings.Join(l, " ")
}

func meta(t testing.TB, b *cbom.BOM, name string) string {
	t.Helper()
	var props []cbom.Property
	if err := json.Unmarshal(b.Metadata.Extra["properties"], &props); err != nil {
		t.Fatal(err)
	}
	for _, p := range props {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func TestFormats(t *testing.T) {
	key, secrets := newKey(t)
	dpkg := "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.1-1\n\n" +
		"Package: libgnutls30\nStatus: deinstall ok config-files\nVersion: 3.7\n\nPackage: bash\nStatus: install ok installed\nVersion: 5\n"
	l1 := makeTar(t, file("etc/k.pem", key), file("var/lib/dpkg/status", dpkg),
		file("lib/apk/db/installed", "P:libcrypto3\nV:3.1.4-r0\n\nP:busybox\nV:1\n"))
	for name, path := range map[string]string{
		"docker":     write(t, makeTar(t, dockerEntries(t, l1)...)),
		"docker-gz":  write(t, makeTar(t, dockerEntries(t, gz(t, l1))...)),
		"oci-tar":    write(t, makeTar(t, ociEntries(t, l1)...)),
		"oci-layout": writeDir(t, ociEntries(t, l1)),
	} {
		t.Run(name, func(t *testing.T) {
			// docker-gz: diff_ids describe the uncompressed layer.
			if name == "docker-gz" {
				e := dockerEntries(t, l1)
				e[0] = file(e[0].name, string(gz(t, l1)))
				path = write(t, makeTar(t, e...))
			}
			b, raw := scan(t, path, Options{})
			keys := privateKeys(b)
			if len(keys) != 1 || keys[0].Prop(cbom.PropSource) != "image" || keys[0].Prop(propDeleted) != "" ||
				locations(keys[0]) != filepath.Base(path)+"!/etc/k.pem" {
				t.Fatalf("keys: %+v", keys)
			}
			var libs []string
			for _, c := range b.Components {
				if c.Type == "library" {
					libs = append(libs, c.Name+"@"+c.Version)
				}
			}
			if strings.Join(libs, ",") != "libcrypto3@3.1.4-r0,libssl3@3.0.1-1" {
				t.Fatalf("libs: %v", libs)
			}
			for _, s := range secrets {
				if strings.Contains(raw, s) {
					t.Fatal("key material in output")
				}
			}
		})
	}
}

func TestWhiteouts(t *testing.T) {
	deleted, secrets := newKey(t)
	opaque, _ := newKey(t)
	replaced, _ := newKey(t)
	linked, _ := newKey(t)
	kept, _ := newKey(t)
	l1 := makeTar(t, file("a/del.pem", deleted), file("o/x.pem", opaque), file("r/k.pem", replaced),
		file("h/orig.pem", linked), entry{name: "h/link.pem", typ: tar.TypeLink, link: "h/orig.pem"},
		file("same/k.pem", kept))
	l2 := makeTar(t, file("a/.wh.del.pem", ""), file("o/.wh..wh..opq", ""), file("o/new.txt", "hi"),
		file("r/k.pem", "nothing"), file("h/.wh.orig.pem", ""), file("same/k.pem", kept))
	b, raw := scan(t, write(t, makeTar(t, dockerEntries(t, l1, l2)...)), Options{})
	got := map[string]string{}
	for _, c := range privateKeys(b) {
		got[locations(c)] = c.Prop(propDeleted)
	}
	want := map[string]string{
		"img.tar!/a/del.pem": "true", "img.tar!/o/x.pem": "true", "img.tar!/r/k.pem": "true",
		// The content of orig.pem lives on under its other name.
		"img.tar!/h/link.pem img.tar!/h/orig.pem": "true", "img.tar!/same/k.pem": "",
	}
	if jsonOf(t, got) != jsonOf(t, want) {
		t.Fatalf("got %v", got)
	}
	for _, s := range secrets {
		if strings.Contains(raw, s) {
			t.Fatal("key material in output")
		}
	}
}

func TestHostileEntries(t *testing.T) {
	key, _ := newKey(t)
	layer := makeTar(t,
		file("../evil.pem", key), file("/abs.pem", key), file("a/../../b.pem", key),
		entry{name: "s", typ: tar.TypeSymlink, link: "/etc/passwd"},
		entry{name: "s2", typ: tar.TypeSymlink, link: "../../../etc/passwd"},
		entry{name: "h", typ: tar.TypeLink, link: "../../etc/passwd"},
		entry{name: "fifo", typ: tar.TypeFifo},
		file(strings.Repeat("d/", 10)+"deep.pem", key),
		file("big.bin", strings.Repeat("x", 2000)))
	b, _ := scan(t, write(t, makeTar(t, dockerEntries(t, layer)...)), Options{MaxDepth: 5, MaxFileBytes: 1000})
	if n := len(privateKeys(b)); n != 0 {
		t.Fatalf("%d keys", n)
	}
	for name, want := range map[string]string{
		"unsafePath": "3", "symlink": "2", "hardlink": "1", "special": "1", "tooDeep": "1", "tooLarge": "1",
	} {
		if got := meta(t, b, propSkipped+name); got != want {
			t.Errorf("%s = %q, want %s", name, got, want)
		}
	}
}

func wantErr(t *testing.T, path string, o Options, target error) {
	t.Helper()
	b, err := Scan(context.Background(), path, o)
	if b != nil || !errors.Is(err, target) {
		t.Fatalf("err = %v, want %v", err, target)
	}
}

// corrupt changes one byte of the named entry.
func corrupt(entries []entry, match func(string) bool) []entry {
	out := append([]entry(nil), entries...)
	for i, e := range out {
		if match(e.name) {
			d := []byte(e.data)
			d[len(d)-1] ^= 1
			out[i].data = string(d)
			break
		}
	}
	return out
}

func TestDigests(t *testing.T) {
	layer := makeTar(t, file("f", "content"))
	docker := dockerEntries(t, layer)
	// Layer content that differs from its diff_id.
	docker[0].data = string(makeTar(t, file("f", "Content")))
	wantErr(t, write(t, makeTar(t, docker...)), Options{}, ErrDigest)

	docker = dockerEntries(t, layer)
	docker[1].data += " "
	wantErr(t, write(t, makeTar(t, docker...)), Options{}, ErrDigest)

	oci := ociEntries(t, layer)
	for i := range 3 { // layer, config, manifest
		bad := corrupt(oci, func(n string) bool { return n == oci[i].name })
		wantErr(t, write(t, makeTar(t, bad...)), Options{}, ErrDigest)
		wantErr(t, writeDir(t, bad), Options{}, ErrDigest)
	}
}

func TestLimits(t *testing.T) {
	zeros := makeTar(t, file("z", strings.Repeat("\x00", 4<<20)))
	bomb := write(t, makeTar(t, ociEntries(t, zeros)...))
	wantErr(t, bomb, Options{MaxRatio: 10, RatioFloorBytes: 1 << 20}, ErrLimit)
	wantErr(t, bomb, Options{MaxTotalBytes: 1 << 20}, ErrLimit)

	// Padding after the end of the archive is bounded too.
	padded := append(makeTar(t), make([]byte, 4<<20)...)
	wantErr(t, write(t, makeTar(t, ociEntries(t, padded)...)), Options{MaxTotalBytes: 1 << 20}, ErrLimit)

	many := makeTar(t, file("a", ""), file("b", ""), file("c", ""), file("d", ""), file("e", ""), file("f", ""))
	wantErr(t, write(t, makeTar(t, dockerEntries(t, many)...)), Options{MaxEntries: 8}, ErrLimit)
	wantErr(t, write(t, makeTar(t, dockerEntries(t, many)...)), Options{MaxJSONBytes: 10}, ErrLimit)

	if _, err := Scan(context.Background(), bomb, Options{MaxFileBytes: -1}); err == nil {
		t.Fatal("negative option accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Scan(ctx, bomb, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestMalformed(t *testing.T) {
	layer := makeTar(t, file("f", "x"))
	for name, entries := range map[string][]entry{
		"empty":          nil,
		"manifest":       {file("manifest.json", "{")},
		"index":          {file("index.json", "[")},
		"no images":      {file("manifest.json", "[]")},
		"unsafe config":  {file("manifest.json", `[{"Config":"../c.json","Layers":[]}]`)},
		"bad digest":     {file("index.json", `{"manifests":[{"digest":"sha256:../../x","size":1}]}`)},
		"duplicate":      append(dockerEntries(t, layer), file("manifest.json", "[]")),
		"bad layer":      dockerEntries(t, []byte(strings.Repeat("junk", 300))),
		"bad gzip":       dockerEntries(t, []byte{0x1f, 0x8b, 1, 2, 3}),
		"escaping link":  replaceLayer(dockerEntries(t, layer), "../../../etc/passwd"),
		"absolute link":  replaceLayer(dockerEntries(t, layer), "/etc/passwd"),
		"link to itself": replaceLayer(dockerEntries(t, layer), "layer.tar"),
	} {
		t.Run(name, func(t *testing.T) {
			wantErr(t, write(t, makeTar(t, entries...)), Options{}, ErrFormat)
		})
	}
	wantErr(t, write(t, []byte(strings.Repeat("not a tar ", 200))), Options{}, ErrFormat)
}

func replaceLayer(e []entry, target string) []entry {
	e[0] = entry{name: e[0].name, typ: tar.TypeSymlink, link: target}
	return e
}

func TestLegacyLayerLink(t *testing.T) {
	layer := makeTar(t, file("f", "x"))
	e := replaceLayer(dockerEntries(t, layer), "../real/layer.tar")
	b, _ := scan(t, write(t, makeTar(t, append(e, file("real/layer.tar", string(layer)))...)), Options{})
	if meta(t, b, propPrefix+"layers") != "1" {
		t.Fatal("layer not read")
	}
}

func TestDirectorySymlinks(t *testing.T) {
	entries := ociEntries(t, makeTar(t, file("f", "x")))
	for _, victim := range []string{entries[0].name, "index.json", "blobs"} {
		dir := writeDir(t, entries)
		p := filepath.Join(dir, filepath.FromSlash(victim))
		outside := filepath.Join(t.TempDir(), "moved")
		if err := os.Rename(p, outside); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, p); err != nil {
			t.Fatal(err)
		}
		wantErr(t, dir, Options{}, ErrFormat)
	}
}

func TestUnsupportedLayer(t *testing.T) {
	b, _ := scan(t, write(t, makeTar(t, dockerEntries(t, []byte{0x28, 0xb5, 0x2f, 0xfd, 0})...)), Options{})
	if meta(t, b, propSkipped+"unsupportedLayer") != "1" {
		t.Fatal("zstd layer not counted")
	}
}

func TestJSONLayerSkipHasLocation(t *testing.T) {
	entries := ociEntries(t, makeTar(t, file("f", "x")), []byte("{}"))
	var idx int
	for i, e := range entries {
		if strings.Contains(e.data, `"layers"`) {
			idx = i
		}
	}
	// Relabel the second layer as an attestation and re-address the manifest.
	old := entries[idx].data
	at := strings.LastIndex(old, "tar")
	manifest := old[:at] + strings.Replace(old[at:], "tar+gzip", "x+json", 1)
	entries[idx] = file("blobs/sha256/"+hashHex([]byte(manifest)), manifest)
	for i, e := range entries {
		if e.name == "index.json" {
			entries[i].data = strings.Replace(e.data, hashHex([]byte(old)), hashHex([]byte(manifest)), 1)
			entries[i].data = strings.Replace(entries[i].data, fmt.Sprintf(`"size":%d`, len(old)), fmt.Sprintf(`"size":%d`, len(manifest)), 1)
		}
	}
	b, _ := scan(t, write(t, makeTar(t, entries...)), Options{})
	want := "img.tar!/blobs/sha256/" + hashHex(gz(t, []byte("{}")))
	if got := meta(t, b, propSkipPath); got != want {
		t.Fatalf("skip path = %q, want %q", got, want)
	}
}

func FuzzScan(f *testing.F) {
	key, _ := newKey(f)
	layer := makeTar(f, file("k.pem", key), file(".wh.x", ""), file("var/lib/dpkg/status", "Package: openssl\nVersion: 1\n"))
	f.Add(makeTar(f, dockerEntries(f, layer)...))
	f.Add(makeTar(f, ociEntries(f, layer)...))
	f.Add(layer)
	f.Fuzz(func(t *testing.T, data []byte) {
		o := Options{MaxFileBytes: 1 << 16, MaxTotalBytes: 1 << 22, MaxEntries: 1000, MaxJSONBytes: 1 << 16}
		b, err := Scan(context.Background(), write(t, data), o)
		if (b == nil) == (err == nil) {
			t.Fatal("result and error disagree")
		}
		// The layer parser without the digests in front of it.
		b, err = Scan(context.Background(), write(t, makeTar(t, dockerEntries(t, data)...)), o)
		if (b == nil) == (err == nil) {
			t.Fatal("result and error disagree")
		}
	})
}
