package image

import (
	"encoding/json"
	"testing"
)

// docker load follows manifest.json and OCI tools follow index.json: a key in
// an image that only one of them names must be found.
func TestManifestAndIndexDisagree(t *testing.T) {
	key, _ := newKey(t)
	clean := makeTar(t, file("etc/hostname", "x"))
	hidden := makeTar(t, file("etc/ssl/private/k.pem", key))
	entries := dockerEntries(t, clean)
	entries = append(entries, ociEntries(t, hidden)...)
	b, _ := scan(t, write(t, makeTar(t, entries...)), Options{})
	if n := len(privateKeys(b)); n != 1 {
		t.Fatalf("%d private keys", n)
	}
	if v := meta(t, b, "pqtrail:image.skipped.manifestMismatch"); v != "1" {
		t.Errorf("manifestMismatch = %q", v)
	}
}

// Both files naming the same image is what "docker save" writes: one image.
func TestManifestAndIndexAgree(t *testing.T) {
	key, _ := newKey(t)
	layer := makeTar(t, file("etc/k.pem", key))
	entries := dockerEntries(t, layer)
	entries = append(entries, ociEntries(t, layer)...)
	b, _ := scan(t, write(t, makeTar(t, entries...)), Options{})
	if v := meta(t, b, "pqtrail:image.skipped.manifestMismatch"); v != "0" {
		t.Errorf("manifestMismatch = %q", v)
	}
	if got := locations(privateKeys(b)[0]); got != "img.tar!/etc/k.pem" {
		t.Errorf("locations %q", got)
	}
}

// A manifest must not be read as an empty index because it has "manifests".
func TestManifestKindConfusion(t *testing.T) {
	key, _ := newKey(t)
	for name, change := range map[string]func(m map[string]any){
		"empty manifests in a manifest": func(m map[string]any) { m["manifests"] = []any{} },
		"manifest type without layers": func(m map[string]any) {
			delete(m, "config")
			delete(m, "layers")
			m["manifests"] = []any{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			entries := ociEntries(t, makeTar(t, file("k.pem", key)))
			index := len(entries) - 1
			var idx struct {
				Manifests []map[string]any `json:"manifests"`
			}
			if err := json.Unmarshal([]byte(entries[index].data), &idx); err != nil {
				t.Fatal(err)
			}
			var man map[string]any
			for _, e := range entries {
				if e.name == "blobs/sha256/"+idx.Manifests[0]["digest"].(string)[len("sha256:"):] {
					if err := json.Unmarshal([]byte(e.data), &man); err != nil {
						t.Fatal(err)
					}
				}
			}
			change(man)
			data := jsonOf(t, man)
			h := hashHex([]byte(data))
			idx.Manifests[0]["digest"], idx.Manifests[0]["size"] = "sha256:"+h, len(data)
			entries[index] = file("index.json", jsonOf(t, idx))
			entries = append(entries, file("blobs/sha256/"+h, data))
			wantErr(t, write(t, makeTar(t, entries...)), Options{}, ErrFormat)
		})
	}
}
