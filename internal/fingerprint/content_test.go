package fingerprint

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func loadDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]byte, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func cloneFiles(in map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = bytes.Clone(v)
	}
	return out
}

func mustContent(t *testing.T, files map[string][]byte, id string) string {
	t.Helper()
	h, err := ContentHash(files, id)
	if err != nil {
		t.Fatalf("ContentHash(%s): %v", id, err)
	}
	if !digestRE.MatchString(h) {
		t.Fatalf("ContentHash(%s) = %q, want sha256:<64 hex>", id, h)
	}
	again, err := ContentHash(files, id)
	if err != nil || again != h {
		t.Fatalf("ContentHash(%s) not stable: %q then %q (%v)", id, h, again, err)
	}
	return h
}

func TestContentHashIsolated(t *testing.T) {
	files := loadDir(t, filepath.Join("testdata", "isolated"))
	base := mustContent(t, files, "RULE-A")

	t.Run("unrelated rule", func(t *testing.T) {
		edited := cloneFiles(files)
		edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte("UNRELATED"), []byte("CHANGEDXX"))
		if got := mustContent(t, edited, "RULE-A"); got != base {
			t.Fatalf("unrelated rule changed the content hash: %s -> %s", base, got)
		}
	})

	t.Run("helper", func(t *testing.T) {
		edited := cloneFiles(files)
		edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte("HELPER_BODY"), []byte("HELPER_EDIT"))
		if got := mustContent(t, edited, "RULE-A"); got == base {
			t.Fatal("editing a helper the rule calls left the content hash unchanged")
		}
	})

	t.Run("referenced data", func(t *testing.T) {
		edited := cloneFiles(files)
		edited["data.json"] = bytes.ReplaceAll(edited["data.json"], []byte(`"n": 1`), []byte(`"n": 2`))
		if got := mustContent(t, edited, "RULE-A"); got == base {
			t.Fatal("editing a referenced data value left the content hash unchanged")
		}
	})

	t.Run("unreferenced data", func(t *testing.T) {
		edited := cloneFiles(files)
		next := bytes.ReplaceAll(edited["data.json"], []byte(`"note": "leave"`), []byte(`"note": "other"`))
		next = bytes.ReplaceAll(next, []byte(`"drop": 9`), []byte(`"drop": 8`))
		edited["data.json"] = next
		if got := mustContent(t, edited, "RULE-A"); got != base {
			t.Fatalf("unreferenced data changed the content hash: %s -> %s", base, got)
		}
	})

	t.Run("test file", func(t *testing.T) {
		edited := cloneFiles(files)
		edited["rules_test.rego"] = bytes.ReplaceAll(edited["rules_test.rego"], []byte("TESTFILE"), []byte("EDITEDXX"))
		if got := mustContent(t, edited, "RULE-A"); got != base {
			t.Fatalf("test rego changed the content hash: %s -> %s", base, got)
		}
	})
}

func TestContentHashDuplicateFallsBack(t *testing.T) {
	files := loadDir(t, filepath.Join("testdata", "duplicate"))
	base := mustContent(t, files, "DUP")

	edited := cloneFiles(files)
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte("UNRELATED"), []byte("CHANGEDXX"))
	if got := mustContent(t, edited, "DUP"); got == base {
		t.Fatal("duplicate rule id did not fall back: an unrelated edit left the hash unchanged")
	}

	testOnly := cloneFiles(files)
	testOnly["rules_test.rego"] = bytes.ReplaceAll(testOnly["rules_test.rego"], []byte("TESTFILE"), []byte("EDITEDXX"))
	if got := mustContent(t, testOnly, "DUP"); got != base {
		t.Fatalf("fallback included a _test.rego file: %s -> %s", base, got)
	}
}

func TestContentHashComputedFallsBack(t *testing.T) {
	files := loadDir(t, filepath.Join("testdata", "computed"))
	base := mustContent(t, files, "RULE-A")
	edited := cloneFiles(files)
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte("UNRELATED"), []byte("CHANGEDXX"))
	if got := mustContent(t, edited, "RULE-A"); got == base {
		t.Fatal("computed rule id did not fall back: an unrelated edit left the hash unchanged")
	}
}

func TestContentHashComputedIDDoesNotSpill(t *testing.T) {
	files := map[string][]byte{
		"rules.rego": []byte(`package example

findings contains f if {
	f := finding("RULE-A", "msg")
}

findings contains f if {
	f := finding(sprintf("OTHER-%s", ["x"]), "SSL 2.0 must not be negotiated.")
}
`),
	}
	base := mustContent(t, files, "RULE-A")
	edited := cloneFiles(files)
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte("negotiated."), []byte("negotiated!"))
	if got := mustContent(t, edited, "RULE-A"); got != base {
		t.Fatalf("a computed id in another rule changed RULE-A: %s -> %s", base, got)
	}
	own := cloneFiles(files)
	own["rules.rego"] = bytes.ReplaceAll(own["rules.rego"], []byte(`finding("RULE-A", "msg")`), []byte(`finding("RULE-A", "other")`))
	if got := mustContent(t, own, "RULE-A"); got == base {
		t.Fatal("editing RULE-A itself left the content hash unchanged")
	}
}

func TestContentHashIETFCurveIgnoresSSL2Sentence(t *testing.T) {
	files := loadDir(t, filepath.Join("..", "..", "policy", "ietf-tls-baseline"))
	const id = "IETF-TLS-CURVE"
	base := mustContent(t, files, id)

	edited := cloneFiles(files)
	const sentence = "SSL 2.0 must not be negotiated."
	if !bytes.Contains(edited["rules.rego"], []byte(sentence)) {
		t.Fatal("SSL 2.0 sentence not found in rules.rego")
	}
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte(sentence), []byte("SSL 2.0 must not be negotiated!"))
	if got := mustContent(t, edited, id); got != base {
		t.Fatalf("SSL 2.0 sentence changed %s: %s -> %s", id, base, got)
	}

	edited = cloneFiles(files)
	const curve = "Curves of less than 224 bits must not be used"
	if !bytes.Contains(edited["rules.rego"], []byte(curve)) {
		t.Fatal("curve sentence not found")
	}
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte(curve), []byte(curve+" now"))
	if got := mustContent(t, edited, id); got == base {
		t.Fatal("editing the curve rule left the content hash unchanged")
	}
}

func TestContentHashBlankLineBetweenRules(t *testing.T) {
	files := loadDir(t, filepath.Join("testdata", "isolated"))
	base := mustContent(t, files, "RULE-A")
	const boundary = "HELPER_BODY\"\n\nfindings"

	blank := cloneFiles(files)
	if !bytes.Contains(blank["rules.rego"], []byte(boundary)) {
		t.Fatal("helper/findings boundary not found")
	}
	blank["rules.rego"] = bytes.Replace(blank["rules.rego"], []byte(boundary), []byte("HELPER_BODY\"\n\n\nfindings"), 1)
	if got := mustContent(t, blank, "RULE-A"); got != base {
		t.Fatalf("a blank line between rules changed the content hash: %s -> %s", base, got)
	}

	comment := cloneFiles(files)
	comment["rules.rego"] = bytes.Replace(comment["rules.rego"], []byte(boundary), []byte("HELPER_BODY\"\n\n# between rules\n\nfindings"), 1)
	if got := mustContent(t, comment, "RULE-A"); got != base {
		t.Fatalf("a comment between rules changed the content hash: %s -> %s", base, got)
	}
}

func TestContentHashImportAliasData(t *testing.T) {
	files := map[string][]byte{
		"rules.rego": []byte(`package example

import data.keep

findings contains f if {
	keep.n == 1
	f := finding("RULE-A", "msg")
}
`),
		"data.json": []byte("{\n  \"keep\": {\"n\": 1},\n  \"other\": {\"n\": 1}\n}\n"),
	}
	base := mustContent(t, files, "RULE-A")

	edited := cloneFiles(files)
	edited["data.json"] = []byte("{\n  \"keep\": {\"n\": 2},\n  \"other\": {\"n\": 1}\n}\n")
	if got := mustContent(t, edited, "RULE-A"); got == base {
		t.Fatal("import alias data.keep.n edit left the content hash unchanged")
	}

	other := cloneFiles(files)
	other["data.json"] = []byte("{\n  \"keep\": {\"n\": 1},\n  \"other\": {\"n\": 9}\n}\n")
	if got := mustContent(t, other, "RULE-A"); got != base {
		t.Fatalf("unreferenced data behind an import alias changed the hash: %s -> %s", base, got)
	}
}

func TestContentHashCrossPackageHelper(t *testing.T) {
	lib := []byte(`package lib

helper(x) := "HELPER_BODY"

other if {
	"UNRELATED" == "UNRELATED"
}
`)
	direct := map[string][]byte{
		"rules.rego": []byte(`package example

findings contains f if {
	data.lib.helper(1)
	f := finding("RULE-A", "msg")
}
`),
		"lib.rego": lib,
	}
	base := mustContent(t, direct, "RULE-A")
	edited := cloneFiles(direct)
	edited["lib.rego"] = bytes.ReplaceAll(lib, []byte("HELPER_BODY"), []byte("HELPER_EDIT"))
	if got := mustContent(t, edited, "RULE-A"); got == base {
		t.Fatal("data.lib.helper edit left the content hash unchanged")
	}
	untouched := cloneFiles(direct)
	untouched["lib.rego"] = bytes.ReplaceAll(lib, []byte("UNRELATED"), []byte("CHANGEDXX"))
	if got := mustContent(t, untouched, "RULE-A"); got != base {
		t.Fatalf("unrelated rule in the helper package changed the hash: %s -> %s", base, got)
	}

	imported := map[string][]byte{
		"rules.rego": []byte(`package example

import data.lib.helper

findings contains f if {
	helper(1)
	f := finding("RULE-A", "msg")
}
`),
		"lib.rego": lib,
	}
	base = mustContent(t, imported, "RULE-A")
	edited = cloneFiles(imported)
	edited["lib.rego"] = bytes.ReplaceAll(lib, []byte("HELPER_BODY"), []byte("HELPER_EDIT"))
	if got := mustContent(t, edited, "RULE-A"); got == base {
		t.Fatal("imported helper edit left the content hash unchanged")
	}
}

func TestContentHashPolicyHelperStaysIsolated(t *testing.T) {
	files := loadDir(t, filepath.Join("..", "..", "policy", "tr-02102-1"))
	const id = "TR02102-1-PRIVATE-KEY-STORAGE"
	base := mustContent(t, files, id)

	edited := cloneFiles(files)
	const sentence = "The certificate is signed with a classical"
	if !bytes.Contains(edited["rules.rego"], []byte(sentence)) {
		t.Fatal("unrelated sentence not found in rules.rego")
	}
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte(sentence), []byte(sentence+"!"))
	if got := mustContent(t, edited, id); got != base {
		t.Fatalf("unrelated sentence changed %s: %s -> %s", id, base, got)
	}

	edited = cloneFiles(files)
	const place = `default storage_place(_) := "stored in a file"`
	if !bytes.Contains(edited["rules.rego"], []byte(place)) {
		t.Fatal("storage_place default not found")
	}
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte(place), []byte(`default storage_place(_) := "stored in a vault"`))
	if got := mustContent(t, edited, id); got == base {
		t.Fatal("storage_place edit left the content hash unchanged")
	}
}

func TestContentHashAmbiguousRuleRefFallsBack(t *testing.T) {
	files := map[string][]byte{
		"rules.rego": []byte(`package example

findings contains f if {
	data.lib.helper.rulex == 1
	f := finding("RULE-A", "msg")
}

unrelated if {
	"UNRELATED" == "UNRELATED"
}
`),
		"lib.rego": []byte(`package lib

helper := "HELPER_BODY"
`),
		"nested.rego": []byte(`package lib.helper

rulex := "RULEX_BODY"
`),
	}
	base := mustContent(t, files, "RULE-A")
	edited := cloneFiles(files)
	edited["rules.rego"] = bytes.ReplaceAll(edited["rules.rego"], []byte("UNRELATED"), []byte("CHANGEDXX"))
	if got := mustContent(t, edited, "RULE-A"); got == base {
		t.Fatal("ambiguous cross-package ref did not fall back: an unrelated edit left the hash unchanged")
	}
}
