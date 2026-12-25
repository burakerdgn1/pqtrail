package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	policydata "pqtrail/policy"
)

// publishedPacks are the content digests of the published pack versions. They
// are recorded in signed evidence: with other content, --reevaluate fails for
// that evidence. A pack in this list is never edited, not even its README. A
// change goes into a new version, in the directory <name>@<version>.
var publishedPacks = map[string]string{
	"bafin-am-11-2026@2026-12-07":   "sha256:7849995247478140cf99b3f880d49c4a516fd48a608540f4c229b2c8a09616e0",
	"bafin-am-11-2026@2026-12-07.1": "sha256:c8ae72de10866b3a032efe0647e6facc894328f8538325cf0bb5a3779ef93963",
	"bafin-am-11-2026@2026-12-07.2": "sha256:e754747d5a456d228467813077766ebec4bacd45747fa1c8397d7335a9190e09",
	"bsi-ecc-hinweis@2026-12-18":    "sha256:fe9a27c3b0e0173564ec8b36e75b3f5383adb433a385f3077a6de5f4394eac35",
	"bsi-ecc-hinweis@2026-12-18.1":  "sha256:cabd424faafb6b3e45ed90c9bdff36770616e428f0e0e9e7e76c05696e9d134a",
	"ietf-tls-baseline@2022-11":     "sha256:b37a1dc0c4408565d110532828a7131330fcbaefc42d7d0c9408639f38a2b892",
	"nis-cg-roadmap@2025-06":        "sha256:1b7e5b76658a91fe160c3219bc2aa526a73b6b1830048362951ad908ea6f509b",
	"pqc-leitlinie-de@2026-09-11":   "sha256:d63ad576e042d664a0c2da9800101f181e9d377694e5087bca980a89d1746ea5",
	"pqc-leitlinie-de@2026-09-11.1": "sha256:561a9efc6fcec9ab557c111b291f8739337aa1b6f2dbea1327587ec6882c21f2",
	"tr-02102-1@2026-01":            "sha256:b359804f7d726f438306f0d13b182043f6aa03b3b30747528d1771fe1c6257e4",
	"tr-02102-1@2026-01.1":          "sha256:3f8f06b54235453453ae705833e0fc4e84556631e4f68cda713be10f77176b79",
	"tr-02102-1@2026-01.2":          "sha256:22983d693490eba41e02c3352ff611ece7bafdedc45ce5ce91fc1835cb7a6e96",
	"tr-02102-2@2026-01":            "sha256:4ee7eedac18625f27f2bb0b07b2b40ca6e4cb85a0c6d85c65eda5503d3c613df",
	"tr-02102-2@2026-01.1":          "sha256:979c08ff3e6e1c5033fa421b4679091982fbc0e58390c631796c137a7c39a584",
}

// publishedProfiles are the digests of the published profile versions.
var publishedProfiles = map[string]string{
	"de-finance@2026-12": "sha256:ec3c8c618e6a93c263ac715334d6e532c038e51d924260c8625730d52443ab6a",
	"de-finance@2027-01": "sha256:2e30437a412425adf6baeef1ad3272bc1b9fda0c6008016b01b12d34b42f1b4b",
}

func TestPublishedPacksDoNotChange(t *testing.T) {
	for spec, want := range publishedPacks {
		ref, err := ParseRef(spec)
		if err != nil {
			t.Fatal(err)
		}
		b, err := Load(repoPolicyRoot, ref)
		if err != nil {
			t.Errorf("%s: %v", spec, err)
			continue
		}
		if b.Digest != want {
			t.Errorf("%s has digest %s, published as %s: put the change into a new version", spec, b.Digest, want)
		}
		embedded, err := policydata.Files(ref.Name, ref.Version)
		if err != nil {
			t.Errorf("%s in the browser verifier: %v", spec, err)
			continue
		}
		files := map[string][]byte{}
		for name, data := range embedded {
			files[strings.TrimPrefix(name, ref.Name+"/")] = data
		}
		if got, err := manifestDigest(files); err != nil || got != want {
			t.Errorf("%s in the browser verifier has digest %s, %v", spec, got, err)
		}
	}
	for spec, want := range publishedProfiles {
		p, err := LoadProfile(repoPolicyRoot, spec)
		if err != nil || p.Digest != want {
			t.Errorf("profile %s: %+v, %v, published as %s", spec, p, err, want)
		}
	}
}

// A version that the browser verifier does not have is not replaced by the one
// published first.
func TestEmbeddedFilesHaveTheVersion(t *testing.T) {
	for _, ref := range []Ref{{"tr-02102-1", "2099-01"}, {"tr-02102-1", ""}, {"tr-02102-1@2026-01.1", ""}, {"tr-02102-1/..", "2026-01"}, {"..", "2026-01"}, {"", "2026-01"}} {
		if _, err := policydata.Files(ref.Name, ref.Version); err == nil {
			t.Errorf("%q version %q: files returned", ref.Name, ref.Version)
		}
	}
}

// Every pack and profile in the repository is pinned.
func TestEveryPackIsPublished(t *testing.T) {
	entries, err := os.ReadDir(repoPolicyRoot)
	if err != nil {
		t.Fatal(err)
	}
	packs := 0
	for _, e := range entries {
		if !e.IsDir() || e.Name() == profileDir {
			continue
		}
		packs++
		name, version, versioned := strings.Cut(e.Name(), "@")
		found := false
		for spec := range publishedPacks {
			n, v, _ := strings.Cut(spec, "@")
			found = found || n == name && (!versioned || v == version)
		}
		if !found {
			t.Errorf("policy/%s is not in publishedPacks", e.Name())
		}
	}
	if packs != len(publishedPacks) {
		t.Errorf("%d pack directories, %d published packs", packs, len(publishedPacks))
	}
	profiles, err := os.ReadDir(filepath.Join(repoPolicyRoot, profileDir))
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != len(publishedProfiles) {
		t.Errorf("%d profile directories, %d published profiles", len(profiles), len(publishedProfiles))
	}
}

// Two versions of a pack stand next to each other, and a reference gets the
// one it names.
func TestTwoVersionsOfOnePack(t *testing.T) {
	root := t.TempDir()
	write := func(dir, version, extra string) {
		t.Helper()
		d := filepath.Join(root, dir)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"data.json":  `{"pqtrail":{"policy":{"name":"pack","version":"` + version + `","query":"data.pqtrail.pack.findings"` + extra + `}}}`,
			"rules.rego": "package pqtrail.pack\n\nfindings := set()\n",
		} {
			if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("pack", "1", "")
	first, err := Load(root, Ref{"pack", "1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, Ref{"pack", "2"}); err == nil {
		t.Fatal("a version that is not there was loaded")
	}
	write("pack@2", "2", `,"moscaAllAssets":true`)
	again, err := Load(root, Ref{"pack", "1"})
	if err != nil || again.Digest != first.Digest || again.MoscaAllAssets {
		t.Errorf("version 1 next to version 2: %+v, %v, want digest %s", again, err, first.Digest)
	}
	second, err := Load(root, Ref{"pack", "2"})
	if err != nil || second.Digest == first.Digest || !second.MoscaAllAssets {
		t.Errorf("version 2: %+v, %v", second, err)
	}
	// The directory name is no proof of the version.
	write("pack@3", "2", "")
	if _, err := Load(root, Ref{"pack", "3"}); err == nil {
		t.Error("pack@3 holds version 2 and was loaded as version 3")
	}
	// A version directory that is a link is refused, not passed over.
	if err := os.Symlink(filepath.Join(root, "pack@2"), filepath.Join(root, "pack@4")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, Ref{"pack", "4"}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("linked version directory: %v", err)
	}
}

func TestTwoVersionsOfOneProfile(t *testing.T) {
	root := t.TempDir()
	write := func(dir, version string) {
		t.Helper()
		d := filepath.Join(root, profileDir, dir)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		body := `{"name":"p","version":"` + version + `","policies":["pack@` + version + `"]}`
		if err := os.WriteFile(filepath.Join(d, "profile.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("p", "1")
	write("p@2", "2")
	for spec, version := range map[string]string{"p": "1", "p@1": "1", "p@2": "2"} {
		p, err := LoadProfile(root, spec)
		if err != nil || p.Version != version || p.Refs[0].Version != version {
			t.Errorf("%s: %+v, %v, want version %s", spec, p, err, version)
		}
	}
	if _, err := LoadProfile(root, "p@3"); err == nil {
		t.Error("a version that is not there was loaded")
	}
}
