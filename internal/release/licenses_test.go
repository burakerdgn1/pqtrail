package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func moduleDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestThirdPartyLicensesListsEveryModuleOnce(t *testing.T) {
	goroot := moduleDir(t, map[string]string{"LICENSE": "go license\n", "PATENTS": "go patents\n", "README.md": "not a license"})
	a := moduleDir(t, map[string]string{"LICENSE.txt": "a license\n\n", "NOTICE": "a notice"})
	b := moduleDir(t, map[string]string{"COPYING": "b license"})
	got, err := ThirdPartyLicenses(goroot, []Module{
		{"example.org/b", "v1.0.0", b},
		{"example.org/a", "v0.2.0", a},
		{"example.org/b", "v1.0.0", b},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(got)
	if !strings.HasPrefix(text, LicensesHeader) {
		t.Error("no header")
	}
	for _, want := range []string{"go license", "go patents", "a license", "a notice", "b license", "--- LICENSE.txt ---"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(text, "not a license") {
		t.Error("README.md was taken as a license")
	}
	if strings.Count(text, "example.org/b v1.0.0") != 1 {
		t.Error("a module listed twice is written twice")
	}
	if i, j := strings.Index(text, "example.org/a"), strings.Index(text, "example.org/b"); i < 0 || j < i {
		t.Error("modules are not sorted by path")
	}
	again, err := ThirdPartyLicenses(goroot, []Module{{"example.org/a", "v0.2.0", a}, {"example.org/b", "v1.0.0", b}})
	if err != nil || string(again) != text {
		t.Errorf("output depends on the order of the input: %v", err)
	}
}

func TestThirdPartyLicensesRejects(t *testing.T) {
	goroot := moduleDir(t, map[string]string{"LICENSE": "go"})
	ok := moduleDir(t, map[string]string{"LICENSE": "ok"})
	for name, tc := range map[string]struct {
		goroot string
		mods   []Module
		want   string
	}{
		"module without license": {goroot, []Module{{"example.org/x", "v1.0.0", moduleDir(t, map[string]string{"README": "x"})}}, "example.org/x v1.0.0: no license file"},
		"standard library without license": {moduleDir(t, nil), nil, "Go standard library: no license file"},
		"binary license file": {goroot, []Module{{"example.org/x", "v1.0.0", moduleDir(t, map[string]string{"LICENSE": "a\x00b"})}}, "not UTF-8 text"},
		"two versions": {goroot, []Module{{"example.org/x", "v1.0.0", ok}, {"example.org/x", "v1.1.0", ok}}, "listed as v1.0.0 and v1.1.0"},
		"no directory": {goroot, []Module{{"example.org/x", "v1.0.0", ""}}, "incomplete module"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ThirdPartyLicenses(tc.goroot, tc.mods); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err %v, want %q", err, tc.want)
			}
		})
	}
}
