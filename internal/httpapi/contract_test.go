package httpapi

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pqtrail/internal/rbac"
)

func TestContractMatchesPermissionMatrix(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	ops := specOperations(string(raw))
	if len(ops) == 0 {
		t.Fatal("no operations parsed")
	}
	got := map[string]bool{}
	for _, route := range rbac.Routes() {
		got[route.Method+" "+route.Pattern] = true
	}
	want := map[string]bool{}
	for _, op := range ops {
		path := op.path
		if path == "/v1/log/{path}" {
			path = "/v1/log/{path...}"
		}
		want[op.method+" "+path] = true
	}
	for key := range want {
		if !got[key] {
			t.Errorf("spec operation missing from the matrix: %s", key)
		}
	}
	for key := range got {
		if !want[key] {
			t.Errorf("matrix route missing from the spec: %s", key)
		}
	}
}

type specOp struct {
	method string
	path   string
}

func specOperations(doc string) []specOp {
	var ops []specOp
	inPaths := false
	var path string
	for _, line := range strings.Split(doc, "\n") {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			inPaths = strings.HasPrefix(line, "paths:")
			path = ""
			continue
		}
		if !inPaths {
			continue
		}
		if strings.HasPrefix(line, "  /") && !strings.HasPrefix(line, "   ") {
			path = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		if path == "" || !strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "     ") {
			continue
		}
		key := strings.TrimSuffix(strings.TrimSpace(line), ":")
		switch key {
		case "get", "post", "put", "patch", "delete", "head", "options":
			ops = append(ops, specOp{method: strings.ToUpper(key), path: path})
		}
	}
	return ops
}
