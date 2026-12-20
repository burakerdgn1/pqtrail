package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

var (
	binsOnce           sync.Once
	nativeBin, wasmBin string
	binsErr            string
)

func moduleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "../.."))
}

func verifierBins(t *testing.T) (native, wasm string) {
	t.Helper()
	binsOnce.Do(func() {
		dir, err := os.MkdirTemp("", "pqtrail-wasm-bins-")
		if err != nil {
			binsErr = err.Error()
			return
		}
		nativeBin = filepath.Join(dir, "pqtrail-wasm")
		wasmBin = filepath.Join(dir, "pqtrail.wasm")
		if err := buildBin(nativeBin, nil); err != nil {
			binsErr = err.Error()
			return
		}
		if err := buildBin(wasmBin, []string{"GOOS=js", "GOARCH=wasm"}); err != nil {
			binsErr = err.Error()
		}
	})
	if binsErr != "" {
		t.Fatal(binsErr)
	}
	return nativeBin, wasmBin
}

func buildBin(out string, extra []string) error {
	cmd := exec.Command("go", "build", "-o", out, "./cmd/pqtrail-wasm")
	cmd.Dir = filepath.Clean(mustWD())
	cmd.Dir = filepath.Clean(filepath.Join(cmd.Dir, "../.."))
	cmd.Env = toolEnv(extra)
	if outb, err := cmd.CombinedOutput(); err != nil {
		return errString(out, err, outb)
	}
	return nil
}

func mustWD() string {
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

func toolEnv(extra []string) []string {
	filtered := make([]string, 0, len(os.Environ()))
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		if name == "GOOS" || name == "GOARCH" || name == "GOTOOLCHAIN" || name == "GOFLAGS" {
			continue
		}
		filtered = append(filtered, e)
	}
	filtered = append(filtered, "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly")
	return append(filtered, extra...)
}

func errString(out string, err error, b []byte) error {
	return &buildError{out: out, err: err, b: b}
}

type buildError struct {
	out string
	err error
	b   []byte
}

func (e *buildError) Error() string {
	return e.out + ": " + e.err.Error() + "\n" + string(e.b)
}

func runJSON(t *testing.T, bin string, in []byte) []byte {
	t.Helper()
	var cmd *exec.Cmd
	if strings.HasSuffix(bin, ".wasm") {
		cmd = wasmCommand(t, bin)
	} else {
		cmd = exec.Command(bin)
	}
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: %v\n%s", bin, err, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("%s stderr: %s", bin, stderr.String())
	}
	return stdout.Bytes()
}

// wasmCommand runs one verification without waiting for the Go program to
// exit. On GOOS=js the program stays blocked after it writes the JSON line.
func wasmCommand(t *testing.T, bin string) *exec.Cmd {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	goroot := strings.TrimSpace(os.Getenv("GOROOT"))
	if goroot == "" {
		out, err := exec.Command("go", "env", "GOROOT").Output()
		if err != nil {
			t.Fatal(err)
		}
		goroot = strings.TrimSpace(string(out))
	}
	script := filepath.Join(t.TempDir(), "wasm-once.js")
	if err := os.WriteFile(script, []byte(wasmOnceJS), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "--stack-size=8192", script, bin, filepath.Join(goroot, "lib", "wasm", "wasm_exec.js"))
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	return cmd
}

const wasmOnceJS = `
"use strict";
const fs = require("fs");
const wasmPath = process.argv[2];
const execJS = process.argv[3];
require(execJS);
const stdinBytes = fs.readFileSync(0);
let stdinOff = 0;
let stdoutText = "";
let stderrText = "";
globalThis.fs.read = function (fd, buf, offset, length, position, callback) {
  if (fd !== 0) {
    const err = new Error("EBADF");
    err.code = "EBADF";
    callback(err);
    return;
  }
  const n = Math.max(0, Math.min(length, stdinBytes.length - stdinOff));
  if (n === 0) { callback(null, 0); return; }
  buf.set(stdinBytes.subarray(stdinOff, stdinOff + n), offset);
  stdinOff += n;
  callback(null, n);
};
globalThis.fs.writeSync = function (fd, buf) {
  const text = new TextDecoder().decode(buf);
  if (fd === 1) { stdoutText += text; }
  else if (fd === 2) { stderrText += text; }
  if (stdoutText.indexOf("\n") !== -1) {
    fs.writeSync(1, stdoutText);
    if (stderrText) { fs.writeSync(2, stderrText); }
    process.exit(stderrText ? 1 : 0);
  }
  return buf.length;
};
const go = new Go();
WebAssembly.compile(fs.readFileSync(wasmPath)).then(function (mod) {
  return WebAssembly.instantiate(mod, go.importObject);
}).then(function (inst) {
  go.run(inst).catch(function (err) {
    fs.writeSync(2, String(err && err.stack ? err.stack : err));
    process.exit(1);
  });
}).catch(function (err) {
  fs.writeSync(2, String(err && err.stack ? err.stack : err));
  process.exit(1);
});
setTimeout(function () {
  fs.writeSync(2, "wasm verifier produced no JSON line\n");
  process.exit(1);
}, 120000);
`
