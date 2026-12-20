package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTenVerifications(t *testing.T) {
	_, wasm := verifierBins(t)
	dir := filepath.Join(moduleRoot(t), "demo", "wasm-verify")
	keys := demoKeySet{
		ed:   string(readFile(t, filepath.Join(dir, "f4-ed25519.pub"))),
		ml:   string(readFile(t, filepath.Join(dir, "f4-mldsa65.pub"))),
		vkey: strings.TrimSpace(string(readFile(t, filepath.Join(dir, "f4-checkpoint.vkey")))),
	}
	root := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "f4-trust-root"))))
	witness := strings.TrimSpace(string(readFile(t, filepath.Join(dir, "f4-witness.vkey"))))
	pkg := readFile(t, filepath.Join(dir, "f4-package.json"))
	reqPath := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(reqPath, demoRequest(t, string(pkg), keys, root, []string{witness}), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "ten.js")
	if err := os.WriteFile(script, []byte(tenVerificationsJS), 0o600); err != nil {
		t.Fatal(err)
	}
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
	execJS := filepath.Join(goroot, "lib", "wasm", "wasm_exec.js")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	restart := filepath.Join(dir, "restart.js")
	cmd := exec.CommandContext(ctx, node, "--stack-size=8192", script, wasm, execJS, reqPath, restart)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	combined := stdout.String() + "\n" + stderr.String()
	if strings.Contains(combined, "Go program has already exited") {
		t.Fatalf("runtime resumed an exited program\n%s", combined)
	}
	if err != nil {
		t.Fatalf("node: %v\n%s", err, combined)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 10 {
		t.Fatalf("got %d results\n%s", len(lines), combined)
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			t.Fatalf("result %d is empty", i)
		}
		var got struct {
			OK    bool   `json:"ok"`
			Code  string `json:"code"`
			Error string `json:"error"`
		}
		if jerr := json.Unmarshal([]byte(line), &got); jerr != nil {
			t.Fatalf("result %d: %v\n%s", i, jerr, line)
		}
		if got.OK {
			continue
		}
		if got.Code == "" || got.Error == "" {
			t.Fatalf("result %d is not a structured rejection: %s", i, line)
		}
	}
}

const tenVerificationsJS = `
"use strict";
const fs = require("fs");
const wasmPath = process.argv[2];
const execJS = process.argv[3];
const reqPath = process.argv[4];
const bad = "Go program has already exited";
const hits = [];
function textOf(value) {
  if (value && value.stack) { return value.stack; }
  return String(value);
}
function note(label, value) {
  const text = textOf(value);
  if (text.indexOf(bad) !== -1) { hits.push(label + ": " + text); }
}
console.error = function () { note("console.error", Array.from(arguments).join(" ")); };
console.warn = function () { note("console.warn", Array.from(arguments).join(" ")); };
process.on("unhandledRejection", function (err) { note("unhandledRejection", err); });
process.on("uncaughtException", function (err) { note("uncaughtException", err); });
require(execJS);
const requestText = fs.readFileSync(reqPath);
const wasmBytes = fs.readFileSync(wasmPath);
require(process.argv[5]);

function arm(stdinBytes) {
  let stdinOff = 0;
  let stdoutText = "";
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
    if (fd === 1 || fd === 2) {
      stdoutText += new TextDecoder().decode(buf);
    }
    return buf.length;
  };
  return function () { return stdoutText; };
}

function waitForLine(stdout) {
  const started = Date.now();
  return new Promise(function (resolve, reject) {
    function poll() {
      const text = stdout();
      const nl = text.indexOf("\n");
      if (nl !== -1) { resolve(text.slice(0, nl)); return; }
      if (Date.now() - started > 120000) {
        reject(new Error("empty stdout"));
        return;
      }
      setTimeout(poll, 20);
    }
    poll();
  });
}

(async function () {
  const wasmModule = await WebAssembly.compile(wasmBytes);
  for (let i = 0; i < 10; i++) {
    const go = new Go();
    const inst = await WebAssembly.instantiate(wasmModule, go.importObject);
    const stdout = arm(requestText);
    const running = go.run(inst);
    running.catch(function (err) { note("run", err); });
    const line = await waitForLine(stdout);
    if (!line) { throw new Error("empty stdout"); }
    const obj = JSON.parse(line);
    if (typeof obj.ok !== "boolean") { throw new Error("result has no ok"); }
    if (obj.ok !== true && !(obj.ok === false && obj.code && obj.error)) {
      throw new Error("unstructured result");
    }
    process.stdout.write(line + "\n");
    try {
      go._resume();
    } catch (err) {
      note("resume", err);
    }
    await new Promise(function (resolve) { setTimeout(resolve, 200); });
  }
  if (hits.length) {
    process.stderr.write(hits.join("\n") + "\n");
    process.exit(1);
  }
})().catch(function (err) {
  note("main", err);
  process.stderr.write(textOf(err) + "\n" + hits.join("\n") + "\n");
  process.exit(1);
});
`
