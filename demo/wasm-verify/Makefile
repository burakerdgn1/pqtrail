# Build the browser verifier from the module root.
# pqtrail.wasm and wasm_exec.js are local build outputs; do not commit them.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
HERE := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: all wasm
all: wasm

wasm:
	cd $(ROOT) && GOTOOLCHAIN=local GOFLAGS=-mod=readonly GOOS=js GOARCH=wasm go build -o demo/wasm-verify/pqtrail.wasm ./cmd/pqtrail-wasm
	cp "$$(cd $(ROOT) && GOTOOLCHAIN=local go env GOROOT)/lib/wasm/wasm_exec.js" $(HERE)/wasm_exec.js
