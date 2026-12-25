# pqtrail — local checks. No target installs tools or packages (R2). Two need more than
# the repository: vuln queries vuln.go.dev, and the Postgres tests use Docker, which pulls
# the two pinned images (postgres:17, testcontainers/ryuk) when they are missing.
# GOTOOLCHAIN=local stops Go from fetching a toolchain; missing tools fail loudly.
SHELL := /bin/bash
export GOTOOLCHAIN := local
export GOFLAGS := -mod=readonly
GOBIN_DIR := $(shell go env GOPATH)/bin
GOVULNCHECK := $(or $(shell command -v govulncheck),$(GOBIN_DIR)/govulncheck)

JSTS := scanners/jsts
CBOM_SCHEMA := internal/cbom/schema/bom-1.7.schema.json

.PHONY: check go-test lint vuln ts-test opa-test cbom-schema corpus cbommatch-test tools build build-scanner api-check web-app e2e export-public check-public snapshot-local release-snapshot sign-local verify-release own-cbom demo trial-check

check: tools build api-check go-test lint vuln ts-test web-app opa-test cbom-schema corpus cbommatch-test
	@echo "make check: OK"

tools:
	@missing=0; \
	test -x $(GOVULNCHECK) || { echo "missing tool: govulncheck"; missing=1; }; \
	for t in go golangci-lint opa node python3; do \
	  command -v $$t >/dev/null || { echo "missing tool: $$t (see docs/notes/r2-indirme-listesi.md)"; missing=1; }; \
	done; \
	go version | grep -Eq 'go1\.(2[7-9]|[3-9][0-9])' || { echo "Go >= 1.27 required, have: $$(go version)"; missing=1; }; \
	test -d $(JSTS)/node_modules || { echo "missing: $(JSTS)/node_modules (npm ci --ignore-scripts)"; missing=1; }; \
	test -d web/app/node_modules || { echo "missing: web/app/node_modules (npm ci --ignore-scripts)"; missing=1; }; \
	exit $$missing

COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
VERSION ?= 0.9.0-rc1

build: build-scanner
	go build -trimpath -ldflags "-X main.version=$(VERSION) -X main.commit=$(COMMIT)" -o bin/pqtrail ./cmd/pqtrail

build-scanner:
	cd $(JSTS) && npx --no-install tsc -p .

# Regenerates the OpenAPI server and fails if the committed file drifted.
# The copy lives in /tmp; a mismatch restores the committed file.
api-check:
	@bak=$$(mktemp); \
	cp internal/httpapi/server.gen.go "$$bak"; \
	if ! go tool oapi-codegen -config api/oapi-codegen.yaml api/openapi.yaml; then \
		cp "$$bak" internal/httpapi/server.gen.go; \
		rm -f "$$bak"; \
		exit 1; \
	fi; \
	if ! cmp -s "$$bak" internal/httpapi/server.gen.go; then \
		cp "$$bak" internal/httpapi/server.gen.go; \
		rm -f "$$bak"; \
		echo "internal/httpapi/server.gen.go drifted from api/openapi.yaml"; \
		exit 1; \
	fi; \
	rm -f "$$bak"

go-test:
	bash scripts/go-test.sh

lint:
	golangci-lint run ./...

vuln:
	$(GOVULNCHECK) ./...

ts-test:
	cd $(JSTS) && npx --no-install vitest run

web-app:
	cd web/app && npx --no-install vitest run
	cd web/app && node scripts/prepare.mjs
	cd web/app && npx --no-install tsc -p tsconfig.json --noEmit && npx --no-install vite build
	cd web/app && node scripts/budget.mjs

e2e: build
	cd web/app && node scripts/e2e.mjs

# No -v: it records a full evaluation trace and makes tests about 15x slower,
# which pushes large table tests over OPA's 5 s limit. Failures are still shown.
# Every pack on its own, as the engine loads it: two versions of a pack use the
# same package name.
opa-test:
	@set -e; for d in policy/*/; do \
		if [ "$$d" != policy/profiles/ ]; then echo "opa test $$d"; opa test "$$d"; fi; \
	done

cbom-schema:
	@test -f $(CBOM_SCHEMA) || { echo "missing $(CBOM_SCHEMA) (F1 WP3)"; exit 1; }
	go test ./internal/cbom -run 'Schema' -count=1

corpus: build-scanner
	cd $(JSTS) && node dist/measure.js --corpus ../../corpus/jsts --min-recall 0.90 --min-precision 0.95

# Tests of the CBOM matcher. Python 3 standard library only; no tool is measured here.
cbommatch-test:
	PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/cbommatch/tests

# Public export and release helpers. Missing release tools fail; they are not skipped.
export-public:
	@test -n "$(DEST)" || { echo "usage: make export-public DEST=/path/outside/repo"; exit 2; }
	bash scripts/export-public.sh "$(DEST)"

check-public:
	@test -n "$(DIR)" || { echo "usage: make check-public DIR=/path/to/export"; exit 2; }
	bash scripts/check-public.sh "$(DIR)"

snapshot-local: build-scanner
	bash scripts/snapshot-local.sh

release-snapshot: build-scanner
	@command -v goreleaser >/dev/null || { echo "missing tool: goreleaser (see docs/notes/insan-gerekli.md)"; exit 1; }
	goreleaser release --snapshot --clean --skip=publish

sign-local:
	@test -n "$(DIST)" -a -n "$(COSIGN_KEY)" || { echo "usage: make sign-local DIST=dir COSIGN_KEY=/path/outside/repo/cosign.key"; exit 2; }
	bash scripts/sign-local.sh "$(DIST)" "$(COSIGN_KEY)"

verify-release:
	@test -n "$(DIST)" -a -n "$(COMMIT)" || { echo "usage: make verify-release DIST=dir COMMIT=hash [COSIGN_PUB=file]"; exit 2; }
	bash scripts/verify-release.sh "$(DIST)" "$(COMMIT)" "$(COSIGN_PUB)"

own-cbom: build
	bash scripts/own-cbom.sh

demo: build
	bash scripts/demo.sh

# Runs the commands of TRIAL.md in a clean clone of HEAD, without network, then
# builds the snapshot archives and scans and verifies with the unpacked one
# (scripts/archive-check.sh). Not part of `check`.
trial-check: build-scanner
	PYTHONDONTWRITEBYTECODE=1 python3 scripts/trial-check.py
	GOPROXY=off bash scripts/archive-check.sh
