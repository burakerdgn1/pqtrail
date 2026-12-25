# AGENTS.md — pqtrail

Instructions for any coding agent working in this repository (Grok Build, Claude Code, Codex, …). Read this file fully at the start of every session. If anything here conflicts with an older note in `docs/`, this file wins.

## 1. What pqtrail is

pqtrail is an auditable post-quantum (PQC) migration chain. It:

1. **discovers** cryptography: JS/TS source code (TypeScript Compiler API, `scanners/jsts/`), certificate and key files, TLS endpoints (allowlisted targets only), local OCI images, and imported CBOMs;
2. writes a **CycloneDX 1.7 CBOM**;
3. **evaluates** it with OPA/Rego policy packs (`policy/`): BSI TR-02102-1 and -2 (2026-01), IETF TLS baseline, BaFin AM 11/2026, NIS CG roadmap, combined in profiles such as `--profile de-finance@2026-12`; plus a Mosca risk model and a migration roadmap;
4. **signs every step** as in-toto Statements in DSSE envelopes with hybrid Ed25519 + ML-DSA-65 signatures, appends them to a Tessera (C2SP tlog-tiles) transparency log with a hybrid checkpoint and a C2SP witness cosignature;
5. lets an auditor **verify offline** (`pqtrail verify`, optional `--reevaluate`).

It is an independent portfolio project, built to professional standards. Owner and decision-maker: Burak.

## 2. Where things are

| What | Where |
|---|---|
| Overall plan and phases F0–F8 | `docs/PLAN.md` |
| Work packages per phase | `docs/plan/F<n>.md` (active plan: `docs/notes/sonraki-adim.md` and the relevant `docs/plan/F<n>.md`) |
| Architecture decisions | `docs/adr/0001…0010` (approvals: 0009, trusted time: 0010) |
| Small decisions made while building | `docs/decisions.md` (one line each, newest at the bottom) |
| Progress log | `docs/notes/defter.md` (2–3 lines per work package) |
| Things that need a human | `docs/notes/insan-gerekli.md` |
| Every download (name, version, source, checksum, why) | `docs/notes/indirmeler.md` |
| Phase reports and reviews | `docs/notes/f<n>-rapor.md`, `docs/notes/review-F<n>.md` |
| Measurements | `docs/notes/olcum-*.md` |
| Threat model | `docs/threat-model.md` |
| Primary sources (BSI, BaFin, RFC PDFs/texts with SHA-256) | `docs/sources/` — never modify |
| Go code | `cmd/pqtrail/`, `internal/…` |
| JS/TS scanner (TypeScript) | `scanners/jsts/` |
| Policy packs and profiles | `policy/` |
| Ground-truth corpora | `corpus/` |
| External-corpus converter (measurement only) | `tools/extcorpus/` |
| Demo outputs | `demo/` |
| Things to delete later | `_to_delete/` |

Language: code, identifiers and commit messages in English; notes and docs in `docs/` in Turkish (existing convention).

## 3. Current state

The current state lives in the repository, not here: read the last 20 lines of `docs/notes/defter.md` and the active plan: `docs/notes/sonraki-adim.md` and the relevant `docs/plan/F<n>.md`. Frozen facts:

- Work happens on branch `f7` (local only, never pushed).
- First independent external measurement of the JS/TS scanner (frozen): precision 0.933, recall 0.833 (`docs/notes/olcum-dis-korpus.md`). Do not change these numbers.
- Docker Hub permission exists only for official `postgres:17` and `testcontainers/ryuk`, pinned by digest. Docker Desktop must be running for Testcontainers tests.

## 4. How a session works

1. Read: this file, the relevant section of the active plan (`docs/notes/sonraki-adim.md` and the relevant `docs/plan/F<n>.md`), the ADRs it references, the last 20 lines of `docs/notes/defter.md`. Open other files only when needed; prefer grep over reading whole files.
2. Confirm the baseline: `git status` clean, `make check` green. If not green, fix that first and record why.
3. For each work package: write failing tests first, see them fail, implement, see them pass. Run only the relevant tests while working. Commit only with `scripts/commit-checked.sh`, which runs `make check`. Never commit after a red run. One green run may cover several commits only if it ran on the tree of the last one.
4. Commit small, meaningful steps on branch `f7`. After each work package add 2–3 lines to `docs/notes/defter.md`.
5. When the requested work packages are done: stop and print the **session report** (section 9).

Work autonomously. Do not ask Burak questions mid-session. If a choice is open, take the smallest sensible option, write it to `docs/decisions.md` (date, decision, reason, rejected alternative) and continue. If something needs a human, or a rule below blocks you, do not do it and do not ask: write it to `docs/notes/insan-gerekli.md` and move on to the next task.

## 5. Subagents

- Use subagents for independent work, at most **4 in parallel**, preferably each in its own git worktree.
- Give every subagent an explicit list of directories it may write to. Ownership must not overlap. Only the main agent edits shared files: `go.mod`, `go.sum`, `Makefile`, `scanners/jsts/package*.json`, `docs/decisions.md`, `docs/notes/defter.md`, `AGENTS.md`.
- The main agent merges subagent work, runs `make check`, then commits.
- **Never move work from a worktree into the main tree with `cp`, `mv` or by rewriting files.** The subagent commits on its worktree branch; the main agent integrates it with `git merge` (conflicts must stay visible in history).
- **Independent review:** at the end of each phase, and for any security-critical work package (crypto, signatures, approvals, auth, parsing untrusted input), a fresh subagent that did not write the code reviews the full diff for correctness, security, test quality and rule violations. Findings go to `docs/notes/review-F<n>.md`; high-severity findings are fixed and re-verified before closing.
- Subagent answers: at most 5 lines (what was done, files, test result). No full test logs; show only failures.

## 6. Rules (never relaxed)

- **R1 Local only.** No `git push`, no new remotes, no GitHub repo creation, no cloud, no deploy, no paid services.
- **R2 Downloads.** Only from: go.dev, proxy.golang.org, registry.npmjs.org, official GitHub releases of the projects in use (open-policy-agent, transparency-dev, CycloneDX, golangci-lint, C2SP, cbomkit), cyclonedx.org, bsi.bund.de, bafin.de, rfc-editor.org, and Docker Hub **only** for official `postgres:17` and `testcontainers/ryuk`. F6 H2 exception, only these two: official GitHub releases of `ollama/ollama` (Ollama binary) and `ollama.com` (model `qwen2.5-coder:7b`). F7 exception, only these official CBOMkit images from GHCR: `ghcr.io/cbomkit/cbomkit` and `ghcr.io/cbomkit/cbomkit-frontend`, pinned by digest. Pin versions (digests for images and the Ollama model), verify checksums where possible, `npm` with `--ignore-scripts`, commit `go.sum`. Record every download in `docs/notes/indirmeler.md`. Anything else: do not download; write it to `insan-gerekli.md`.
- **R3 No deletion.** Never `rm` files or directories in the repo. Move unwanted files to `_to_delete/` and note it.
- **R4 Other repositories are read-only**, and pqtrail must not depend on or reference them.
- **R5 No secrets.** No real keys, tokens or passwords in files, commits, logs or output. `pqtrail-keys/` and key files are gitignored; never print or commit their contents. Test keys are generated at test time or clearly marked test-only under `testdata/`. Scanners never write private key values to output.
- **R6 Never weaken tests.** No deleting assertions, lowering thresholds (e.g. corpus `--min-precision 0.95 --min-recall 0.90`), removing timeouts, or skipping tests to get green. Testcontainers tests fail (not skip) when Docker is missing.
- **R7 Network scanning** only against local test servers started by the tests themselves, or targets explicitly allowlisted by the user. Keep the existing allowlist and private-address protections.
- **R8 Measurement isolation.** Any agent that changes scanner code must not read `~/Code/pqtrail-corpus-ext/`, the held-out corpus repository, `tools/extcorpus/`, the test fixtures and run outputs of `tools/cbommatch/`, or `docs/notes/olcum-*.md` (including `docs/notes/olcum-korpus-rw-manifest.md`). New corpus samples and expected outputs are written by a different agent than the one changing the scanner, and committed before the scanner change. Never edit the external corpus. An agent that changes scanner code also does not open the history of `docs/notes/olcum-*`, `docs/notes/insan-gerekli.md` or the corpus with `git log -p` or `git show`.
- **R9 Sources.** Policy rules cite the source document and section. Never encode a threshold you could not verify in the primary source; write it to the pack's `UNVERIFIED.md` instead.
- **R10 Honesty.** README and reports state what works, what does not, and how each number was measured. No marketing language.

## 7. Commands

```
make check                       # full local CI: build, go test -race, golangci-lint, govulncheck, vitest, opa test, CBOM schema, corpus thresholds
make build                       # bin/pqtrail
go test ./internal/<pkg> -run <Test>
opa test policy/<pack>
cd scanners/jsts && npx --no-install vitest run
bin/pqtrail scan <repo> --profile de-finance@2026-12 --log ./pqtrail-log --out ./out
bin/pqtrail verify ./out/bundle.json --log ./pqtrail-log [--reevaluate] [--witness …]
```

`GOTOOLCHAIN=local` and `GOFLAGS=-mod=readonly` are set by the Makefile; adding a Go module requires an explicit `go get` (record it per R2).

## 8. Quality bar

- Go: no panics on untrusted input; every parser has a fuzz target; errors are explicit and specific; `-race` clean; `golangci-lint` clean.
- Security-sensitive code (signatures, approvals, trust, auth, archive extraction, network) gets negative tests for every rejection path.
- Determinism: same inputs (CBOM, policy content, engine version) produce the same hashes.
- Long fuzz runs (30 s per target) only at phase end; inside `make check` fuzzing stays short.

## 9. Session report (print this at the end, in Turkish)

```
Oturum raporu — <tarih>
Yapılan iş paketleri: …
Commit'ler: <hash> <başlık> …
make check: yeşil/kırmızı (süre)
Ölçümler (varsa): …
Alınan kararlar (decisions.md): …
İnsan gerekli (insan-gerekli.md): …
Açık riskler / bilinen eksikler: …
Sıradaki iş paketi: …
```
