# F5-0 prototype

Clickable prototype of overview, inventory, quantum timeline, findings, decisions, and evidence verification. Data comes from `demo/f4-uctan-uca-2026-12-18`. Nothing is invented.

## Run

From the repository root:

```
cd web/prototype
npm ci --ignore-scripts
node scripts/prepare.mjs
npm run build
npm run preview
```

Open http://127.0.0.1:5174/

`prepare.mjs` builds `pqtrail.wasm` with the existing `demo/wasm-verify` Makefile and copies the F4 demo package and public test keys into `public/`. Those build outputs are not committed.

## Screenshots

With preview running:

```
node scripts/screenshots.mjs
```

Uses the local Chrome channel. Does not download browsers.
