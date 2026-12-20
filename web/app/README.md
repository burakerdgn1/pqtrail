# web/app — F5-1

Gerçek API, OIDC PKCE ve sekiz ekran. Prototip `web/prototype/` altında durur.

```
cd web/app
npm ci --ignore-scripts
node scripts/prepare.mjs
npm run build
npm run preview
```

Önizleme `http://127.0.0.1:5175/`. API `127.0.0.1:8080`, yerel IdP `127.0.0.1:8081`. Vite her ikisini vekiller.

e2e: `node scripts/e2e.mjs` (Docker, yerel Chrome, `bin/pqtrail`).
Bütçe: `node scripts/budget.mjs` (önce `npm run build`).
