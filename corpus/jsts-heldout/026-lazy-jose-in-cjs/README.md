# 026-lazy-jose-in-cjs

Category: jose. CommonJS code that loads the ESM-only package with `await import('jose')`, and a builder kept in a variable instead of one chain.

Contract gap: dynamic `import()` of a literal specifier is not named in CONVENTIONS; it binds the same module. The builder form has no chain, so the occurrence is at `builder.setProtectedHeader(...)`.
