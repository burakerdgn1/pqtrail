# 004-named-import-sha512

Tests named imports from the bare specifier `'crypto'`: `createHash('sha512')` and the one-shot `hash('sha512', data)` (Node >= 21.7).
Instance methods `h.update` / `h.digest` are not counted.
