# 064-context-test-files

Tests the occurrence-level `pqtrail:context=test` token in `additionalContext` for `*.test.*`, `test/` (with `fixtures/`) and `examples/`.
SHA-256 is used by production and test code: only the test occurrence is marked, the production one is not, and no component carries the mark.
